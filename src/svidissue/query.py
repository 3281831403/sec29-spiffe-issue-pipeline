"""Question checking and hit assembly.

A question names one domain, a floor on the risk and a count.  The check is
strict: exactly the three keys, a domain shaped like a dotted name, a floor
inside the scale and a count inside the documented window.  A refused question
is not a request and moves nothing.

Assembly walks the domain bucket, already riskiest first, and stops at the first
request under the floor or once the count is filled, charging one unit per
posting read that yields a hit and one per hit assembled.  A question that
retrieves nothing books nothing at all.

The store answers a question only from its own key, so one question's list is
never served to another and no saving from a repeat is ever charged against a
different question.  Every store access copies, so a caller that edits a
returned list cannot reach the next answer."""

from __future__ import annotations

import re

from . import RISK_MAX, TAKE_MAX, Budget

_DOMAIN = re.compile(r"^[a-z][a-z0-9-]*(?:\.[a-z][a-z0-9-]*)+$")
_SPEC_KEYS = frozenset(("domain", "min_risk", "count"))


def _plain_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def check(spec):
    """Return ``(ok, reason)`` for a question."""
    if not isinstance(spec, dict):
        return False, "bad_shape"
    if set(spec) != _SPEC_KEYS:
        return False, "bad_shape"
    domain = spec["domain"]
    if not isinstance(domain, str):
        return False, "bad_domain"
    if not _DOMAIN.match(domain.strip().lower()):
        return False, "bad_domain"
    floor = spec["min_risk"]
    if not _plain_int(floor) or not 0 <= floor <= RISK_MAX:
        return False, "bad_floor"
    count = spec["count"]
    if not _plain_int(count) or not 1 <= count <= TAKE_MAX:
        return False, "bad_count"
    return True, ""


def normalize(spec):
    """The canonical key parts of a checked question."""
    return (spec["domain"].strip().lower(), int(spec["min_risk"]),
            int(spec["count"]))


def _hit(record):
    return {"id": record["id"],
            "stamp": record["stamp"],
            "domain": record["domain"],
            "workload": record["workload"],
            "ttl": record["ttl"],
            "risk": record["risk"]}


def run(index, cache, spec, budget=None):
    """Assemble the hit list for an already checked question."""
    budget = budget if budget is not None else Budget()
    domain, floor, count = normalize(spec)
    key = (domain, floor, count)
    cached = cache.fetch(key)
    if cached is not None:
        return cached
    hits = []
    by_id = index["records_by_id"]
    for rid in index["postings"].get(domain, ()):
        record = by_id[rid]
        if record["risk"] < floor:
            break
        budget.spend(2)
        hits.append(_hit(record))
        if len(hits) >= count:
            break
    cache.store(key, hits)
    return [dict(item) for item in hits]
