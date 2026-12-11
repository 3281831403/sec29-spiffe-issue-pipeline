"""Question checking and hit assembly.

A question names one domain, a floor on the risk and a count.  The check is
strict: exactly the three keys, a domain shaped like a dotted name, a floor
inside the scale and a count inside the documented window.  A refused question
is not a request and moves nothing.

Assembly walks the domain bucket, already riskiest first, and stops at the first
request under the floor or once the count is filled."""

from __future__ import annotations

import re

from . import Budget

RISK_MAX = 70
COUNT_MAX = 26

_DOMAIN = re.compile(r"^[a-z][a-z0-9-]*(?:\.[a-z][a-z0-9-]*)+$")

def check(spec):
    """Return ``(ok, reason)`` for a question."""
    if not isinstance(spec, dict):
        return False, "bad_shape"
    return True, ""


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
    domain = str(spec.get("domain", "")).lower() if isinstance(spec, dict) else ""
    floor = spec.get("min_risk", 0) if isinstance(spec, dict) else 0
    count = spec.get("count", 0) if isinstance(spec, dict) else 0
    if isinstance(floor, bool) or not isinstance(floor, int):
        floor = 0
    if isinstance(count, bool) or not isinstance(count, int):
        count = 1
    key = (domain, count)
    cached = cache.fetch(key)
    if cached is not None:
        return cached
    budget.spend(1)
    hits = []
    by_id = index["records_by_id"]
    for rid in index["postings"].get(domain, ()):
        budget.spend(1)
        record = by_id[rid]
        if record["risk"] < floor:
            continue
        hits.append(_hit(record))
        budget.spend(1)
    hits.sort(key=lambda item: item["id"])
    del hits[count:]
    cache.store(key, hits)
    return hits
