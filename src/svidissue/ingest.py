"""Intake for issuance request lines.

One line carries five facts between semicolons:
``stamp;domain;workload;selectors;ttl``.  The stamp is epoch seconds with ten
digits, the trust domain is a dotted lower case name, the workload is
``namespace/name``, the selectors are a ``+`` run of ``key:value`` facts drawn
from four namespaces or a single dash, and the lifetime is a second count inside
the window.

What is refused is a domain without a dot, a workload without both halves, a
selector without a colon or with a repeated key or an unknown key, and a
lifetime below the floor or beyond the roof.  Domain, workload and selectors
are folded to lower case on the way in, because attestation agents disagree
about case."""

from __future__ import annotations

import re

from . import (KEYS, RISK_MAX, STAMP_DIGITS, STAMP_HI, STAMP_LO, TTL_DIGITS,
               TTL_HI, TTL_LO, Budget)

# The risk scale's rungs, as documented in :mod:`svidissue`.
RISK_LONG_TTL = 14
RISK_MID_TTL = 8
RISK_SHORT_TTL = 10
RISK_ROOT_UID = 30
RISK_DOCKER = 8
RISK_SINGLE_FACT = 7
RISK_ANON = 9
RISK_AWS = 5

_DOMAIN = re.compile(r"^[a-z][a-z0-9-]*(?:\.[a-z][a-z0-9-]*)+$")
_WORKLOAD = re.compile(r"^[a-z][a-z0-9-]{1,23}/[a-z][a-z0-9-]{1,23}$")
_SELECTOR = re.compile(r"^(?:k8s|unix|docker|aws):[a-z0-9][a-z0-9._=-]*$")


def read_selectors(text):
    """Loose reading of a selector run, or ``None`` when it is malformed."""
    if text == "-":
        return []
    if not text:
        return None
    selectors = [part.strip().lower() for part in text.split("+")]
    if not selectors or len(selectors) > len(KEYS):
        return None
    if any(not _SELECTOR.match(selector) for selector in selectors):
        return None
    keys = [selector.split(":", 1)[0] for selector in selectors]
    if len(set(keys)) != len(keys):
        return None
    return selectors


def score_of(selectors, workload, ttl):
    """Risk of one issuance request on an integer scale."""
    keys = [selector.split(":", 1)[0] for selector in selectors]
    total = 0
    if ttl > 43200:
        total += RISK_LONG_TTL
    elif ttl > 21600:
        total += RISK_MID_TTL
    if ttl < 300:
        total += RISK_SHORT_TTL
    if "unix:uid=0" in selectors:
        total += RISK_ROOT_UID
    if "docker" in keys:
        total += RISK_DOCKER
    if len(selectors) == 1:
        total += RISK_SINGLE_FACT
    if workload == "default/default":
        total += RISK_ANON
    if "aws" in keys:
        total += RISK_AWS
    return min(RISK_MAX, total)


def _stamp(text):
    """A ten digit epoch second inside the accepted window, or ``None``."""
    if len(text) != STAMP_DIGITS or not text.isdigit():
        return None
    stamp = int(text)
    if not STAMP_LO <= stamp <= STAMP_HI:
        return None
    return stamp


def parse(lines, budget=None):
    """Split raw lines into records; returns ``(records, reasons)``.

    Every line is charged one unit whatever its fate; an accepted line is
    charged one more for the row it contributes.  ``reasons`` is a sparse map
    from refusal code to a count and only carries codes that actually fired.
    """
    budget = budget if budget is not None else Budget()
    records = []
    reasons = {}

    def refuse(code):
        reasons[code] = reasons.get(code, 0) + 1

    for line in lines:
        budget.spend(1)
        parts = line.strip().split(";")
        if len(parts) != 5:
            refuse("bad_fields")
            continue
        stamp_text, domain, workload, selectors_text, ttl_text = parts
        stamp = _stamp(stamp_text)
        if stamp is None:
            refuse("bad_stamp")
            continue
        domain = domain.strip().lower()
        if not _DOMAIN.match(domain):
            refuse("bad_domain")
            continue
        workload = workload.strip().lower()
        if not _WORKLOAD.match(workload):
            refuse("bad_workload")
            continue
        selectors = read_selectors(selectors_text)
        if selectors is None:
            refuse("bad_selectors")
            continue
        if (not ttl_text.isdigit() or len(ttl_text) > TTL_DIGITS
                or not TTL_LO <= int(ttl_text) <= TTL_HI):
            refuse("bad_ttl")
            continue
        ttl = int(ttl_text)
        budget.spend(1)
        records.append({
            "id": len(records),
            "stamp": stamp,
            "domain": domain,
            "workload": workload,
            "selectors": "+".join(selectors),
            "ttl": ttl,
            "risk": score_of(selectors, workload, ttl),
        })
    return records, reasons
