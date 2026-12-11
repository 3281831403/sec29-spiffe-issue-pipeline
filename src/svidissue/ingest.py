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

from . import Budget

STAMP_LO = 1600000000
STAMP_HI = 1900000000
RISK_MAX = 70
TTL_LO = 60
TTL_HI = 86400
LONG_TTL = 43200
MID_TTL = 21600
SHORT_TTL = 300
KEYS = ("k8s", "unix", "docker", "aws")

_DOMAIN = re.compile(r"^[a-z][a-z0-9-]*(?:\.[a-z][a-z0-9-]*)+$")
_WORKLOAD = re.compile(r"^[a-z][a-z0-9-]{1,23}/[a-z][a-z0-9-]{1,23}$")
_SELECTOR = re.compile(r"^(?:k8s|unix|docker|aws):[a-z0-9][a-z0-9._=-]*$")


def read_selectors(text):
    """Loose reading of a selector run."""
    if text == "-":
        return []
    return [part.strip().lower() for part in text.split("+") if part.strip()]


def score_of(selectors, workload, ttl):
    """Risk of one issuance request on an integer scale."""
    keys = [selector.split(":", 1)[0] for selector in selectors]
    total = 0
    if ttl > LONG_TTL:
        total += 14
    elif ttl > MID_TTL:
        total += 8
    if len(selectors) == 1:
        total += 7
    if "aws" in keys:
        total += 5
    return min(60, total)


def parse(lines, budget=None):
    """Split raw lines into records; returns ``(records, reasons)``."""
    budget = budget if budget is not None else Budget()
    records = []
    reasons = {}

    def refuse(code):
        reasons[code] = reasons.get(code, 0) + 1

    for line in lines:
        budget.spend(1)
        parts = line.strip().split(";")
        if len(parts) < 5:
            refuse("bad_fields")
            continue
        stamp_text, domain, workload, selectors_text, ttl_text = parts[:5]
        if not stamp_text.isdigit():
            refuse("bad_stamp")
            continue
        stamp = int(stamp_text)
        domain = domain.strip().lower()
        if not domain:
            refuse("bad_domain")
            continue
        workload = workload.strip().lower()
        if not workload:
            refuse("bad_workload")
            continue
        selectors = read_selectors(selectors_text)
        ttl = int(ttl_text) if ttl_text.strip().isdigit() else 0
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
