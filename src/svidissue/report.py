"""Run summary.

Ten fixed keys and nothing else: the counts an analyst copies into a ticket, the
two store counters and a version.  The text form is the same document with
sorted keys, so two runs over one batch render byte for byte the same line; no
clock reading enters either form."""

from __future__ import annotations

import json

KEYS = ("accepted", "rejected", "reject_reasons", "records", "domains",
        "requests", "hits", "cache_hits", "cache_misses", "version")


def build(state):
    """Collect the counters for a run."""
    stats = state["stats"]
    cache_stats = state["cache"].stats()
    index_obj = state["index"]
    return {
        "accepted": int(stats.get("accepted", 0)),
        "rejected": int(stats.get("rejected", 0)),
        "reject_reasons": dict(stats.get("reject_reasons", {})),
        "records": len(index_obj["records"]),
        "domains": len(index_obj["vocab"]),
        "requests": int(stats.get("requests", 0)),
        "hits": int(stats.get("hits", 0)),
        "cache_hits": int(cache_stats.get("hits", 0)),
        "cache_misses": int(cache_stats.get("misses", 0)),
        "version": "1",
    }


def render(report):
    """Render a summary as text."""
    return json.dumps(report, indent=1, sort_keys=True)
