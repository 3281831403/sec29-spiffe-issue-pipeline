"""Domain postings over accepted issuance requests.

A question names one trust domain, so every request is filed under the domain
it names.  Each bucket is ordered riskiest first, ties falling back to the
shorter lifetime and then to intake order, so a reader can stop as soon as the
floor is crossed or the count is filled.

The payload is one compact JSON document: rows are positional arrays into three
sorted vocabularies and the postings are the only map, which keeps the bytes
close to the data while staying stable across runs.  Nothing about the wall
clock is written, so the same batch serializes to the same bytes twice and
deserializing then serializing reproduces the exact bytes."""

from __future__ import annotations

import json

from . import Budget

_MAGIC = "SI6"
_ROW = ("id", "stamp", "domain", "workload", "selectors", "ttl", "risk")


def bucket_of(record):
    """The trust-domain bucket one request belongs to."""
    return record["domain"]


def order_key(record):
    """Rank within one bucket: riskiest, then shortest lifetime, then intake."""
    return (-record["risk"], record["ttl"], record["id"])


def build(records, budget=None, reasons=None):
    """File every request under its domain; one unit per record and per filing."""
    budget = budget if budget is not None else Budget()
    postings = {}
    for record in records:
        budget.spend(1)
        bucket = bucket_of(record)
        budget.spend(1)
        postings.setdefault(bucket, []).append(record["id"])
    for ids in postings.values():
        ids.sort(key=lambda rid: order_key(records[rid]))
    return {
        "records": list(records),
        "records_by_id": {record["id"]: record for record in records},
        "postings": postings,
        "vocab": sorted(postings),
        "reasons": dict(reasons or {}),
    }


def serialize(index):
    """Write the index out as bytes."""
    records = index["records"]
    domains = sorted({record["domain"] for record in records})
    workloads = sorted({record["workload"] for record in records})
    selectors = sorted({record["selectors"] for record in records})
    domain_at = {name: pos for pos, name in enumerate(domains)}
    workload_at = {name: pos for pos, name in enumerate(workloads)}
    selector_at = {name: pos for pos, name in enumerate(selectors)}
    rows = [[record["id"], record["stamp"], domain_at[record["domain"]],
             workload_at[record["workload"]], selector_at[record["selectors"]],
             record["ttl"], record["risk"]] for record in records]
    payload = {
        "m": _MAGIC,
        "d": domains,
        "w": workloads,
        "s": selectors,
        "r": rows,
        "p": {bucket: list(ids) for bucket, ids in index["postings"].items()},
        "x": dict(index.get("reasons", {})),
    }
    return json.dumps(payload, separators=(",", ":"),
                      sort_keys=True, ensure_ascii=True).encode("utf-8")


def deserialize(data):
    """Rebuild an index from :func:`serialize` output."""
    payload = json.loads(data.decode("utf-8"))
    if payload.get("m") != _MAGIC:
        raise ValueError("unknown index payload")
    domains = list(payload["d"])
    workloads = list(payload["w"])
    selectors = list(payload["s"])
    records = [dict(zip(_ROW, (row[0], row[1], domains[row[2]],
                               workloads[row[3]], selectors[row[4]],
                               row[5], row[6])))
               for row in payload["r"]]
    postings = {bucket: list(ids) for bucket, ids in payload["p"].items()}
    return {
        "records": records,
        "records_by_id": {record["id"]: record for record in records},
        "postings": postings,
        "vocab": sorted(postings),
        "reasons": dict(payload.get("x", {})),
    }
