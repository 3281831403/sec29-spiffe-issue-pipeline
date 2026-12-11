"""Public checks for sec29-spiffe-issue-pipeline.

The batch below is generated deterministically, so a failure is reproducible.
Nothing here measures a budget; it pins the contract the counted targets rest
on: what a batch reports about itself, what a hit looks like, how the floor
narrows a bucket, and that a broken line never reaches the payload.
"""

from __future__ import annotations

import json
import random
import re

from svidissue import index, pipeline

CORPUS = 380
BAD = 19
QUERIES = 28
CAPACITY = 8

LARGE_CORPUS = 3800
LARGE_BAD = 190
LARGE_QUERIES = 280

ACC_MIN = 0.95
QOPS_MAX = 235
QOPS_ONE_MAX = 79
WARM_RATIO_MAX = 0.05
BYTES_MAX = 31026
BUILD_MAX = 1537
LARGE_QOPS_MAX = 2407
MEM_MAX = 2388144
ACCEPTED = CORPUS - BAD
LARGE_ACCEPTED = LARGE_CORPUS - LARGE_BAD

CAPACITIES = (0, 1, 4, 7)

BUCKETS = ("corp.example", "edge.partner.net", "lab.internal", "shop.acme.io", "mesh.ops.dev")
FLOORS = (0, 15, 30, 45)
VALUE_KEY = "risk"
HIT_KEYS = {"id", "stamp", "domain", "workload", "ttl", "risk"}
REPORT_KEYS = {"accepted", "rejected", "reject_reasons", "records", "domains", "requests", "hits", "cache_hits", "cache_misses", "version"}
BUCKET_KEY = "domains"
CODES = ("bad_fields", "bad_stamp", "bad_domain", "bad_workload", "bad_selectors", "bad_ttl")
TAKE_MAX = 26
FLOOR_MAX = 70
TAKE_KEY = "count"

_REF_DOMAIN = re.compile(r"^[a-z][a-z0-9-]*(?:\.[a-z][a-z0-9-]*)+$")
_REF_WORKLOAD = re.compile(r"^[a-z][a-z0-9-]{1,23}/[a-z][a-z0-9-]{1,23}$")
_REF_SELECTOR = re.compile(r"^(?:k8s|unix|docker|aws):[a-z0-9][a-z0-9._=-]*$")


def read_selectors(text):
    if text == "-":
        return []
    selectors = [part.strip().lower() for part in text.split("+")]
    if not selectors or len(selectors) > 4:
        return None
    if any(not _REF_SELECTOR.match(s) for s in selectors):
        return None
    keys = [s.split(":", 1)[0] for s in selectors]
    if len(set(keys)) != len(keys):
        return None
    return selectors


def risk_of(selectors, workload, ttl):
    keys = [s.split(":", 1)[0] for s in selectors]
    total = 0
    if ttl > 43200:
        total += 14
    elif ttl > 21600:
        total += 8
    if ttl < 300:
        total += 10
    if "unix:uid=0" in selectors:
        total += 30
    if "docker" in keys:
        total += 8
    if len(selectors) == 1:
        total += 7
    if workload == "default/default":
        total += 9
    if "aws" in keys:
        total += 5
    return min(70, total)


def parse_reference(lines):
    out = []
    for line in lines:
        parts = line.strip().split(";")
        if len(parts) != 5:
            continue
        stamp_text, domain, workload, selectors_text, ttl_text = parts
        if len(stamp_text) != 10 or not stamp_text.isdigit():
            continue
        stamp = int(stamp_text)
        if not 1600000000 <= stamp <= 1900000000:
            continue
        domain = domain.strip().lower()
        if not _REF_DOMAIN.match(domain):
            continue
        workload = workload.strip().lower()
        if not _REF_WORKLOAD.match(workload):
            continue
        selectors = read_selectors(selectors_text)
        if selectors is None:
            continue
        if not ttl_text.isdigit() or len(ttl_text) > 5:
            continue
        ttl = int(ttl_text)
        if not 60 <= ttl <= 86400:
            continue
        out.append({
            "id": len(out),
            "stamp": stamp,
            "domain": domain,
            "workload": workload,
            "selectors": "+".join(selectors),
            "ttl": ttl,
            "risk": risk_of(selectors, workload, ttl),
        })
    return out


def reference_hits(records, spec):
    domain = spec["domain"].lower()
    hits = [
        {"id": row["id"], "stamp": row["stamp"], "domain": row["domain"],
         "workload": row["workload"], "ttl": row["ttl"], "risk": row["risk"]}
        for row in records
        if row["domain"] == domain and row["risk"] >= spec["min_risk"]
    ]
    hits.sort(key=lambda item: (-item["risk"], item["ttl"], item["id"]))
    return hits[: spec["count"]]


def spec_at(domain, floor, count):
    return {"domain": domain, "min_risk": floor, "count": count}


def make_specs(seed, n, take=None):
    rng = random.Random(seed)
    out = []
    for _ in range(n):
        width = take if take is not None else rng.choice((2, 3, 4, 5, 6))
        out.append(spec_at(rng.choice(BUCKETS), rng.choice(FLOORS), width))
    return out


def bucket_of(hit):
    return hit["domain"]


def order_key(hit):
    return (-hit["risk"], hit["ttl"], hit["id"])


def folded_ok(hit):
    return hit["workload"] == hit["workload"].lower()


def ids(hits):
    return [hit["id"] for hit in hits]


def f1(got, want):
    got_ids = {hit["id"] for hit in got}
    want_ids = {hit["id"] for hit in want}
    if not want_ids:
        return 1.0 if not got_ids else 0.0
    if not got_ids:
        return 0.0
    common = len(got_ids & want_ids)
    if not common:
        return 0.0
    precision = common / len(got_ids)
    recall = common / len(want_ids)
    return 2 * precision * recall / (precision + recall)


DOMAINS = ("corp.example", "edge.partner.net", "lab.internal", "shop.acme.io",
           "mesh.ops.dev")
NAMESPACES = ("payments", "search", "identity", "batch", "edge", "default")
NAMES = ("api", "worker", "sync", "gateway", "probe", "default")
SELECTOR_SETS = ("k8s:ns=payments", "k8s:ns=payments+unix:uid=1000",
                 "unix:uid=0", "unix:uid=1000", "docker:image=api",
                 "aws:role=svc", "k8s:ns=default+unix:uid=0",
                 "unix:gid=1000+k8s:ns=batch", "k8s:ns=edge+docker:image=probe")
TTLS = (120, 240, 600, 1800, 3600, 7200, 21600, 43200, 86400)


def make_lines(seed, n):
    rng = random.Random(seed)
    stamp = 1655000000
    out = []
    for _ in range(n):
        stamp += rng.randint(1, 12)
        workload = "%s/%s" % (rng.choice(NAMESPACES), rng.choice(NAMES))
        out.append("%d;%s;%s;%s;%d" % (stamp, rng.choice(DOMAINS), workload,
                                       rng.choice(SELECTOR_SETS),
                                       rng.choice(TTLS)))
    return out


def bad_lines():
    s = "1655000000"
    domain = "corp.example"
    workload = "payments/api"
    selectors = "k8s:ns=payments"
    ttl = "3600"
    return [
        "%s;%s;%s;%s" % (s, domain, workload, selectors),
        "%s;%s;%s;%s;%s;extra" % (s, domain, workload, selectors, ttl),
        "165500000;%s;%s;%s;%s" % (domain, workload, selectors, ttl),
        "16550000x0;%s;%s;%s;%s" % (domain, workload, selectors, ttl),
        "1200000000;%s;%s;%s;%s" % (domain, workload, selectors, ttl),
        "1950000000;%s;%s;%s;%s" % (domain, workload, selectors, ttl),
        "%s;corp;%s;%s;%s" % (s, workload, selectors, ttl),
        "%s;-corp.example;%s;%s;%s" % (s, workload, selectors, ttl),
        "%s;corp..example;%s;%s;%s" % (s, workload, selectors, ttl),
        "%s;%s;payments;%s;%s" % (s, domain, selectors, ttl),
        "%s;%s;payments/api/extra;%s;%s" % (s, domain, selectors, ttl),
        "%s;%s;9pay/api;%s;%s" % (s, domain, selectors, ttl),
        "%s;%s;%s;k8s;%s" % (s, domain, workload, ttl),
        "%s;%s;%s;k8s:ns=payments+k8s:sa=api;%s" % (s, domain, workload, ttl),
        "%s;%s;%s;cloud:role=svc;%s" % (s, domain, workload, ttl),
        "%s;%s;%s;%s;59" % (s, domain, workload, selectors),
        "%s;%s;%s;%s;86401" % (s, domain, workload, selectors),
        "%s;%s;%s;%s;x" % (s, domain, workload, selectors),
        "%s;%s;%s;%s;-1" % (s, domain, workload, selectors),
    ]


def malformed_lines():
    return bad_lines()


def batch_with_rejects(seed, total, bad):
    good = make_lines(seed, total - bad)
    half = len(good) // 2
    noisy = bad_lines() * (bad // len(bad_lines()))
    return good[:half] + noisy + good[half:]


def upper_lines(seed, n):
    out = []
    for line in make_lines(seed, n):
        stamp, domain, workload, selectors, ttl = line.split(";")
        out.append("%s;%s;%s;%s;%s" % (stamp, domain, workload.upper(),
                                       selectors, ttl))
    return out


BAD_SPECS = [
    "not a question",
    None,
    17,
    {},
    {"domain": BUCKETS[0], "min_risk": 0},
    {"domain": BUCKETS[0], "min_risk": 0, "count": 5, "extra": 1},
    {"domain": "corp", "min_risk": 0, "count": 5},
    {"domain": "", "min_risk": 0, "count": 5},
    {"domain": BUCKETS[0], "min_risk": 0, "count": 0},
    {"domain": BUCKETS[0], "min_risk": 0, "count": TAKE_MAX + 1},
    {"domain": BUCKETS[0], "min_risk": -1, "count": 5},
    {"domain": BUCKETS[0], "min_risk": FLOOR_MAX + 1, "count": 5},
    {"domain": BUCKETS[0], "min_risk": True, "count": 5},
    {"domain": BUCKETS[0], "min_risk": 0, "count": True},
    {"domain": 7, "min_risk": 0, "count": 5},
]



def test_batch_reports_clean_and_broken_lines():
    lines = make_lines(11, 46) + bad_lines()
    state = pipeline.build(lines)
    report = pipeline.summarize(state)
    assert report["accepted"] == 46
    assert report["rejected"] == len(bad_lines())
    assert report["records"] == 46
    assert sum(report["reject_reasons"].values()) == len(bad_lines())


def test_hit_shape_and_ranking():
    lines = make_lines(12, 104) + bad_lines()
    state = pipeline.build(lines)
    assert pipeline.summarize(state)["rejected"] == len(bad_lines())
    spec = spec_at(BUCKETS[0], 0, 5)
    answer = pipeline.search(state, spec)
    assert answer["ok"] is True
    hits = answer["hits"]
    assert isinstance(hits, list)
    assert 0 < len(hits) <= 5
    for hit in hits:
        assert set(hit) == HIT_KEYS
        assert isinstance(hit["id"], int) and not isinstance(hit["id"], bool)
        assert isinstance(hit["stamp"], int)
        assert isinstance(hit[VALUE_KEY], int)
        assert bucket_of(hit) == BUCKETS[0]
    order = [order_key(hit) for hit in hits]
    assert order == sorted(order)


def test_bucket_selection_and_order():
    lines = make_lines(13, 152) + bad_lines()
    reference = parse_reference(lines)
    state = pipeline.build(lines)
    assert pipeline.summarize(state)["accepted"] == 152
    assert pipeline.summarize(state)["records"] == 152
    spec = spec_at(BUCKETS[1], FLOORS[0], 8)
    got = [hit["id"] for hit in pipeline.search(state, spec)["hits"]]
    want = [hit["id"] for hit in reference_hits(reference, spec)]
    assert got
    assert got == want
    again = pipeline.search(state, spec)["hits"]
    assert all(hit[VALUE_KEY] >= FLOORS[0] for hit in again)


def test_broken_lines_stay_out_of_the_payload():
    good = make_lines(14, 24)
    lines = good[:12] + bad_lines() + good[12:]
    state = pipeline.build(lines)
    report = pipeline.summarize(state)
    assert report["accepted"] == 24
    assert report["rejected"] == len(bad_lines())
    assert report["records"] == 24
    assert len(state["index"]["records"]) == 24


def test_summary_column_set():
    lines = make_lines(15, 40)
    state = pipeline.build(lines)
    report = pipeline.summarize(state)
    assert set(report) == REPORT_KEYS
    assert report["version"] == "1"
    assert report["accepted"] == 40
    rendered = pipeline.text(state)
    assert json.loads(rendered)["accepted"] == 40
