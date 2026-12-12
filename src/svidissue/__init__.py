"""SVID issuance review.

Stages pass plain dicts.  These shapes are the frozen contract:

    Record = {"id": int, "stamp": int, "domain": str, "workload": str,
              "selectors": str, "ttl": int, "risk": int}
    Hit    = {"id": int, "stamp": int, "domain": str, "workload": str,
              "ttl": int, "risk": int}
    Spec   = {"domain": str, "min_risk": int, "count": int}

``selectors`` is a ``+`` joined run of ``key:value`` attestation facts, or ``-``
when the workload attested with none.  ``risk`` grows with a lifetime outside
the sane window, a root uid among the selectors, a container image selector, a
workload that attested with a single fact, the anonymous default workload and
a cloud role selector.

Every stage charges abstract units for the items it touches.  A caller may hand
in a :class:`Budget`; without one the stage charges a throw-away Budget, so
accounting never survives a call and two runs of the same batch read the same."""

from __future__ import annotations

__all__ = ["Budget", "__version__"]

__version__ = "1"

# Intake limits, shared by the parser and the query side so one definition of
# "a well formed value" serves both directions of the pipeline.
STAMP_LO = 1600000000
STAMP_HI = 1900000000
STAMP_DIGITS = 10
RISK_MAX = 70
RISK_MIN = 0
TTL_LO = 60
TTL_HI = 86400
TTL_DIGITS = 5
LONG_TTL = 43200
MID_TTL = 21600
SHORT_TTL = 300
TAKE_MAX = 26
KEYS = ("k8s", "unix", "docker", "aws")

# A refused intake line carries one of exactly these reasons.  The order is the
# order the parser tests them in, and the report counts every one of them.
REASONS = ("bad_fields", "bad_stamp", "bad_domain",
           "bad_workload", "bad_selectors", "bad_ttl")


class Budget:
    """Accumulates abstract work units for the stages that touch items."""

    __slots__ = ("units",)

    def __init__(self):
        self.units = 0

    def spend(self, amount=1):
        amount = int(amount)
        if amount > 0:
            self.units += amount

    def clear(self):
        self.units = 0

    def __repr__(self):  # pragma: no cover - debugging aid
        return "Budget(units=%d)" % self.units
