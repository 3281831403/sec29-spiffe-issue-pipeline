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
