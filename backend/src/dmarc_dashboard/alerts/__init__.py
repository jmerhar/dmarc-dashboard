"""Alerts: conditions worth a person's attention, kept while they last and notified once.

Each evaluation gathers every condition that holds now (:mod:`.conditions`) and reconciles the
``alert`` table with them (:func:`reconcile`): a new condition opens an alert, one that still
holds keeps its alert open (or acknowledged) and refreshes it, one that no longer holds resolves
its alert, and one that returns reopens it. New alerts go out as one notification per evaluation,
and alerts that failed to go out are tried again at the next.
"""

from __future__ import annotations

from .engine import Condition, evaluate, reconcile

__all__ = ["Condition", "evaluate", "reconcile"]
