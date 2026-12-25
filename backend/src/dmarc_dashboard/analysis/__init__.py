"""What the stored reports say: pass and fail, senders, policies, and what needs attention.

Each module's functions take a session and a :class:`Scope` and return frozen dataclasses that
``dataclasses.asdict`` turns into plain values:

* :mod:`.core`: dmarc-report's summary and flags;
* :mod:`.inventory`: the sender inventory and its advice;
* :mod:`.forwarding`: failing mail told apart into forwarding, misconfiguration and spoofing;
* :mod:`.readiness`: whether each domain can tighten its policy;
* :mod:`.coverage`: reporters, subdomain traffic and DKIM selectors;
* :mod:`.trends`: daily series and anomalies;
* :mod:`.mismatch`: the reported policy against the published one.
"""

from .common import Identify, Scope, SenderGuessLike, Thresholds

__all__ = ["Identify", "Scope", "SenderGuessLike", "Thresholds"]
