"""Protocol-level setup, semantics, and canonical plan helpers.

This package keeps imports lazy to avoid cycles between CPCT proof objects and
semantic helpers.  Import concrete helpers from their submodules, e.g.
``smfresh.protocol.semantics`` or ``smfresh.protocol.plan``.
"""

__all__ = []
