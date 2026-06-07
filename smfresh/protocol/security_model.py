from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class SecurityGameSpec:
    name: str
    adversary_goal: str
    verifier_rejects_by: tuple[str, ...]
    reduction_terms: tuple[str, ...]


FRESHNESS_GAME = SecurityGameSpec(
    name="FreshnessGame",
    adversary_goal="RP accepts a VO not anchored to the latest DO-authorized state header.",
    verifier_rejects_by=(
        "bulletin-board latest timestamp check",
        "BLS-style state authorization verification",
        "fixed setup/layout/session binding",
    ),
    reduction_terms=(
        "BLS unforgeability",
        "bulletin-board non-rollback",
    ),
)

RESULT_SOUNDNESS_GAME = SecurityGameSpec(
    name="ResultSoundnessGame",
    adversary_goal="RP accepts forged or incomplete query results.",
    verifier_rejects_by=(
        "KZG-HVC coordinate opening",
        "LogUp exact child-set proof",
        "CPCT child consumption",
        "MatchNode/result binding",
        "query/session transcript binding",
    ),
    reduction_terms=(
        "KZG opening soundness",
        "LogUp exact-set soundness",
        "multi-point LogUp collision bound",
        "canonical encoding collision resistance",
    ),
)


def security_games() -> tuple[SecurityGameSpec, ...]:
    return (FRESHNESS_GAME, RESULT_SOUNDNESS_GAME)
