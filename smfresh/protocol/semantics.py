"""Declared matching semantics for the SMFresh evaluated instantiation.

This module is the code-level counterpart of the paper's query model.  The
current instantiation is deliberately fixed to directed, single-label,
vertex-labeled, edge-unlabeled, injective, non-induced subgraph matching.  All
candidate-bucket derivation and CPCT child-set formulas route through this
semantic profile so matcher/LDR/CPCT code cannot silently drift to a different
model.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping

from smfresh.graph.query import Query
from smfresh.ldr import buckets as bkt


SEMANTICS_ID = "directed-single-label-vertex-labeled-edge-unlabeled-injective-non-induced"


@dataclass(frozen=True)
class MatchingSemantics:
    directed: bool = True
    vertex_labeled: bool = True
    single_label: bool = True
    edge_labeled: bool = False
    injective: bool = True
    induced: bool = False

    @property
    def identifier(self) -> str:
        return SEMANTICS_ID

    def validate_query(self, q: Query) -> None:
        if self.vertex_labeled and q.lab is None:
            raise ValueError("SMFresh evaluated instantiation requires vertex-labeled queries")
        if q.lab is not None:
            missing = set(q.vertices()) - set(q.lab)
            if missing:
                raise ValueError(f"query is missing labels for vertices: {sorted(missing)}")
        # The Query object stores directed ordered edges.  Non-induced semantics
        # needs only query-edge presence; it does not require non-edge absence.

    def required_buckets(self, q: Query, prefix: Mapping[int, int], next_u: int) -> tuple[str, ...]:
        self.validate_query(q)
        return tuple(bkt.required_buckets(q, prefix, next_u))

    def raw_intersection(self, bucket_map: bkt.BucketMap, keys: tuple[str, ...]) -> set[int]:
        return bkt.raw_intersection(bucket_map, list(keys))

    def used(self, prefix: Mapping[int, int]) -> set[int]:
        return bkt.used(prefix)

    def split_child_set(self, bucket_map: bkt.BucketMap, q: Query, prefix: Mapping[int, int], next_u: int) -> tuple[set[int], set[int], set[int], tuple[str, ...]]:
        """Return (C_t, U_t, I_t, ReqBkt) under the declared semantics.

        I_t is the pure bucket intersection.  Under injective semantics, legal
        children exclude data vertices already used in the prefix; those used
        but bucket-valid values are placed in U_t so the verifier can check the
        split locally while still proving the pure set-intersection statement.
        """

        keys = self.required_buckets(q, prefix, next_u)
        inter = self.raw_intersection(bucket_map, keys)
        used_vals = self.used(prefix)
        if self.injective:
            c_set = inter - used_vals
            u_set = inter & used_vals
        else:
            c_set = set(inter)
            u_set = set()
        return c_set, u_set, set(inter), keys


DEFAULT_SEMANTICS = MatchingSemantics()


def default_semantics() -> MatchingSemantics:
    return DEFAULT_SEMANTICS


def semantics_id() -> str:
    return DEFAULT_SEMANTICS.identifier
