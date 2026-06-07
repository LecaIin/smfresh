"""Directed labeled graph model shared by business and system records."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, Iterator, Literal

Kind = Literal["biz", "sys"]


@dataclass(frozen=True)
class Edge:
    """Directed edge record."""

    src: int
    dst: int
    kind: Kind = "biz"

    def key(self) -> tuple[int, int]:
        return (self.src, self.dst)


@dataclass
class Graph:
    """Mutable directed graph with vertex labels and record namespaces.

    Business records and time-associated system records are stored in the same
    object so later LDR updates can commit both through one digest-delta vector.
    """

    lab: dict[int, str] = field(default_factory=dict)
    v_kind: dict[int, Kind] = field(default_factory=dict)
    out: dict[int, set[int]] = field(default_factory=dict)
    inn: dict[int, set[int]] = field(default_factory=dict)
    e_kind: dict[tuple[int, int], Kind] = field(default_factory=dict)

    def add_v(self, v: int, label: str = "U", kind: Kind = "biz") -> None:
        if v not in self.lab:
            self.lab[v] = label
            self.v_kind[v] = kind
            self.out[v] = set()
            self.inn[v] = set()
        else:
            self.lab[v] = label
            self.v_kind[v] = kind

    def del_v(self, v: int) -> None:
        if v not in self.lab:
            return
        for w in list(self.out.get(v, ())):
            self.del_e(v, w)
        for u in list(self.inn.get(v, ())):
            self.del_e(u, v)
        self.lab.pop(v, None)
        self.v_kind.pop(v, None)
        self.out.pop(v, None)
        self.inn.pop(v, None)

    def add_e(self, src: int, dst: int, kind: Kind = "biz") -> None:
        if src not in self.lab:
            self.add_v(src, kind=kind)
        if dst not in self.lab:
            self.add_v(dst, kind=kind)
        self.out[src].add(dst)
        self.inn[dst].add(src)
        self.e_kind[(src, dst)] = kind

    def del_e(self, src: int, dst: int) -> None:
        self.out.get(src, set()).discard(dst)
        self.inn.get(dst, set()).discard(src)
        self.e_kind.pop((src, dst), None)

    def has_e(self, src: int, dst: int) -> bool:
        return dst in self.out.get(src, ())

    def label(self, v: int) -> str:
        return self.lab[v]

    def outs(self, v: int) -> set[int]:
        return self.out.get(v, set())

    def ins(self, v: int) -> set[int]:
        return self.inn.get(v, set())

    def verts(self, kind: Kind | None = None) -> list[int]:
        if kind is None:
            return list(self.lab)
        return [v for v, k in self.v_kind.items() if k == kind]

    def edges(self, kind: Kind | None = None) -> list[tuple[int, int]]:
        if kind is None:
            return list(self.e_kind)
        return [e for e, k in self.e_kind.items() if k == kind]

    def iter_edges(self, kind: Kind | None = None) -> Iterator[tuple[int, int]]:
        for e, k in self.e_kind.items():
            if kind is None or k == kind:
                yield e

    def edge_cnt(self, kind: Kind | None = None) -> int:
        if kind is None:
            return len(self.e_kind)
        return sum(1 for k in self.e_kind.values() if k == kind)

    def copy(self) -> "Graph":
        g = Graph()
        g.lab = dict(self.lab)
        g.v_kind = dict(self.v_kind)
        g.out = {v: set(ws) for v, ws in self.out.items()}
        g.inn = {v: set(us) for v, us in self.inn.items()}
        g.e_kind = dict(self.e_kind)
        return g

    def merge(self, other: "Graph") -> None:
        for v, label in other.lab.items():
            self.add_v(v, label, other.v_kind[v])
        for (src, dst), kind in other.e_kind.items():
            self.add_e(src, dst, kind)

    def relabel_biz(self, sigma: list[str], rng) -> None:
        for v, k in list(self.v_kind.items()):
            if k == "biz":
                self.lab[v] = rng.choice(sigma)
