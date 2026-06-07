"""Fixed directed query templates and label instantiation."""

from __future__ import annotations

from dataclasses import dataclass, replace


@dataclass(frozen=True)
class Query:
    name: str
    n: int
    edges: tuple[tuple[int, int], ...]
    lab: dict[int, str] | None = None

    def vertices(self) -> range:
        return range(1, self.n + 1)


def templates() -> dict[str, Query]:
    """Return Q1--Q8 query templates under the thesis numbering.

    Thesis-facing numbering:
      Q1 = old Q1
      Q2 = old Q8
      Q3 = old Q2
      Q4 = old Q7
      Q5 = old Q3
      Q6 = old Q5
      Q7 = old Q4
      Q8 = old Q6

    Vertices use 1-based query ids matching the paper notation u_1, ...
    """

    return {
        # new Q1 = old Q1
        "Q1": Query("Q1", 3, ((1, 2), (2, 3), (3, 1))),

        # new Q2 = old Q8
        "Q2": Query("Q2", 5, ((1, 2), (1, 3), (1, 4), (1, 5))),

        # new Q3 = old Q2
        "Q3": Query("Q3", 4, ((2, 1), (1, 3), (3, 4), (4, 2), (1, 4), (2, 3))),

        # new Q4 = old Q7
        "Q4": Query("Q4", 5, ((1, 2), (2, 3), (3, 4), (4, 5))),

        # new Q5 = old Q3
        "Q5": Query("Q5", 5, ((3, 1), (4, 1), (3, 4), (3, 2), (2, 5), (5, 3))),

        # new Q6 = old Q5
        "Q6": Query("Q6", 6, ((1, 2), (1, 3), (2, 4), (4, 3), (4, 5), (5, 2), (3, 6), (6, 4))),

        # new Q7 = old Q4
        "Q7": Query(
            "Q7",
            5,
            ((1, 2), (3, 1), (2, 3), (4, 2), (3, 5), (5, 4), (4, 3), (1, 5)),
        ),

        # new Q8 = old Q6
        "Q8": Query(
            "Q8",
            7,
            (
                (1, 2), (1, 3), (2, 3), (2, 4), (2, 5),
                (4, 1), (5, 1), (4, 3), (5, 3), (4, 5),
                (4, 6), (6, 7), (7, 5), (6, 5), (7, 4),
            ),
        ),
    }


def label_query(q: Query, sigma: list[str], rng) -> Query:
    lab = {u: rng.choice(sigma) for u in q.vertices()}
    return replace(q, lab=lab)


def labeled_workload(sigma: list[str], n_per_template: int, rng) -> dict[str, list[Query]]:
    return {name: [label_query(q, sigma, rng) for _ in range(n_per_template)] for name, q in templates().items()}
