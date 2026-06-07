"""RP-side CPCT verification.

The verifier follows the paper flow: it verifies each exact child-set proof
under the freshness-fixed digest anchor, checks child consumption at every
prefix, collects verified MatchNodes, and finally checks result binding.
"""

from __future__ import annotations

from smfresh.cpct.node import CPCTNode, CPCTProof, Embedding, VerificationReport, freeze_prefix
from smfresh.cpct.order import check_canonical_prefix
from smfresh.graph.query import Query
from smfresh.ldr.digest import DigestState
from smfresh.ldr.exact import verify_exact_child_proof


def _fail(msg: str, matches: set[Embedding]) -> VerificationReport:
    return VerificationReport(False, msg, matches)


def _verify_node(digest: DigestState, q: Query, order: tuple[int, ...], node: CPCTNode, matches: set[Embedding]) -> VerificationReport:
    prefix = node.prefix_dict()
    if not check_canonical_prefix(prefix, order):
        return _fail("non-canonical prefix", matches)

    if node.kind == "match":
        if len(prefix) != len(order):
            return _fail("match node is not complete", matches)
        if node.exact is not None or node.children:
            return _fail("match node carries unexpected proof or children", matches)
        matches.add(node.prefix)
        return VerificationReport(True, match_set=matches)

    if len(prefix) >= len(order):
        return _fail("non-terminal node at terminal depth", matches)
    expected_next = order[len(prefix)]
    if node.next_u != expected_next:
        return _fail("wrong next query vertex", matches)
    if node.exact is None:
        return _fail("missing exact child-set proof", matches)
    if dict(node.exact.prefix) != prefix or node.exact.next_u != expected_next:
        return _fail("exact proof is not bound to node prefix", matches)
    if not verify_exact_child_proof(digest, q, node.exact):
        return _fail("exact child-set proof rejected", matches)

    c_set = {int(v) for v in node.exact.c_set}
    child_keys = {int(v) for v in node.children}

    if node.kind == "pruned":
        if c_set:
            return _fail("pruned node exposes nonempty child set", matches)
        if node.children:
            return _fail("pruned node has children", matches)
        return VerificationReport(True, match_set=matches)

    if node.kind != "live":
        return _fail("unknown CPCT node kind", matches)
    if not c_set:
        return _fail("live node has empty child set", matches)
    if child_keys != c_set:
        return _fail("child consumption mismatch", matches)

    for v, child in node.children.items():
        child_prefix = child.prefix_dict()
        expected_prefix = dict(prefix)
        expected_prefix[expected_next] = int(v)
        if child_prefix != expected_prefix:
            return _fail("child prefix does not consume its certified value", matches)
        rep = _verify_node(digest, q, order, child, matches)
        if not rep.ok:
            return rep
    return VerificationReport(True, match_set=matches)


def verify_cpct_proof(digest: DigestState, q: Query, proof: CPCTProof) -> VerificationReport:
    """Verify CPCT node proofs, child consumption, and result binding."""

    if set(proof.order) != set(q.vertices()) or len(proof.order) != q.n:
        return VerificationReport(False, "invalid canonical order")

    matches: set[Embedding] = set()
    rep = _verify_node(digest, q, proof.order, proof.root, matches)
    if not rep.ok:
        return rep

    returned = {tuple(sorted((int(u), int(v)) for u, v in emb)) for emb in proof.results}
    if matches != returned:
        missing = matches - returned
        forged = returned - matches
        return VerificationReport(False, f"result binding failed: missing={len(missing)}, forged={len(forged)}", matches)

    return VerificationReport(True, "accepted", matches)
