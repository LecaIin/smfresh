"""LogUp exact child-set proof generation and verification.

This module follows the proof objects in Section IV-D.3 of the paper.  The CS
returns explicit sets C_t and U_t, HVC-authenticated bucket digest openings,
degree-bounded committed remainder polynomial witnesses, openings of those
remainders and derivatives at the fixed LogUp points, and a Bézout witness over
the same committed remainders.

Stage 25 routes all remainder and Bézout commitments through the polynomial
commitment backend API.  The default backend is deterministic and portable, but
it has the same commit/open/verify shape as a KZG backend, so replacing it with
a real pairing-backed implementation does not change the protocol flow.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping

from smfresh.algebra.bezout import bezout_witness
from smfresh.algebra.field import MOD, inv
from smfresh.algebra.logup import characteristic, logup_vector
from smfresh.algebra.poly import Poly
from smfresh.crypto.poly_commit import PolyCommitment, PolyIdentityProof, default_poly_commit_backend
from smfresh.graph.query import Query
from smfresh.ldr.buckets import active_bucket, used
from smfresh.protocol.semantics import default_semantics
from smfresh.ldr.digest import DigestOpening, DigestState
from smfresh.ldr.logup_ldr import LDRState
from smfresh.vo.proof_objects import (
    BezoutVO,
    BucketOpeningVO,
    DigestConsistencyVO,
    ExactChildSetVO,
    PolyCommitmentVO,
    PolyOpeningVO,
    PolynomialIdentityProofVO,
    RemainderOpeningVO,
    RemainderVO,
)


def _commitment_vo(commitment: PolyCommitment) -> PolyCommitmentVO:
    return PolyCommitmentVO(
        value=int(commitment.value),
        degree_bound=int(commitment.degree_bound),
        backend=str(commitment.backend),
        domain=str(commitment.domain),
    )


def _opening_vo(proof) -> PolyOpeningVO:
    return PolyOpeningVO(
        commitment=int(proof.commitment),
        point=int(proof.point),
        value=int(proof.value),
        kind=str(proof.kind),
        proof=int(proof.witness),
        backend=str(proof.backend),
        domain=str(proof.domain),
    )


def _vo_to_commitment(vo: PolyCommitmentVO) -> PolyCommitment:
    return PolyCommitment(
        value=int(vo.value),
        degree_bound=int(vo.degree_bound),
        backend=str(vo.backend),
        domain=str(vo.domain),
    )


def _identity_proof_vo(proof: PolyIdentityProof) -> PolynomialIdentityProofVO:
    return PolynomialIdentityProofVO(
        backend=str(proof.backend),
        domain=str(proof.domain),
        statement=str(proof.statement),
        target=int(proof.target),
        remainder_commitments=tuple(int(x) for x in proof.remainder_commitments),
        witness_commitments=tuple(int(x) for x in proof.witness_commitments),
        degree_bounds=tuple(int(x) for x in proof.degree_bounds),
        proof=int(proof.proof),
    )


def _vo_to_identity_proof(vo: PolynomialIdentityProofVO) -> PolyIdentityProof:
    return PolyIdentityProof(
        backend=str(vo.backend),
        domain=str(vo.domain),
        statement=str(vo.statement),
        target=int(vo.target),
        remainder_commitments=tuple(int(x) for x in vo.remainder_commitments),
        witness_commitments=tuple(int(x) for x in vo.witness_commitments),
        degree_bounds=tuple(int(x) for x in vo.degree_bounds),
        proof=int(vo.proof),
    )


def _poly_commitment(poly: Poly, degree_bound: int, tag: str = "SMFresh-Remainder") -> int:
    """Backward-compatible commitment value helper.

    Existing profile code and tests may still expect an integer commitment.  The
    integer is now derived through the backend rather than a local hash.
    """

    return int(default_poly_commit_backend().commit(poly, int(degree_bound), tag).value)


def _make_poly_commitment(poly: Poly, degree_bound: int, domain: str) -> PolyCommitment:
    return default_poly_commit_backend().commit(poly, int(degree_bound), str(domain))


def _poly_openings(key: str, poly: Poly, commitment: PolyCommitment, rhos: tuple[int, ...]) -> tuple[RemainderOpeningVO, ...]:
    backend = default_poly_commit_backend()
    der = poly.derivative()
    outs: list[RemainderOpeningVO] = []
    for rho in rhos:
        eval_pf = backend.open_eval(poly, commitment, rho)
        der_pf = backend.open_derivative(poly, commitment, rho)
        chi = int(eval_pf.value)
        der_v = int(der_pf.value)
        if chi == 0:
            raise ZeroDivisionError("LogUp point is a root of a remainder polynomial")
        outs.append(
            RemainderOpeningVO(
                key=str(key),
                rho=int(rho),
                chi_value=chi,
                derivative_value=der_v,
                log_derivative=(der_v * inv(chi)) % MOD,
                chi_opening=_opening_vo(eval_pf),
                derivative_opening=_opening_vo(der_pf),
            )
        )
        # Defensive check during construction; verification repeats this.
        assert chi == poly.eval(rho)
        assert der_v == der.eval(rho)
    return tuple(outs)


@dataclass(frozen=True)
class RemainderEntry:
    r"""Committed remainder polynomial witness for T_i = B_i \ I_t."""

    key: str
    chi_t: Poly
    degree_bound: int = 0
    commitment: int = 0
    openings: tuple[RemainderOpeningVO, ...] = field(default_factory=tuple)
    commitment_vo: PolyCommitmentVO | None = None

    @classmethod
    def create(cls, key: str, chi_t: Poly, rhos: tuple[int, ...], degree_bound: int | None = None) -> "RemainderEntry":
        db = chi_t.deg() if degree_bound is None else int(degree_bound)
        domain = f"SMFresh-Remainder:{key}"
        com = _make_poly_commitment(chi_t, db, domain)
        return cls(
            key=str(key),
            chi_t=chi_t,
            degree_bound=db,
            commitment=int(com.value),
            openings=_poly_openings(key, chi_t, com, rhos),
            commitment_vo=_commitment_vo(com),
        )

    def commitment_handle(self) -> PolyCommitment | None:
        if self.commitment_vo is None:
            return None
        return _vo_to_commitment(self.commitment_vo)

    def verify_commitment(self) -> bool:
        if self.degree_bound < 0:
            return False
        if self.chi_t.deg() > self.degree_bound:
            return False
        expected = _make_poly_commitment(self.chi_t, self.degree_bound, f"SMFresh-Remainder:{self.key}")
        if int(self.commitment) != int(expected.value):
            return False
        if self.commitment_vo is None:
            return False
        return self.commitment_vo == _commitment_vo(expected)


@dataclass
class ExactChildProof:
    """Node-level exact child-set VO carried by a CPCT node."""

    prefix: dict[int, int]
    next_u: int
    c_set: set[int]
    u_set: set[int]
    openings: dict[str, DigestOpening]
    remainders: dict[str, RemainderEntry]
    bezout: list[Poly]
    required_keys: tuple[str, ...] = ()
    digest_checks: tuple[DigestConsistencyVO, ...] = ()
    bezout_vo: BezoutVO | None = None

    @property
    def i_set(self) -> set[int]:
        return set(self.c_set) | set(self.u_set)

    def as_exact_child_set_vo(self) -> ExactChildSetVO:
        bucket_vos = tuple(
            BucketOpeningVO(key=k, digest_values=tuple(int(x) for x in self.openings[k].values))
            for k in sorted(self.openings)
        )
        rem_vos = tuple(
            RemainderVO(
                key=k,
                degree_bound=int(rem.degree_bound),
                commitment=int(rem.commitment),
                poly=rem.chi_t,
                commitment_vo=rem.commitment_vo,
            )
            for k, rem in sorted(self.remainders.items())
        )
        rem_openings: list[RemainderOpeningVO] = []
        for _, rem in sorted(self.remainders.items()):
            rem_openings.extend(rem.openings)
        return ExactChildSetVO(
            prefix=tuple(sorted((int(u), int(v)) for u, v in self.prefix.items())),
            next_u=int(self.next_u),
            c_set=tuple(sorted(int(x) for x in self.c_set)),
            u_set=tuple(sorted(int(x) for x in self.u_set)),
            required_buckets=tuple(self.required_keys or sorted(self.openings)),
            bucket_openings=bucket_vos,
            remainders=rem_vos,
            remainder_openings=tuple(rem_openings),
            digest_consistency=tuple(self.digest_checks),
            bezout=self.bezout_vo,
        )


def _make_digest_checks(
    key: str,
    bucket_digest: tuple[int, ...],
    intersection_digest: tuple[int, ...],
    remainder_digest: tuple[int, ...],
    rhos: tuple[int, ...],
    remainder_commitment: int,
) -> tuple[DigestConsistencyVO, ...]:
    return tuple(
        DigestConsistencyVO(
            key=str(key),
            rho=int(rho),
            bucket_digest=int(db),
            intersection_digest=int(di),
            remainder_digest=int(dt),
            remainder_commitment=int(remainder_commitment),
        )
        for rho, db, di, dt in zip(rhos, bucket_digest, intersection_digest, remainder_digest)
    )


def _remainder_characteristic(ldr: LDRState, key: str, bucket: set[int], i_set: set[int]) -> Poly:
    """Build chi_T for T=B\I with the cheaper of two equivalent routes.

    If the explicit remainder is small, constructing it directly is cheapest.
    If the remainder is large but I is small, reuse the cached bucket polynomial
    chi_B and divide by chi_I, exactly matching chi_B=chi_I*chi_T in the paper.
    """

    t_i = bucket - i_set
    if len(t_i) <= len(i_set):
        return characteristic(t_i)

    chi_b = ldr.bucket_characteristic(key)
    chi_i = characteristic(i_set)
    q_t, rem = chi_b.divmod(chi_i)
    if not rem.is_zero():
        raise ValueError(f"non-exact remainder quotient for bucket {key!r}")
    return q_t


def make_exact_child_proof(ldr: LDRState, digest: DigestState, q: Query, prefix: Mapping[int, int], next_u: int) -> ExactChildProof:
    """CS-side proof generation for one CPCT node."""

    c_set, u_set, i_set, keys = default_semantics().split_child_set(ldr.buckets, q, prefix, next_u)
    from smfresh.ldr.buckets import ChildRelation
    rel = ChildRelation(dict(prefix), next_u, list(keys), c_set, u_set, i_set)
    openings: dict[str, DigestOpening] = {}
    remainders: dict[str, RemainderEntry] = {}
    rem_polys: list[Poly] = []
    # The digest state already caches every vertex contribution vector.  Using
    # it here avoids repeating field inversions at every CPCT prefix node.
    d_i = digest.digest_of_set(rel.i_set)
    digest_checks: list[DigestConsistencyVO] = []

    for key in rel.keys:
        b = active_bucket(ldr.buckets, key)
        t_i = b - rel.i_set
        chi_t = _remainder_characteristic(ldr, key, b, rel.i_set)
        rem = RemainderEntry.create(key, chi_t, digest.rhos, degree_bound=len(t_i))
        opening = digest.open_bucket(key)
        d_t = tuple(op.log_derivative for op in rem.openings)

        openings[key] = opening
        remainders[key] = rem
        rem_polys.append(chi_t)
        digest_checks.extend(_make_digest_checks(key, opening.values, d_i, d_t, digest.rhos, rem.commitment))

    ws = bezout_witness(rem_polys)
    backend = default_poly_commit_backend()
    witness_commitments = []
    witness_commitment_vos = []
    witness_handles = []
    remainder_handles = []
    for key in rel.keys:
        handle = remainders[key].commitment_handle()
        if handle is None:
            raise ValueError("missing committed remainder handle")
        remainder_handles.append(handle)
    for idx, w in enumerate(ws):
        db = max(w.deg(), 0)
        com = _make_poly_commitment(w, db, f"SMFresh-Bezout:{idx}")
        witness_handles.append(com)
        witness_commitments.append(int(com.value))
        witness_commitment_vos.append(_commitment_vo(com))
    identity = backend.prove_bezout_identity(
        tuple(rem_polys),
        tuple(remainder_handles),
        tuple(ws),
        tuple(witness_handles),
        domain="SMFresh-BezoutIdentity",
        target=1,
    )
    bez = BezoutVO(
        witness_commitments=tuple(witness_commitments),
        witnesses=tuple(ws),
        witness_commitment_vos=tuple(witness_commitment_vos),
        identity_proof=_identity_proof_vo(identity),
    )
    return ExactChildProof(
        prefix=dict(prefix),
        next_u=next_u,
        c_set=set(rel.c_set),
        u_set=set(rel.u_set),
        openings=openings,
        remainders=remainders,
        bezout=list(ws),
        required_keys=tuple(rel.keys),
        digest_checks=tuple(digest_checks),
        bezout_vo=bez,
    )


def _verify_remainder_openings(rem: RemainderEntry, rhos: tuple[int, ...]) -> bool:
    if not rem.verify_commitment():
        return False
    if len(rem.openings) != len(rhos):
        return False

    backend = default_poly_commit_backend()
    commitment = rem.commitment_handle()
    if commitment is None:
        return False

    der = rem.chi_t.derivative()
    for got, rho in zip(rem.openings, rhos):
        if got.key != rem.key or int(got.rho) != int(rho):
            return False
        chi = rem.chi_t.eval(rho)
        der_v = der.eval(rho)
        if got.chi_value != chi or got.derivative_value != der_v:
            return False
        if chi == 0:
            return False
        if got.log_derivative != (der_v * inv(chi)) % MOD:
            return False
        if got.chi_opening is None or got.derivative_opening is None:
            return False
        # Verify that both openings refer to the same committed remainder.
        eval_pf = got.chi_opening
        der_pf = got.derivative_opening
        from smfresh.crypto.poly_commit import PolyOpeningProof

        eval_handle = PolyOpeningProof(
            commitment=eval_pf.commitment,
            point=eval_pf.point,
            value=eval_pf.value,
            kind=eval_pf.kind,
            witness=eval_pf.proof,
            backend=eval_pf.backend,
            domain=eval_pf.domain,
        )
        der_handle = PolyOpeningProof(
            commitment=der_pf.commitment,
            point=der_pf.point,
            value=der_pf.value,
            kind=der_pf.kind,
            witness=der_pf.proof,
            backend=der_pf.backend,
            domain=der_pf.domain,
        )
        if not backend.verify_opening(commitment, rho, chi, eval_handle, "eval"):
            return False
        if not backend.verify_opening(commitment, rho, der_v, der_handle, "derivative"):
            return False
    return True


def _verify_digest_checks(
    checks: tuple[DigestConsistencyVO, ...],
    key: str,
    bucket_digest: tuple[int, ...],
    intersection_digest: tuple[int, ...],
    remainder_digest: tuple[int, ...],
    rhos: tuple[int, ...],
    remainder_commitment: int,
) -> bool:
    expected = _make_digest_checks(key, bucket_digest, intersection_digest, remainder_digest, rhos, remainder_commitment)
    if checks:
        relevant = tuple(c for c in checks if c.key == key)
        return relevant == expected
    return False


def verify_exact_child_proof(digest: DigestState, q: Query, proof: ExactChildProof) -> bool:
    """RP-side verification of one exact child-set proof."""

    prefix = dict(proof.prefix)
    keys = tuple(default_semantics().required_buckets(q, prefix, proof.next_u))
    if set(proof.openings) != set(keys) or set(proof.remainders) != set(keys):
        return False
    if proof.required_keys and tuple(proof.required_keys) != keys:
        return False

    c_set = set(proof.c_set)
    u_set = set(proof.u_set)
    used_vals = used(prefix)
    if c_set & used_vals:
        return False
    if not u_set <= used_vals:
        return False
    if c_set & u_set:
        return False

    i_set = c_set | u_set
    d_i = logup_vector(i_set, digest.rhos)

    rem_polys: list[Poly] = []
    for key in keys:
        opening = proof.openings[key]
        if opening.key != key:
            return False
        if opening.values != digest.digest(key):
            return False

        rem = proof.remainders[key]
        if rem.key != key:
            return False
        if not _verify_remainder_openings(rem, digest.rhos):
            return False
        rem_polys.append(rem.chi_t)

        d_t = tuple(op.log_derivative for op in rem.openings)
        if not _verify_digest_checks(proof.digest_checks, key, opening.values, d_i, d_t, digest.rhos, rem.commitment):
            return False
        for lhs, a, b in zip(opening.values, d_i, d_t):
            if (lhs - a - b) % MOD != 0:
                return False

    if proof.bezout_vo is not None:
        if tuple(proof.bezout) != tuple(proof.bezout_vo.witnesses):
            return False
        expected_vals = []
        expected_vos = []
        witness_handles = []
        for idx, w in enumerate(proof.bezout):
            db = max(w.deg(), 0)
            com = _make_poly_commitment(w, db, f"SMFresh-Bezout:{idx}")
            witness_handles.append(com)
            expected_vals.append(int(com.value))
            expected_vos.append(_commitment_vo(com))
        if tuple(proof.bezout_vo.witness_commitments) != tuple(expected_vals):
            return False
        if proof.bezout_vo.witness_commitment_vos and tuple(proof.bezout_vo.witness_commitment_vos) != tuple(expected_vos):
            return False
        if proof.bezout_vo.identity_proof is None:
            return False
        remainder_handles = []
        for key in keys:
            handle = proof.remainders[key].commitment_handle()
            if handle is None:
                return False
            remainder_handles.append(handle)
        backend = default_poly_commit_backend()
        if not backend.verify_bezout_identity(
            tuple(remainder_handles),
            tuple(witness_handles),
            tuple(proof.bezout),
            _vo_to_identity_proof(proof.bezout_vo.identity_proof),
            target=1,
            remainder_polys=tuple(rem_polys),
        ):
            return False
    else:
        return False

    # The protocol-facing acceptance condition is the committed identity proof
    # above, bound to the same remainder commitments used in digest consistency.
    # We intentionally do not accept via a separate transparent fallback.
    return True
