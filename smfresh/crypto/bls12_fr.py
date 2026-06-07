"""BLS12-381 scalar-field serialization helpers for KZG blobs."""

from __future__ import annotations

# BLS12-381 scalar field order:
# 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001
BLS12_381_FR_MODULUS = int(
    "52435875175126190479447740508185965837690552500527637822603658699938581184513"
)

BYTES_PER_FIELD_ELEMENT = 32
FIELD_ELEMENTS_PER_BLOB = 4096
BYTES_PER_BLOB = BYTES_PER_FIELD_ELEMENT * FIELD_ELEMENTS_PER_BLOB


def fr(x: int) -> int:
    return int(x) % BLS12_381_FR_MODULUS


def int_to_bytes32(x: int) -> bytes:
    x = int(x)
    if x < 0 or x >= BLS12_381_FR_MODULUS:
        raise ValueError("field element outside BLS12-381 scalar field")
    return x.to_bytes(32, "big")


def bytes32_to_int(b: bytes) -> int:
    if len(b) != 32:
        raise ValueError("expected 32 bytes")
    x = int.from_bytes(b, "big")
    if x >= BLS12_381_FR_MODULUS:
        raise ValueError("bytes do not encode a canonical BLS12-381 scalar")
    return x
