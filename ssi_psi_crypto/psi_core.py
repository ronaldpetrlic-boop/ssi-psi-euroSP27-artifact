"""Small paper-conformant PSI API for integration with peer_agent.py."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from .rfc9380_p256 import (
    SUITE_ID,
    deserialize_compressed,
    hash_to_curve,
    random_scalar,
    scalar_mul,
    serialize_compressed,
)


@dataclass(frozen=True)
class SessionKey:
    scalar: int
    suite_id: str = SUITE_ID


def new_session_key() -> SessionKey:
    return SessionKey(random_scalar())


def blind_claims(canonical_claims: Iterable[bytes], key: SessionKey) -> list[bytes]:
    """Hash canonical claims to P-256 and blind them with the session scalar."""
    return [
        serialize_compressed(scalar_mul(hash_to_curve(claim), key.scalar))
        for claim in canonical_claims
    ]


def reexponentiate(serialized_points: Iterable[bytes], key: SessionKey) -> list[bytes]:
    """Validate/decode peer points, re-exponentiate, and return compressed points."""
    result = []
    for raw in serialized_points:
        point = deserialize_compressed(raw)
        result.append(serialize_compressed(scalar_mul(point, key.scalar)))
    return result


def match_indices(ours_reexp: Iterable[bytes], theirs_reexp: Iterable[bytes]) -> list[tuple[int, int]]:
    """Return matching positions after both sides have re-exponentiated."""
    lookup: dict[bytes, list[int]] = {}
    for j, raw in enumerate(theirs_reexp):
        lookup.setdefault(raw, []).append(j)
    matches = []
    for i, raw in enumerate(ours_reexp):
        for j in lookup.get(raw, []):
            matches.append((i, j))
    return matches
