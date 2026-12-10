"""EIP-7685 general-purpose execution-layer requests, in pure Python.

Pectra added a generic channel for the execution layer (EL) to ask the
consensus layer (CL) to do things: validator deposits (EIP-6110),
withdrawal requests (EIP-7002) and consolidations (EIP-7251) all ride
on it.  EIP-7685 defines the container format:

* every request has a one-byte type and a fixed-size data payload
  (0x00 deposit = 192 bytes, 0x01 withdrawal = 76 bytes,
  0x02 consolidation = 116 bytes);
* requests of the same type are concatenated behind a single type byte,
  groups are ordered by ascending type, and empty groups are omitted;
* the block header commits to the whole list with

      requests_hash = sha256(sha256(group_0) + sha256(group_1) + ...)

  so an empty request list hashes to ``sha256(b"")``.

This module encodes the three known request types, groups and hashes
them exactly as specified, and parses groups back apart.  No
dependencies; run ``python3 -m doctest eip7685.py`` to verify.
"""

from __future__ import annotations

import hashlib
from collections import Counter
from typing import Iterable, Sequence

__all__ = [
    "REQUEST_TYPES",
    "encode_deposit_request",
    "encode_withdrawal_request",
    "encode_consolidation_request",
    "group_requests",
    "compute_requests_hash",
    "parse_group",
    "count_by_type",
    "is_valid_grouping",
]

# type byte -> (name, fixed payload size in bytes)
REQUEST_TYPES: dict[int, tuple[str, int]] = {
    0x00: ("deposit", 192),
    0x01: ("withdrawal", 76),
    0x02: ("consolidation", 116),
}


def _check(name: str, value: bytes, size: int) -> bytes:
    if not isinstance(value, (bytes, bytearray)):
        raise TypeError(f"{name} must be bytes")
    if len(value) != size:
        raise ValueError(f"{name} must be {size} bytes, got {len(value)}")
    return bytes(value)


def _u64le(name: str, value: int) -> bytes:
    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError(f"{name} must be an int")
    if not 0 <= value < 2**64:
        raise ValueError(f"{name} must fit in uint64")
    return value.to_bytes(8, "little")


def encode_deposit_request(
    pubkey: bytes,
    withdrawal_credentials: bytes,
    amount_gwei: int,
    signature: bytes,
    index: int,
) -> bytes:
    """Encode an EIP-6110 deposit request (type 0x00, 192 bytes).

    Layout: pubkey (48) || withdrawal_credentials (32) ||
    amount little-endian uint64 (8) || signature (96) ||
    index little-endian uint64 (8).

    >>> req = encode_deposit_request(b"\\x11" * 48, b"\\x01" + b"\\x22" * 31,
    ...                              32_000_000_000, b"\\x33" * 96, 7)
    >>> len(req)
    192
    >>> req[80:88].hex()          # 32 ETH in gwei, little-endian
    '0040597307000000'
    >>> req[-8:].hex()            # deposit index 7
    '0700000000000000'
    """
    return (
        _check("pubkey", pubkey, 48)
        + _check("withdrawal_credentials", withdrawal_credentials, 32)
        + _u64le("amount_gwei", amount_gwei)
        + _check("signature", signature, 96)
        + _u64le("index", index)
    )


def encode_withdrawal_request(
    source_address: bytes, pubkey: bytes, amount_gwei: int
) -> bytes:
    """Encode an EIP-7002 withdrawal request (type 0x01, 76 bytes).

    Layout: source_address (20) || pubkey (48) ||
    amount little-endian uint64 (8).  An amount of 0 means "full exit".

    >>> req = encode_withdrawal_request(b"\\xaa" * 20, b"\\xbb" * 48, 0)
    >>> len(req)
    76
    >>> req[-8:].hex()
    '0000000000000000'
    """
    return (
        _check("source_address", source_address, 20)
        + _check("pubkey", pubkey, 48)
        + _u64le("amount_gwei", amount_gwei)
    )


def encode_consolidation_request(
    source_address: bytes, source_pubkey: bytes, target_pubkey: bytes
) -> bytes:
    """Encode an EIP-7251 consolidation request (type 0x02, 116 bytes).

    Layout: source_address (20) || source_pubkey (48) ||
    target_pubkey (48).

    >>> req = encode_consolidation_request(b"\\xaa" * 20, b"\\xbb" * 48,
    ...                                    b"\\xcc" * 48)
    >>> len(req)
    116
    >>> req[20], req[68]
    (187, 204)
    """
    return (
        _check("source_address", source_address, 20)
        + _check("source_pubkey", source_pubkey, 48)
        + _check("target_pubkey", target_pubkey, 48)
    )


def group_requests(requests: Iterable[tuple[int, bytes]]) -> list[bytes]:
    """Group ``(type, data)`` requests into EIP-7685 request groups.

    Same-type payloads are concatenated behind one type byte (input
    order preserved within a type), groups come out in ascending type
    order, and types with no requests produce no group.  Payloads of a
    known type must have exactly that type's fixed size.

    >>> dep = encode_deposit_request(b"\\x11" * 48, b"\\x01" + b"\\x00" * 31,
    ...                              32_000_000_000, b"\\x33" * 96, 0)
    >>> wd = encode_withdrawal_request(b"\\xaa" * 20, b"\\xbb" * 48, 0)
    >>> groups = group_requests([(0x01, wd), (0x00, dep), (0x01, wd)])
    >>> [g[0] for g in groups]           # sorted by type, not input order
    [0, 1]
    >>> [len(g) for g in groups]         # 1 + 192, then 1 + 76 + 76
    [193, 153]
    >>> group_requests([])
    []
    """
    by_type: dict[int, list[bytes]] = {}
    for req_type, data in requests:
        if not isinstance(req_type, int) or not 0 <= req_type <= 0xFF:
            raise ValueError(f"request type must be a byte, got {req_type!r}")
        if req_type in REQUEST_TYPES:
            name, size = REQUEST_TYPES[req_type]
            data = _check(f"{name} request data", data, size)
        elif not data:
            raise ValueError("request data must not be empty")
        by_type.setdefault(req_type, []).append(bytes(data))
    return [
        bytes([req_type]) + b"".join(by_type[req_type])
        for req_type in sorted(by_type)
    ]


def compute_requests_hash(requests: Iterable[tuple[int, bytes]]) -> bytes:
    """The header ``requests_hash`` for a list of ``(type, data)`` requests.

    ``sha256(sha256(group_0) + sha256(group_1) + ...)`` over the grouped
    encoding; the empty list hashes to ``sha256(b"")``.

    >>> compute_requests_hash([]).hex()
    'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
    >>> wd = encode_withdrawal_request(b"\\xaa" * 20, b"\\xbb" * 48, 0)
    >>> dep = encode_deposit_request(b"\\x11" * 48, b"\\x01" + b"\\x00" * 31,
    ...                              32_000_000_000, b"\\x33" * 96, 0)
    >>> # input order across types does not matter, grouping sorts it out
    >>> compute_requests_hash([(0x01, wd), (0x00, dep)]) == \\
    ...     compute_requests_hash([(0x00, dep), (0x01, wd)])
    True
    >>> # ...but order within a type does
    >>> wd2 = encode_withdrawal_request(b"\\xaa" * 20, b"\\xbb" * 48, 5)
    >>> compute_requests_hash([(0x01, wd), (0x01, wd2)]) == \\
    ...     compute_requests_hash([(0x01, wd2), (0x01, wd)])
    False
    """
    inner = b"".join(
        hashlib.sha256(group).digest() for group in group_requests(requests)
    )
    return hashlib.sha256(inner).digest()


def parse_group(group: bytes) -> tuple[int, list[bytes]]:
    """Split one request group back into ``(type, [payload, ...])``.

    Only known types can be split, since the payload size is what tells
    where one request ends and the next begins.

    >>> wd = encode_withdrawal_request(b"\\xaa" * 20, b"\\xbb" * 48, 0)
    >>> req_type, payloads = parse_group(group_requests([(0x01, wd)] * 2)[0])
    >>> req_type, len(payloads), payloads[0] == wd
    (1, 2, True)
    >>> parse_group(b"\\x01" + b"\\x00" * 10)
    Traceback (most recent call last):
    ...
    ValueError: withdrawal group payload 10 is not a multiple of 76
    """
    if not group:
        raise ValueError("group must not be empty")
    req_type, payload = group[0], bytes(group[1:])
    if req_type not in REQUEST_TYPES:
        raise ValueError(f"unknown request type 0x{req_type:02x}")
    name, size = REQUEST_TYPES[req_type]
    if not payload or len(payload) % size:
        raise ValueError(
            f"{name} group payload {len(payload)} is not a multiple of {size}"
        )
    return req_type, [payload[i : i + size] for i in range(0, len(payload), size)]


def count_by_type(requests: Iterable[tuple[int, bytes]]) -> dict[int, int]:
    """How many requests of each type are present (types with none omitted).

    >>> wd = encode_withdrawal_request(b"\\xaa" * 20, b"\\xbb" * 48, 0)
    >>> count_by_type([(0x01, wd), (0x01, wd)])
    {1: 2}
    >>> count_by_type([])
    {}
    """
    return dict(sorted(Counter(t for t, _ in requests).items()))


def is_valid_grouping(groups: Sequence[bytes]) -> bool:
    """Whether ``groups`` is a well-formed EIP-7685 grouping.

    Groups must be non-empty, strictly ascending by type byte (so each
    type appears at most once), and every known type's payload must be
    a whole number of fixed-size requests.

    >>> wd = encode_withdrawal_request(b"\\xaa" * 20, b"\\xbb" * 48, 0)
    >>> dep = encode_deposit_request(b"\\x11" * 48, b"\\x01" + b"\\x00" * 31,
    ...                              32_000_000_000, b"\\x33" * 96, 0)
    >>> is_valid_grouping(group_requests([(0x01, wd), (0x00, dep)]))
    True
    >>> is_valid_grouping([])
    True
    >>> is_valid_grouping([b"\\x01" + wd, b"\\x00" + dep])   # wrong order
    False
    >>> is_valid_grouping([b"\\x01" + wd, b"\\x01" + wd])    # type repeated
    False
    >>> is_valid_grouping([b"\\x01"])                        # empty group
    False
    """
    types = []
    for group in groups:
        if len(group) < 2:
            return False
        req_type = group[0]
        if req_type in REQUEST_TYPES:
            _, size = REQUEST_TYPES[req_type]
            if (len(group) - 1) % size:
                return False
        types.append(req_type)
    return types == sorted(set(types))


if __name__ == "__main__":
    import doctest

    results = doctest.testmod()
    print(f"{results.attempted - results.failed}/{results.attempted} doctests passed")
    raise SystemExit(1 if results.failed else 0)
