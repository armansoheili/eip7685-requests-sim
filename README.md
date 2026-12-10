# eip7685-requests-sim

A pure-Python simulator of [EIP-7685](https://eips.ethereum.org/EIPS/eip-7685),
the general-purpose execution-layer request format introduced with Pectra.

The execution layer asks the consensus layer to do things — process a
validator deposit (EIP-6110), a withdrawal/exit request (EIP-7002), or a
consolidation (EIP-7251) — by attaching typed requests to the block.
EIP-7685 defines how those requests are packed and committed to:

- each request is a one-byte type plus a fixed-size payload
  (`0x00` deposit = 192 bytes, `0x01` withdrawal = 76 bytes,
  `0x02` consolidation = 116 bytes);
- same-type payloads are concatenated behind a single type byte, groups
  are ordered by ascending type, and empty groups are omitted;
- the block header commits to the list with
  `requests_hash = sha256(sha256(group_0) + sha256(group_1) + ...)`,
  so an empty list hashes to `sha256(b"")`.

## What's inside

`eip7685.py` (zero dependencies) provides:

- `encode_deposit_request` / `encode_withdrawal_request` /
  `encode_consolidation_request` — byte-exact encoders for the three
  known request types (amounts and the deposit index are little-endian
  uint64, as in the specs);
- `group_requests` — pack `(type, data)` pairs into request groups,
  sorting by type while preserving order within a type;
- `compute_requests_hash` — the header commitment over the groups;
- `parse_group` — split a group back into individual payloads;
- `count_by_type` and `is_valid_grouping` — small inspection helpers.

## Run the tests

```sh
python3 eip7685.py            # runs the doctests
python3 -m doctest eip7685.py  # same, silently on success
```
