"""Public smoke tests for GRE encapsulation checks."""

from __future__ import annotations

import pytest

from greencap import batch_check, check_header, check_nesting, encap


def _header(
    version: int = 0,
    flags: int = 0,
    protocol: int = 0x0800,
    checksum=None,
    key=None,
    sequence=None,
) -> dict:
    return {
        "version": version,
        "flags": flags | version,
        "protocol": protocol,
        "checksum": checksum,
        "key": key,
        "sequence": sequence,
    }


def _layer(protocol: int) -> dict:
    return {"protocol": protocol, "flags": 0}


def test_non_zero_version_is_rejected() -> None:
    assert check_header(_header(version=1)) == ["bad-version:1"]


def test_protocol_outside_policy_is_rejected() -> None:
    header = _header(protocol=0x86DD)
    policy = {"allowed_protocols": [0x0800]}
    assert check_header(header, policy) == ["bad-protocol:34525"]


def test_nesting_depth_is_capped() -> None:
    packet = [_layer(0x0800), _layer(0x86DD), _layer(0x6558), _layer(0x0800)]
    assert check_nesting([packet], {"max_layers": 3}) == [["nesting-too-deep"]]


def test_batch_items_are_independent() -> None:
    items = [(b"\x00\x00\x08\x00", {}), (b"\x00\x02\x08\x00", {})]
    assert batch_check(items) == [[], ["bad-version:2"]]


def test_unknown_protocol_is_not_encapsulated() -> None:
    with pytest.raises(ValueError):
        encap(b"payload", 0x9999)