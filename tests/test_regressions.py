"""Regression tests for the GRE contract fixes."""

from __future__ import annotations

import pytest

from greencap import batch_check, check_header, check_nesting, encap, parse_gre


def test_short_header_reports_exact_message_without_bytes() -> None:
    with pytest.raises(ValueError) as excinfo:
        parse_gre(b"\x00\x00\x08")
    assert str(excinfo.value) == "gre header too short"


def test_truncated_optional_fields_are_rejected() -> None:
    with pytest.raises(ValueError) as excinfo:
        parse_gre(b"\x80\x00\x08\x00")  # checksum bit, no checksum bytes
    assert str(excinfo.value) == "truncated optional fields"
    with pytest.raises(ValueError):
        parse_gre(b"\x30\x00\x08\x00\x12\x34\x00\x00")  # key/sequence missing


def test_checksum_and_reserved_bytes_move_offset() -> None:
    header = parse_gre(b"\xb0\x00\x08\x00\x12\x34\x00\x00\xde\xad\xbe\xef\x00\x00\x00\x01")
    assert header["checksum"] == 0x1234
    assert header["key"] == 0xDEADBEEF
    assert header["sequence"] == 1


def test_zero_version_only() -> None:
    assert check_header({"flags": 0, "protocol": 0x0800}) == []
    assert check_header({"flags": 7, "protocol": 0x0800}) == ["bad-version:7"]


def test_default_and_custom_protocol_whitelist() -> None:
    assert check_header({"flags": 0, "protocol": 0x6558}) == []
    assert check_header({"flags": 0, "protocol": 0x9999}) == ["bad-protocol:39321"]
    assert check_header(
        {"flags": 0, "protocol": 0x9999}, {"allowed_protocols": [0x9999]}
    ) == []


def test_flag_and_optional_field_checks() -> None:
    assert check_header({"flags": 0x00F8, "protocol": 0x0800}) == ["reserved-flags"]
    assert check_header({"flags": 0x0700, "protocol": 0x0800}) == ["recursion-present"]
    assert check_header({"flags": 0x4000, "protocol": 0x0800}) == ["routing-present"]
    assert check_header(
        {"flags": 0x8000, "protocol": 0x0800, "checksum": 0}
    ) == ["bad-checksum"]
    assert check_header(
        {"flags": 0x8000, "protocol": 0x0800, "checksum": None}
    ) == ["bad-checksum"]
    assert check_header(
        {"flags": 0, "protocol": 0x0800}, {"require_checksum": True}
    ) == ["missing-checksum"]
    assert check_header(
        {"flags": 0x2000, "protocol": 0x0800, "key": None}
    ) == ["missing-key"]
    assert check_header(
        {"flags": 0x1000, "protocol": 0x0800, "sequence": b""}
    ) == ["missing-sequence"]


def test_nesting_reports_per_packet_sorted_lists() -> None:
    deep = [{"protocol": 0x0800}, {"protocol": 0x86DD}, {"protocol": 0x0800}, {"protocol": 0x6558}]
    recurse = [{"protocol": 0x0800}, {"protocol": 0x0800}]
    assert check_nesting([[], deep, recurse], {"max_layers": 3}) == [
        ["empty-packet"],
        ["nesting-too-deep"],
        ["recursive-encapsulation"],
    ]
    assert check_nesting([deep[:3], deep], {"max_layers": 4}) == [[], []]


def test_encap_rejects_unknown_protocol() -> None:
    with pytest.raises(ValueError) as excinfo:
        encap(b"payload", 0x9999)
    assert str(excinfo.value) == "unsupported protocol"
    packet = encap(b"payload", 0x6558)
    assert packet == b"\x00\x00\x65\x58payload"


def test_batch_lists_do_not_share_state() -> None:
    items = [(b"\x00\x00\x08\x00", {}), (b"\x00\x02\x08\x00", {})]
    results = batch_check(items)
    assert results == [[], ["bad-version:2"]]
    results[0].append("sentinel")
    assert batch_check(items)[0] == []


def test_checks_do_not_mutate_input() -> None:
    header = {"version": 0, "flags": 0, "protocol": 0x0800, "checksum": None,
              "key": None, "sequence": None}
    check_header(header, {"allowed_protocols": [0x0800]})
    assert header["flags"] == 0 and header["protocol"] == 0x0800
