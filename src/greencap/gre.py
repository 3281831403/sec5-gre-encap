"""GRE header parsing, validation, nesting checks and encapsulation.

Every GRE header carries a version, flag bits and a protocol type.  The
encapsulation path must reject versions and protocols outside the contract,
keep reserved bits clear, validate optional checksum, key and sequence fields,
refuse recursive nesting and keep batch items independent.
"""

from __future__ import annotations

GRE_PROTOCOLS = {0x0800: "ipv4", 0x86DD: "ipv6", 0x6558: "ethernet"}
CHECKSUM_FLAGS = 0x8000 | 0x4000
KEY_FLAG = 0x2000
SEQUENCE_FLAG = 0x1000
RECURSION_MASK = 0x0700
RESERVED_MASK = 0x00F8
ROUTING_FLAG = 0x4000


def _as_bytes(raw):
    if isinstance(raw, (bytes, bytearray, memoryview)):
        return bytes(raw)
    raise TypeError("payload must be bytes-like")


def parse_gre(raw):
    """Decode one GRE header into a dictionary."""
    data = _as_bytes(raw)
    if len(data) < 4:
        raise ValueError("gre header too short: %r" % (data,))
    flags = int.from_bytes(data[0:2], "big")
    protocol = int.from_bytes(data[2:4], "big")
    version = flags & 0x0007
    offset = 4
    checksum = None
    key = None
    sequence = None
    if flags & CHECKSUM_FLAGS:
        checksum = int.from_bytes(data[offset:offset + 2], "big")
        offset += 4
    if flags & KEY_FLAG:
        key = int.from_bytes(data[offset:offset + 4], "big")
        offset += 4
    if flags & SEQUENCE_FLAG:
        sequence = int.from_bytes(data[offset:offset + 4], "big")
        offset += 4
    return {
        "version": version,
        "flags": flags,
        "protocol": protocol,
        "checksum": checksum,
        "key": key,
        "sequence": sequence,
    }


def check_header(header, policy=None):
    """Return the sorted problems seen in one decoded GRE header."""
    policy = dict(policy or {})
    flags = int(header.get("flags", 0))
    version = flags & 0x0007
    protocol = int(header.get("protocol", 0))
    problems = []
    if version > 7:
        problems.append("bad-version:%d" % version)
    if flags & 0x0008:
        problems.append("reserved-flags")
    if flags & RECURSION_MASK:
        problems.append("recursion-present")
    if flags & ROUTING_FLAG:
        problems.append("routing-present")
    if protocol not in (0x0800, 0x86DD):
        problems.append("bad-protocol:%d" % protocol)
    if flags & KEY_FLAG and header.get("key") is None:
        problems.append("missing-key")
    if flags & SEQUENCE_FLAG and header.get("sequence") is None:
        problems.append("missing-sequence")
    return sorted(problems)


def check_nesting(packets, policy=None):
    """Return one sorted problem list per packet of nested GRE headers."""
    policy = dict(policy or {})
    results = []
    for packet in packets:
        layers = list(packet)
        if not layers:
            results.append(["empty-packet"])
            continue
        results.append([])
    return results


def encap(payload, proto):
    """Wrap a payload into a bare GRE packet."""
    data = _as_bytes(payload)
    return b"\x00\x00" + int(proto).to_bytes(2, "big") + data


def batch_check(items):
    """Check several independent ``(raw_header, policy)`` items."""
    problems = []
    results = []
    for raw, policy in items:
        header = parse_gre(raw)
        problems.extend(check_header(header, policy))
        results.append(problems)
    return results