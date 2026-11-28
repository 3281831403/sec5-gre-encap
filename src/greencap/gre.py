"""GRE header parsing, validation, nesting checks and encapsulation.

Every GRE header carries a version, flag bits and a protocol type.  The
encapsulation path must reject versions and protocols outside the contract,
keep reserved bits clear, validate optional checksum, key and sequence fields,
refuse recursive nesting and keep batch items independent.
"""

from __future__ import annotations

GRE_PROTOCOLS = {0x0800: "ipv4", 0x86DD: "ipv6", 0x6558: "ethernet"}
DEFAULT_PROTOCOLS = frozenset(GRE_PROTOCOLS)

VERSION_MASK = 0x0007
RESERVED_MASK = 0x00F8
RECURSION_MASK = 0x0700
CHECKSUM_BIT = 0x8000
ROUTING_FLAG = 0x4000
CHECKSUM_FLAGS = CHECKSUM_BIT | ROUTING_FLAG
KEY_FLAG = 0x2000
SEQUENCE_FLAG = 0x1000

_OPTIONAL_TRUNCATED = "truncated optional fields"


def _as_bytes(raw):
    if isinstance(raw, (bytes, bytearray, memoryview)):
        return bytes(raw)
    raise TypeError("payload must be bytes-like")


def _empty(value):
    """True when an optional field carries no value at all."""
    if value is None:
        return True
    if isinstance(value, (bytes, bytearray, memoryview, str)):
        return len(value) == 0
    return False


def _allowed_protocols(policy):
    allowed = policy.get("allowed_protocols")
    if allowed is None:
        return DEFAULT_PROTOCOLS
    return frozenset(int(proto) for proto in allowed)


def parse_gre(raw):
    """Decode one GRE header into a dictionary.

    The first two bytes are flags/version, the next two the protocol type; both
    are decoded big-endian.  Optional checksum (+reserved), key and sequence
    fields follow the base header and move the offset forward as they appear.

    A header shorter than four bytes raises ``gre header too short``; declaring
    an optional field whose bytes are not present raises
    ``truncated optional fields`` so a partial field is never surfaced as a
    valid value.
    """
    data = _as_bytes(raw)
    if len(data) < 4:
        raise ValueError("gre header too short")
    flags = int.from_bytes(data[0:2], "big")
    protocol = int.from_bytes(data[2:4], "big")
    version = flags & VERSION_MASK
    offset = 4
    checksum = None
    key = None
    sequence = None
    if flags & CHECKSUM_FLAGS:
        # Four bytes: a two byte checksum plus a two byte reserved field.
        if len(data) < offset + 4:
            raise ValueError(_OPTIONAL_TRUNCATED)
        checksum = int.from_bytes(data[offset:offset + 2], "big")
        offset += 4
    if flags & KEY_FLAG:
        if len(data) < offset + 4:
            raise ValueError(_OPTIONAL_TRUNCATED)
        key = int.from_bytes(data[offset:offset + 4], "big")
        offset += 4
    if flags & SEQUENCE_FLAG:
        if len(data) < offset + 4:
            raise ValueError(_OPTIONAL_TRUNCATED)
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
    version = flags & VERSION_MASK
    protocol = int(header.get("protocol", 0))
    allowed = _allowed_protocols(policy)
    problems = []
    if version != 0:
        problems.append("bad-version:%d" % version)
    if flags & RESERVED_MASK:
        problems.append("reserved-flags")
    if flags & RECURSION_MASK:
        problems.append("recursion-present")
    if flags & ROUTING_FLAG:
        problems.append("routing-present")
    if protocol not in allowed:
        problems.append("bad-protocol:%d" % protocol)
    if flags & CHECKSUM_BIT:
        checksum = header.get("checksum")
        if _empty(checksum) or checksum == 0:
            problems.append("bad-checksum")
    if policy.get("require_checksum") and not flags & CHECKSUM_BIT:
        problems.append("missing-checksum")
    if flags & KEY_FLAG and _empty(header.get("key")):
        problems.append("missing-key")
    if flags & SEQUENCE_FLAG and _empty(header.get("sequence")):
        problems.append("missing-sequence")
    return sorted(problems)


def check_nesting(packets, policy=None):
    """Return one sorted problem list per packet of nested GRE headers."""
    policy = dict(policy or {})
    max_layers = int(policy.get("max_layers", 3))
    results = []
    for packet in packets:
        layers = list(packet) if packet is not None else []
        if not layers:
            results.append(["empty-packet"])
            continue
        problems = []
        if len(layers) > max_layers:
            problems.append("nesting-too-deep")
        for previous, current in zip(layers, layers[1:]):
            protocol = int(current.get("protocol", 0))
            if int(previous.get("protocol", 0)) == protocol:
                problems.append("recursive-encapsulation")
                break
        results.append(sorted(problems))
    return results


def encap(payload, proto, policy=None):
    """Wrap a payload into a bare GRE packet."""
    policy = dict(policy or {})
    allowed = _allowed_protocols(policy)
    proto = int(proto)
    if proto not in allowed:
        raise ValueError("unsupported protocol")
    data = _as_bytes(payload)
    return b"\x00\x00" + proto.to_bytes(2, "big") + data


def batch_check(items):
    """Check several independent ``(raw_header, policy)`` items."""
    results = []
    for raw, policy in items:
        header = parse_gre(raw)
        results.append(check_header(header, policy))
    return results
