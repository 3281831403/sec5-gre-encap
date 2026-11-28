"""Public interface for the sec5-gre-encap exercise."""

from .gre import (
    batch_check,
    check_header,
    check_nesting,
    encap,
    parse_gre,
)

__all__ = [
    "parse_gre",
    "check_header",
    "check_nesting",
    "encap",
    "batch_check",
]