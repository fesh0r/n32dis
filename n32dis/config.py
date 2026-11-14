"""Disassembler configuration."""

from dataclasses import dataclass


@dataclass
class Config:
    """Disassembler config dataclass."""

    hexdump: bool = True
    """Include hexdump of data in output."""

    notes: bool = True
    """Include disassembly notes in output."""

    dump_cf: bool = True
    """Include dump of classifications in output."""

    repeat_data_threshold: int | None = 16
    """Minimum count to use repeat data directives"""

    allow_pstrings: bool = False
    """Allow pstrings."""

    allow_multibyte_uninit: bool = True
    """Allow multibyte uninit classifications."""

    allow_multibyte_remaining: bool = True
    """Allow multibyte remaining classifications."""
