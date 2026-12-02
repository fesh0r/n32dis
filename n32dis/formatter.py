"""Data formatters."""

from typing import TYPE_CHECKING, override

from n32dis.base import FmtStoreABC
from n32dis.util import float_from_bytes, int_from_bytes

if TYPE_CHECKING:
    from n32dis.base import AsmABC, Fmt, MemorySpaceABC


class FmtStore(FmtStoreABC):
    """Class for storing data formats."""

    def __init__(self, *, mem: MemorySpaceABC) -> None:
        """Initialise FmtStore."""
        self._mem: MemorySpaceABC = mem
        """Memory space instance."""
        self._fmt: dict[tuple[int, int | None], Fmt] = {}
        """Dict of data formatters, keyed by address and operand."""

    @override
    def add_fmt(self, a: int, f: Fmt, o: int | None = None) -> None:
        """Add data format hint.

        :param a: address
        :type a: int
        :param f: formatter
        :type f: Fmt
        :param o: operand index
        :type o: int, optional
        """
        self._fmt[(a, o)] = f

    @override
    def get_fmt(self, a: int, o: int | None = None, *, default: Fmt) -> Fmt:
        """Get formatter for address and operand.

        Falls back to address without operand.

        :param a:address
        :type a: int
        :param o: operand index
        :type o: int, optional
        :param default: default formatter
        :type default: Fmt
        :return: formatter
        :rtype: Fmt
        """
        if (a, o) in self._fmt:
            return self._fmt[(a, o)]
        if (a, None) in self._fmt:
            return self._fmt[(a, None)]
        return default


def uhex_fmt(b: bytes, d: AsmABC, *, padded: bool = False) -> str:
    """Format number as unsigned hex.

    :param b: value bytes
    :type b: bytes
    :param d: assembler instance
    :type d: AsmABC
    :param padded: pad output
    :type padded: bool, optional
    :return: formatted data
    :rtype: str
    """
    _ = padded
    assert len(b) in (1, 2, 4)
    v: int = int_from_bytes(b)
    value: str = d.hex(v)
    if padded:
        padding: int = len(b) * 2 + 1
        return value.rjust(padding)
    return value


def uhexf_fmt(b: bytes, d: AsmABC, *, padded: bool = False) -> str:
    """Format number as full unsigned hex.

    :param b: value bytes
    :type b: bytes
    :param d: assembler instance
    :type d: AsmABC
    :param padded: pad output
    :type padded: bool, optional
    :return: formatted data
    :rtype: str
    """
    _ = padded
    assert len(b) in (1, 2, 4)
    v: int = int_from_bytes(b)
    if len(b) == 4:
        return d.hex8(v)
    if len(b) == 2:
        return d.hex4(v)
    return d.hex2(v)


def uint_fmt(b: bytes, d: AsmABC, *, padded: bool = False) -> str:
    """Format number as unsigned hex or decimal if 0-9.

    :param b: value bytes
    :type b: bytes|int
    :param d: assembler instance
    :type d: AsmABC
    :param padded: pad output
    :type padded: bool, optional
    :return: formatted data
    :rtype: str
    """
    assert len(b) in (1, 2, 4)
    v: int = int_from_bytes(b)
    if v >= 10:
        return uhex_fmt(b, d, padded=padded)
    if padded:
        padding: int = len(b) * 2 + 1
        return f"{v:{padding}}"
    return f"{v}"


def uintf_fmt(b: bytes, d: AsmABC, *, padded: bool = False) -> str:
    """Format number as full unsigned hex or decimal if 0-9.

    :param b: value bytes
    :type b: bytes|int
    :param d: assembler instance
    :type d: AsmABC
    :param padded: pad output
    :type padded: bool, optional
    :return: formatted data
    :rtype: str
    """
    assert len(b) in (1, 2, 4)
    v: int = int_from_bytes(b)
    if v >= 10:
        return uhexf_fmt(b, d, padded=padded)
    if padded:
        padding: int = len(b) * 2 + 1
        return f"{v:{padding}}"
    return f"{v}"


def udec_fmt(b: bytes, d: AsmABC, *, padded: bool = False) -> str:
    """Format number as unsigned decimal.

    :param b: value bytes
    :type b: bytes
    :param d: assembler instance
    :type d: AsmABC
    :param padded: pad output
    :type padded: bool, optional
    :return: formatted data
    :rtype: str
    """
    _ = d
    assert len(b) in (1, 2, 4)
    v: int = int_from_bytes(b)
    if padded:
        padding: int
        if len(b) == 4:
            padding = 10
        elif len(b) == 2:
            padding = 5
        else:
            padding = 3
        return f"{v:{padding}}"
    return f"{v}"


def sdec_fmt(b: bytes, d: AsmABC, *, padded: bool = False) -> str:
    """Format number as signed decimal.

    :param b: value bytes
    :type b: bytes
    :param d: assembler instance
    :type d: AsmABC
    :param padded: pad output
    :type padded: bool, optional
    :return: formatted data
    :rtype: str
    """
    _ = d
    assert len(b) in (1, 2, 4)
    v: int = int_from_bytes(b, signed=True)
    if padded:
        padding: int
        if len(b) == 4:
            padding = 10
        elif len(b) == 2:
            padding = 5
        else:
            padding = 3
        return f"{v: {padding}}"
    return f"{v}"


def char_fmt(b: bytes, d: AsmABC, *, padded: bool = False) -> str:
    """Format number as quoted character.

    :param b: value bytes
    :type b: bytes
    :param d: assembler instance
    :type d: AsmABC
    :param padded: pad output
    :type padded: bool, optional
    :return: formatted data
    :rtype: str
    """
    _ = padded
    return d.format_string(b)


def flt_fmt(b: bytes, d: AsmABC, *, padded: bool = False) -> str:
    """Format number as float.

    :param b: value bytes
    :type b: bytes
    :param d: assembler instance
    :type d: AsmABC
    :param padded: pad output
    :type padded: bool, optional
    :return: formatted data
    :rtype: str
    """
    _ = d
    _ = padded
    assert len(b) in (4, 8)
    v: float = float_from_bytes(b)
    # precision: int = len(b) * 2
    if padded:
        padding: int
        if len(b) == 8:
            padding = 20
        else:
            padding = 12
        return f"{v: {padding}}"
        # return f"{v: {padding}.{precision}g}"
    return f"{v}"
    # return f"{v:.{precision}g}"
