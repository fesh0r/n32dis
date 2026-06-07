"""Callbacks for subroutine classification."""

from .base import DisRefABC


def noreturn_sub(address: int, d: DisRefABC) -> int | None:
    """Subroutine callback for noreturn.

    :param address: current pc
    :type address: int
    :param d: disassembler instance
    :type d: DisRefABC
    :return: next pc
    :rtype: int|None
    """
    _ = address
    _ = d
    return None


def pstring_sub(address: int, d: DisRefABC) -> int | None:
    """Subroutine callback for inline pstring.

    :param address: current pc
    :type address: int
    :param d: disassembler instance
    :type d: DisRefABC
    :return: next pc
    :rtype: int|None
    """
    return address + d.make_pstring(address)


def noreturn_pstring_sub(address: int, d: DisRefABC) -> int | None:
    """Subroutine callback for noreturn inline pstring.

    :param address: current pc
    :type address: int
    :param d: disassembler instance
    :type d: DisRefABC
    :return: next pc
    :rtype: int|None
    """
    _ = d.make_pstring(address)
    return None
