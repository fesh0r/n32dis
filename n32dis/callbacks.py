"""Callbacks for subroutine classification."""

from typing import TYPE_CHECKING

from n32dis.commands import make_pstring

if TYPE_CHECKING:
    from n32dis.base import DisRefABC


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
    return address + make_pstring(d, address)


def noreturn_pstring_sub(address: int, d: DisRefABC) -> int | None:
    """Subroutine callback for noreturn inline pstring.

    :param address: current pc
    :type address: int
    :param d: disassembler instance
    :type d: DisRefABC
    :return: next pc
    :rtype: int|None
    """
    _ = make_pstring(d, address)
    return None
