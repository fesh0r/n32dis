"""N32 Disassembly commands."""

from typing import TYPE_CHECKING

from n32dis.base import RefType
from n32dis.classification import CfError
from n32dis.classifications import DWordRelocCf
from n32dis.commands import make_dword, make_string
from n32dis.formatter import udec_fmt
from n32dis.n32.base import N32DisRefABC
from n32dis.util import int_from_bytes

if TYPE_CHECKING:
    from n32dis.base import CfType, DisRefABC
    from n32dis.commands import Cmd2Args, Cmd4Args


def make_fstring(d: DisRefABC, address: Cmd2Args, name: str | None = None) -> int:
    """Make a fstring at address.

    :param d: DisRefABC instance
    :type d: DisRefABC
    :param address: address or tuple
    :type address: Cmd2Args
    :param name: label name
    :type name: str, optional
    :return: length
    :rtype: int
    """
    if isinstance(address, tuple):
        if len(address) == 2:
            address, name = address
        else:
            (address,) = address
    assert isinstance(d, N32DisRefABC)
    msg: str
    cfa: CfType = d.get_cf(address)
    if not isinstance(cfa, DWordRelocCf):
        msg = f"Missing address Reloc in fstring: 0x{address:04X}"
        raise CfError(msg)
    target: int | None = cfa.reloc.target
    if target is None:
        msg = f"Missing address in fstring: 0x{address:04X}"
        raise CfError(msg)
    if d.has_label(address + 4):
        msg = f"Length has label in fstring: 0x{address:04X}"
        raise CfError(msg)
    if not d.is_all_init(address + 4, 4):
        msg = f"Length is UNINIT in fstring: 0x{address:04X}"
        raise CfError(msg)
    if name is not None:
        d.add_label(address, name)
    _ = make_dword(d, address + 4)
    d.add_fmt(address + 4, udec_fmt)
    length: int = int_from_bytes(d.get_bytes(address + 4, 4))
    _ = make_string(d, target, length)
    d.add_reference(target, RefType.DATA, address)
    return 8


def make_indexdata(
    d: DisRefABC, address: Cmd4Args, size: int = 1, address2: int | None = None, name: str | None = None
) -> None:
    """Make an indexdata definition for address.

    :param d: DisRefABC instance
    :type d: DisRefABC
    :param address: referenced address
    :type address: Cmd4Args
    :param size: count of data
    :type size: int, optional
    :param address2: actual address of data
    :type address2: int, optional
    :param name: label name
    :type name: str, optional
    """
    if isinstance(address, tuple):
        if len(address) == 4:
            address, size, address2, name = address
        elif len(address) == 3:
            address, size, address2 = address
        elif len(address) == 2:
            address, size = address
        else:
            (address,) = address
    assert isinstance(d, N32DisRefABC)
    if address2 is None:
        address2 = address
    if name is not None:
        d.add_label(address2, name)
    d.add_indexdata(address, size, address2 - address)


def make_indextarget(
    d: DisRefABC, address: Cmd4Args, address2: int | None = None, operand: int | None = None, name: str | None = None
) -> None:
    """Make an target override for address.

    :param d: DisRefABC instance
    :type d: DisRefABC
    :param address: address of opcode
    :type address: Cmd4Args
    :param address2: actual target address
    :type address2: int, optional
    :param operand: operand index
    :param operand: int, optional
    :param name: label name
    :type name: str, optional
    """
    if isinstance(address, tuple):
        if len(address) == 4:
            address, address2, operand, name = address
        elif len(address) == 3:
            address, address2, operand = address
        elif len(address) == 2:
            address, address2 = address
        else:
            (address,) = address
    assert isinstance(d, N32DisRefABC)
    msg: str
    if address2 is None:
        msg = "Missing address2 in make_indextarget"
        raise CfError(msg)
    if name is not None:
        d.add_label(address2, name)
    d.add_indextarget(address, address2, operand)
