"""N32 Disassembly commands."""

from n32dis.dis.base import CfABC, DisRefABC, RefType
from n32dis.dis.classification import CfError, DWordRelocCf
from n32dis.dis.commands import Cmd2Args, Cmd3Args, Cmd4Args, make_dword, make_string

from .base import N32DisRefABC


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
    cfa: CfABC | int | None = d.get_cf(address)
    if not isinstance(cfa, DWordRelocCf):
        msg = f"Missing address Reloc in fstring: 0x{address:04X}"
        raise CfError(msg)
    target: int | None = cfa.reloc.get_address()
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
    length: int = int.from_bytes(d.get_bytes(address + 4, 4), byteorder="little")
    _ = make_string(d, target, length)
    d.add_reference(target, RefType.DATA, address)
    return 8


def make_abs_constant(d: DisRefABC, address: Cmd2Args, name: str | None = None) -> None:
    """Add a label.

    :param d: DisRefABC instance
    :type d: DisRefABC
    :param address: address or tuple
    :type address: Cmd2Args
    :param name: entry name
    :type name: str, optional
    """
    assert isinstance(d, N32DisRefABC)
    if isinstance(address, tuple):
        if len(address) == 2:
            address, name = address
        else:
            (address,) = address
    _ = d.make_abs_constant(address, name=name)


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


def make_indextarget(d: DisRefABC, address: Cmd3Args, address2: int | None = None, name: str | None = None) -> None:
    """Make an target override for address.

    :param d: DisRefABC instance
    :type d: DisRefABC
    :param address: address of CASE opcode
    :type address: Cmd4Args
    :param address2: actual target address
    :type address2: int, optional
    :param name: label name
    :type name: str, optional
    """
    if isinstance(address, tuple):
        if len(address) == 3:
            address, address2, name = address
        elif len(address) == 2:
            address, address2 = address
        else:
            (address,) = address
    assert isinstance(d, N32DisRefABC)
    if address2 is None:
        address2 = address
    if name is not None:
        d.add_label(address2, name)
    d.add_indextarget(address, address2)
