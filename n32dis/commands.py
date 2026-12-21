"""Disassembly commands."""

from typing import TYPE_CHECKING

from n32dis.base import RefType
from n32dis.classification import CfError
from n32dis.classifications import (
    AddressCf,
    AlignCf,
    ByteCf,
    ByteUninitCf,
    DoubleCf,
    DoubleUninitCf,
    DWordCf,
    DWordRelocCf,
    DWordUninitCf,
    FloatCf,
    FloatUninitCf,
    JumptableCf,
    OffsetDataCf,
    OffsetJumptableCf,
    PStringCf,
    SkipCf,
    StringCf,
    WordCf,
    WordUninitCf,
)
from n32dis.util import round_up

if TYPE_CHECKING:
    from n32dis.base import DisRefABC, RelocABC

    type Cmd2Args = int | tuple[int, str] | tuple[int]
    type Cmd3Args = int | tuple[int, int, str] | tuple[int, int] | tuple[int]
    type Cmd4Args = int | tuple[int, int, int, str] | tuple[int, int, int] | tuple[int, int] | tuple[int]


def make_entry(d: DisRefABC, address: Cmd2Args, name: str | None = None) -> None:
    """Add entry point.

    :param d: DisRefABC instance
    :type d: DisRefABC
    :param address: address or tuple
    :type address: Cmd2Args
    :param name: entry name
    :type name: str, optional
    """
    if isinstance(address, tuple):
        if len(address) == 2:
            address, name = address
        else:
            (address,) = address
    if name is not None:
        d.add_label(address, name)
    d.add_reference(address, RefType.JSR)
    d.add_entry(address)


def make_nonentry(d: DisRefABC, address: int) -> None:
    """Add nonentry point.

    :param d: DisRefABC instance
    :type d: DisRefABC
    :param address: nonentry address
    :type address: int
    """
    d.add_nonentry(address)


def make_label(d: DisRefABC, address: Cmd2Args, name: str | None = None) -> None:
    """Add a label.

    :param d: DisRefABC instance
    :type d: DisRefABC
    :param address: address or tuple
    :type address: Cmd2Args
    :param name: entry name
    :type name: str, optional
    """
    if isinstance(address, tuple):
        if len(address) == 2:
            address, name = address
        else:
            (address,) = address
    if name is not None:
        d.add_label(address, name)
    d.add_reference(address, RefType.DATA)


def make_optional_label(d: DisRefABC, address: Cmd2Args, name: str | None = None) -> None:
    """Add an optional label.

    Will only be included if referenced.

    :param d: DisRefABC instance
    :type d: DisRefABC
    :param address: address or tuple
    :type address: Cmd2Args
    :param name: entry name
    :type name: str
    """
    if isinstance(address, tuple):
        if len(address) == 2:
            address, name = address
        else:
            (address,) = address
    msg: str
    if name is None:
        msg = "Name required for make_optional_label"
        raise CfError(msg)
    d.add_label(address, name)


def make_offset_label(d: DisRefABC, address: Cmd3Args, base: int | None = None, name: str | None = None) -> None:
    """Add an offset label.

    :param d: DisRefABC instance
    :type d: DisRefABC
    :param address: address or tuple
    :type address: Cmd3Args
    :param base: base address
    :param base: int, optional
    :param name: entry name
    :type name: str, optional
    """
    if isinstance(address, tuple):
        if len(address) == 3:
            address, base, name = address
        elif len(address) == 2:
            address, base = address
        else:
            (address,) = address
    assert base is not None
    d.add_offset_label(address, base, name)


def make_byte(d: DisRefABC, address: Cmd3Args, count: int = 1, name: str | None = None) -> int:
    """Make a byte classification.

    :param d: DisRefABC instance
    :type d: DisRefABC
    :param address: address or tuple
    :type address: Cmd3Args
    :param count: count
    :type count: int, optional
    :param name: label name
    :type name: str, optional
    :return: length
    :rtype: int
    """
    if isinstance(address, tuple):
        if len(address) == 3:
            address, count, name = address
        elif len(address) == 2:
            address, count = address
        else:
            (address,) = address
    if name is not None:
        d.add_label(address, name)
    length: int = count
    if d.is_all_init(address, length):
        d.add_cf(address, ByteCf(length))
    else:
        d.add_cf(address, ByteUninitCf(length))
    return length


def make_word(d: DisRefABC, address: Cmd3Args, count: int = 1, name: str | None = None) -> int:
    """Make a word classification.

    :param d: DisRefABC instance
    :type d: DisRefABC
    :param address: address or tuple
    :type address: Cmd3Args
    :param count: count
    :type count: int, optional
    :param name: label name
    :type name: str, optional
    :return: length
    :rtype: int
    """
    if isinstance(address, tuple):
        if len(address) == 3:
            address, count, name = address
        elif len(address) == 2:
            address, count = address
        else:
            (address,) = address
    if name is not None:
        d.add_label(address, name)
    length: int = count * 2
    is_init: bool = d.is_all_init(address, length)
    if is_init:
        d.add_cf(address, WordCf(length))
    else:
        d.add_cf(address, WordUninitCf(length))
    return length


def make_dword(d: DisRefABC, address: Cmd3Args, count: int = 1, name: str | None = None) -> int:
    """Make a dword classification.

    :param d: DisRefABC instance
    :type d: DisRefABC
    :param address: address or tuple
    :type address: Cmd3Args
    :param count: count
    :type count: int, optional
    :param name: label name
    :type name: str, optional
    :return: length
    :rtype: int
    """
    if isinstance(address, tuple):
        if len(address) == 3:
            address, count, name = address
        elif len(address) == 2:
            address, count = address
        else:
            (address,) = address
    if name is not None:
        d.add_label(address, name)
    length: int = count * 4
    if d.is_all_init(address, length):
        d.add_cf(address, DWordCf(length))
    else:
        d.add_cf(address, DWordUninitCf(length))
    return length


def make_float(d: DisRefABC, address: Cmd3Args, count: int = 1, name: str | None = None) -> int:
    """Make a float classification.

    :param d: DisRefABC instance
    :type d: DisRefABC
    :param address: address or tuple
    :type address: Cmd3Args
    :param count: count
    :type count: int, optional
    :param name: label name
    :type name: str, optional
    :return: length
    :rtype: int
    """
    if isinstance(address, tuple):
        if len(address) == 3:
            address, count, name = address
        elif len(address) == 2:
            address, count = address
        else:
            (address,) = address
    if name is not None:
        d.add_label(address, name)
    length: int = count * 4
    if d.is_all_init(address, length):
        d.add_cf(address, FloatCf(length))
    else:
        d.add_cf(address, FloatUninitCf(length))
    return length


def make_double(d: DisRefABC, address: Cmd3Args, count: int = 1, name: str | None = None) -> int:
    """Make a double classification.

    :param d: DisRefABC instance
    :type d: DisRefABC
    :param address: address or tuple
    :type address: Cmd3Args
    :param count: count
    :type count: int, optional
    :param name: label name
    :type name: str, optional
    :return: length
    :rtype: int
    """
    if isinstance(address, tuple):
        if len(address) == 3:
            address, count, name = address
        elif len(address) == 2:
            address, count = address
        else:
            (address,) = address
    if name is not None:
        d.add_label(address, name)
    length: int = count * 8
    if d.is_all_init(address, length):
        d.add_cf(address, DoubleCf(length))
    else:
        d.add_cf(address, DoubleUninitCf(length))
    return length


def make_string(d: DisRefABC, address: Cmd3Args, length: int | None = None, name: str | None = None) -> int:
    """Make a string classification.

    :param d: DisRefABC instance
    :type d: DisRefABC
    :param address: address or tuple
    :type address: Cmd3Args
    :param length: length
    :type length: int, optional
    :param name: label name
    :type name: str, optional
    :return: length
    :rtype: int
    """
    if isinstance(address, tuple):
        if len(address) == 3:
            address, length, name = address
        elif len(address) == 2:
            address, length = address
        else:
            (address,) = address
    assert length is not None
    msg: str
    if length < 1:
        msg = f"String empty: 0x{address:04X}"
        raise CfError(msg)
    if name is not None:
        d.add_label(address, name)
    if d.is_all_init(address, length):
        d.add_cf(address, StringCf(length))
    else:
        d.add_cf(address, ByteUninitCf(length))
    return length


def make_pstring(d: DisRefABC, address: Cmd2Args, name: str | None = None) -> int:
    """Make a pascal string classification.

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
    msg: str
    length: int = d.get_byte(address)
    if length < 1:
        msg = f"PString empty: 0x{address:04X}"
        raise CfError(msg)
    if not d.is_all_init(address, length + 1):
        msg = f"PString has UNINIT: 0x{address:04X}:0x{address + length:04X}"
        raise CfError(msg)
    if name is not None:
        d.add_label(address, name)
    d.add_cf(address, PStringCf(length + 1))
    return length + 1


def make_cstring(d: DisRefABC, address: Cmd2Args, name: str | None = None) -> int:
    """Make a c string classification.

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
    msg: str
    length: int = 0
    while True:
        cur_char: int = d.get_byte(address + length)
        length += 1
        if cur_char == 0:
            break
    if length < 2:
        msg = f"CString empty: 0x{address:04X}"
        raise CfError(msg)
    if not d.is_all_init(address, length):
        msg = f"CString has UNINIT: 0x{address:04X}:0x{address + length - 1:04X}"
        raise CfError(msg)
    if name is not None:
        d.add_label(address, name)
    d.add_cf(address, StringCf(length))
    return length


def make_align(d: DisRefABC, address: Cmd3Args, width: int = 4, name: str | None = None) -> int:
    """Make an alignment classification.

    :param d: DisRefABC instance
    :type d: DisRefABC
    :param address: address or tuple
    :type address: Cmd3Args
    :param width: alignment width
    :type width: int, optional
    :param name: label name
    :type name: str, optional
    :return: length
    :rtype: int
    """
    if isinstance(address, tuple):
        if len(address) == 3:
            address, width, name = address
        elif len(address) == 2:
            address, width = address
        else:
            (address,) = address
    msg: str
    if width < 2 or (width & (width - 1)) != 0:
        msg = f"Invalid align width: {width}"
        raise CfError(msg)
    length: int = round_up(address, width) - address
    if length == 0:
        msg = f"Align has no effect: 0x{address:04X}"
        raise CfError(msg)
    if name is not None:
        d.add_label(address, name)
    d.add_cf(address, AlignCf(length, width))
    return length


def make_skip(d: DisRefABC, address: Cmd3Args, length: int | None = None, name: str | None = None) -> int:
    """Make an skip classification.

    :param d: DisRefABC instance
    :type d: DisRefABC
    :param address: address or tuple
    :type address: Cmd3Args
    :param length: skip length
    :type length: int, optional
    :param name: label name
    :type name: str, optional
    :return: length
    :rtype: int
    """
    if isinstance(address, tuple):
        if len(address) == 3:
            address, length, name = address
        elif len(address) == 2:
            address, length = address
        else:
            (address,) = address
    assert length is not None
    if d.is_all_init(address, length):
        if length > 1:
            msg = f"Skip has INIT: 0x{address:04X}:0x{address + length - 1:04X}"
        else:
            msg = f"Skip has INIT: 0x{address:04X}"
        raise CfError(msg)
    if name is not None:
        d.add_label(address, name)
    d.add_cf(address, SkipCf(length))
    return length


def make_reloc(d: DisRefABC, address: int, reloc: RelocABC, name: str | None = None) -> int:
    """Make a DwordReloc classification.

    :param d: DisRefABC instance
    :type d: DisRefABC
    :param address: address
    :type address: int
    :param reloc: relocation instance
    :type reloc: RelocABC
    :param name: label name
    :type name: str, optional
    :return: length
    :rtype: int
    """
    msg: str
    length: int = reloc.width
    if length != 4:
        msg = f"Invalid reloc width: {length}"
        raise CfError(msg)
    if not d.is_all_init(address, length):
        if length > 1:
            msg = f"Reloc has UNINIT: 0x{address:04X}:0x{address + length - 1:04X}"
        else:
            msg = f"Reloc has UNINIT: 0x{address:04X}"
        raise CfError(msg)
    if name is not None:
        d.add_label(address, name)
    d.add_cf(address, DWordRelocCf(reloc))
    return length


def make_offset_data(d: DisRefABC, width: int, address: int, base: int, count: int = 1, name: str | None = None) -> int:
    """Make an offset data classification.

    :param d: DisRefABC instance
    :type d: DisRefABC
    :param width: data width
    :type width: int
    :param address: target address
    :type address: int
    :param base: base address
    :type base: int
    :param count: count
    :type count: int, optional
    :param name: label name
    :type name: str, optional
    :return: length of classification
    :rtype: int
    """
    msg: str
    if width not in {1, 2, 4}:
        msg = f"Invalid width: {width!r}"
        raise CfError(msg)
    length: int = count * width
    if not d.is_all_init(address, length):
        if length > 1:
            msg = f"offset data has UNINIT: 0x{address:04X}:0x{address + length - 1:04X}"
        else:
            msg = f"offset data has UNINIT: 0x{address:04X}"
        raise CfError(msg)
    if name is not None:
        d.add_label(address, name)
    d.add_cf(address, OffsetDataCf(length, width, base))
    return length


def make_offset_jumptable(
    d: DisRefABC, width: int, address: int, base: int, count: int = 1, name: str | None = None
) -> int:
    """Make an offset jumptable classification.

    :param d: DisRefABC instance
    :type d: DisRefABC
    :param width: data width
    :type width: int
    :param address: target address
    :type address: int
    :param base: base address
    :type base: int
    :param count: count
    :type count: int, optional
    :param name: label name
    :type name: str, optional
    :return: length of classification
    :rtype: int
    """
    msg: str
    if width not in {1, 2, 4}:
        msg = f"Invalid width: {width!r}"
        raise CfError(msg)
    length: int = count * width
    if not d.is_all_init(address, length):
        if length > 1:
            msg = f"offset jumptable has UNINIT: 0x{address:04X}:0x{address + length - 1:04X}"
        else:
            msg = f"offset jumptable has UNINIT: 0x{address:04X}"
        raise CfError(msg)
    if name is not None:
        d.add_label(address, name)
    cf: OffsetJumptableCf = OffsetJumptableCf(length, width, base)
    d.add_cf(address, cf)
    a: int | None
    for a in cf.next_pc(d):
        if a is not None:
            d.add_entry(a)
    return length


def make_address(d: DisRefABC, width: int, address: int, count: int = 1, name: str | None = None) -> int:
    """Make an address classification.

    :param d: DisRefABC instance
    :type d: DisRefABC
    :param width: data width
    :type width: int
    :param address: target address
    :type address: int
    :param count: count
    :type count: int, optional
    :param name: label name
    :type name: str, optional
    :return: length of classification
    :rtype: int
    """
    msg: str
    if width not in {1, 2, 4}:
        msg = f"Invalid width: {width!r}"
        raise CfError(msg)
    length: int = count * width
    if not d.is_all_init(address, length):
        if length > 1:
            msg = f"address has UNINIT: 0x{address:04X}:0x{address + length - 1:04X}"
        else:
            msg = f"address has UNINIT: 0x{address:04X}"
        raise CfError(msg)
    if name is not None:
        d.add_label(address, name)
    d.add_cf(address, AddressCf(length, width))
    return length


def make_jumptable(d: DisRefABC, width: int, address: int, count: int = 1, name: str | None = None) -> int:
    """Make an jumptable classification.

    :param d: DisRefABC instance
    :type d: DisRefABC
    :param width: data width
    :type width: int
    :param address: target address
    :type address: int
    :param count: count
    :type count: int, optional
    :param name: label name
    :type name: str, optional
    :return: length of classification
    :rtype: int
    """
    msg: str
    if width not in {1, 2, 4}:
        msg = f"Invalid width: {width!r}"
        raise CfError(msg)
    length: int = count * width
    if not d.is_all_init(address, length):
        if length > 1:
            msg = f"jumptable has UNINIT: 0x{address:04X}:0x{address + length - 1:04X}"
        else:
            msg = f"jumptable has UNINIT: 0x{address:04X}"
        raise CfError(msg)
    if name is not None:
        d.add_label(address, name)
    cf: JumptableCf = JumptableCf(length, width)
    d.add_cf(address, cf)
    a: int | None
    for a in cf.next_pc(d):
        if a is not None:
            d.add_entry(a)
    return length
