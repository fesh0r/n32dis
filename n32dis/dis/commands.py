"""Disassembly commands."""

from .base import DisError, DisRefABC
from .dis_n32 import DisN32

type Cmd2Args = int | tuple[int, str] | tuple[int]
type Cmd3Args = int | tuple[int, int, str] | tuple[int, int] | tuple[int]
type Cmd4Args = int | tuple[int, int, int, str] | tuple[int, int, int] | tuple[int, int] | tuple[int]


def add_entry(d: DisRefABC, address: Cmd2Args, name: str | None = None) -> None:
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
    try:
        d.add_entry(address, name)
    except DisError as exc:
        print(exc)


def add_nonentry(d: DisRefABC, address: int) -> None:
    """Add nonentry point.

    :param d: DisRefABC instance
    :type d: DisRefABC
    :param address: nonentry address
    :type address: int
    """
    try:
        d.add_nonentry(address)
    except DisError as exc:
        print(exc)


def make_byte(d: DisRefABC, address: Cmd3Args, count: int = 1, name: str | None = None) -> None:
    """Make a byte classification.

    :param d: DisRefABC instance
    :type d: DisRefABC
    :param address: address or tuple
    :type address: Cmd3Args
    :param count: count
    :type count: int, optional
    :param name: label name
    :type name: str, optional
    """
    if isinstance(address, tuple):
        if len(address) == 3:
            address, count, name = address
        elif len(address) == 2:
            address, count = address
        else:
            (address,) = address
    try:
        _ = d.make_byte(address, count, name)
    except DisError as exc:
        print(exc)


def make_word(d: DisRefABC, address: Cmd3Args, count: int = 1, name: str | None = None) -> None:
    """Make a word classification.

    :param d: DisRefABC instance
    :type d: DisRefABC
    :param address: address or tuple
    :type address: Cmd3Args
    :param count: count
    :type count: int, optional
    :param name: label name
    :type name: str, optional
    """
    if isinstance(address, tuple):
        if len(address) == 3:
            address, count, name = address
        elif len(address) == 2:
            address, count = address
        else:
            (address,) = address
    try:
        _ = d.make_word(address, count, name)
    except DisError as exc:
        print(exc)


def make_dword(d: DisRefABC, address: Cmd3Args, count: int = 1, name: str | None = None) -> None:
    """Make a dword classification.

    :param d: DisRefABC instance
    :type d: DisRefABC
    :param address: address or tuple
    :type address: Cmd3Args
    :param count: count
    :type count: int, optional
    :param name: label name
    :type name: str, optional
    """
    if isinstance(address, tuple):
        if len(address) == 3:
            address, count, name = address
        elif len(address) == 2:
            address, count = address
        else:
            (address,) = address
    try:
        _ = d.make_dword(address, count, name)
    except DisError as exc:
        print(exc)


def make_float(d: DisRefABC, address: Cmd3Args, count: int = 1, name: str | None = None) -> None:
    """Make a float classification.

    :param d: DisRefABC instance
    :type d: DisRefABC
    :param address: address or tuple
    :type address: Cmd3Args
    :param count: count
    :type count: int, optional
    :param name: label name
    :type name: str, optional
    """
    if isinstance(address, tuple):
        if len(address) == 3:
            address, count, name = address
        elif len(address) == 2:
            address, count = address
        else:
            (address,) = address
    try:
        _ = d.make_float(address, count, name)
    except DisError as exc:
        print(exc)


def make_double(d: DisRefABC, address: Cmd3Args, count: int = 1, name: str | None = None) -> None:
    """Make a double classification.

    :param d: DisRefABC instance
    :type d: DisRefABC
    :param address: address or tuple
    :type address: Cmd3Args
    :param count: count
    :type count: int, optional
    :param name: label name
    :type name: str, optional
    """
    if isinstance(address, tuple):
        if len(address) == 3:
            address, count, name = address
        elif len(address) == 2:
            address, count = address
        else:
            (address,) = address
    try:
        _ = d.make_double(address, count, name)
    except DisError as exc:
        print(exc)


def make_string(d: DisRefABC, address: Cmd3Args, length: int | None = None, name: str | None = None) -> None:
    """Make a string classification.

    :param d: DisRefABC instance
    :type d: DisRefABC
    :param address: address or tuple
    :type address: Cmd3Args
    :param length: length
    :type length: int, optional
    :param name: label name
    :type name: str, optional
    """
    if isinstance(address, tuple):
        if len(address) == 3:
            address, length, name = address
        elif len(address) == 2:
            address, length = address
        else:
            (address,) = address
    assert length is not None
    try:
        _ = d.make_string(address, length, name)
    except DisError as exc:
        print(exc)


def make_pstring(d: DisRefABC, address: Cmd2Args, name: str | None = None) -> None:
    """Make a pascal string classification.

    :param d: DisRefABC instance
    :type d: DisRefABC
    :param address: address or tuple
    :type address: Cmd2Args
    :param name: label name
    :type name: str, optional
    """
    if isinstance(address, tuple):
        if len(address) == 2:
            address, name = address
        else:
            (address,) = address
    try:
        _ = d.make_pstring(address, name)
    except DisError as exc:
        print(exc)


def make_cstring(d: DisRefABC, address: Cmd2Args, name: str | None = None) -> None:
    """Make a c string classification.

    :param d: DisRefABC instance
    :type d: DisRefABC
    :param address: address or tuple
    :type address: Cmd2Args
    :param name: label name
    :type name: str, optional
    """
    if isinstance(address, tuple):
        if len(address) == 2:
            address, name = address
        else:
            (address,) = address
    try:
        _ = d.make_cstring(address, name)
    except DisError as exc:
        print(exc)


def make_fstring(d: DisRefABC, address: Cmd2Args, name: str | None = None) -> None:
    """Make a fstring at address.

    :param d: DisRefABC instance
    :type d: DisRefABC
    :param address: address or tuple
    :type address: Cmd2Args
    :param name: label name
    :type name: str, optional
    """
    if isinstance(address, tuple):
        if len(address) == 2:
            address, name = address
        else:
            (address,) = address
    assert isinstance(d, DisN32)
    try:
        _ = d.make_fstring(address, name)
    except DisError as exc:
        print(exc)


def make_align(d: DisRefABC, address: Cmd3Args, width: int = 4, name: str | None = None) -> None:
    """Make an alignment classification.

    :param d: DisRefABC instance
    :type d: DisRefABC
    :param address: address or tuple
    :type address: Cmd3Args
    :param width: alignment width
    :type width: int, optional
    :param name: label name
    :type name: str, optional
    """
    if isinstance(address, tuple):
        if len(address) == 3:
            address, width, name = address
        elif len(address) == 2:
            address, width = address
        else:
            (address,) = address
    try:
        _ = d.make_align(address, width, name)
    except DisError as exc:
        print(exc)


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
    assert isinstance(d, DisN32)
    try:
        d.make_indexdata(address, size, address2, name)
    except DisError as exc:
        print(exc)
