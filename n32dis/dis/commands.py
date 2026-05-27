"""Disassembly commands."""

from .dis import Dis, DisError
from .dis_n32 import DisN32

type Cmd2Args = int | str | tuple[int | str, str] | tuple[int | str]
type Cmd3Args = int | str | tuple[int | str, int, str] | tuple[int | str, int] | tuple[int | str]
type Cmd4Args = (
    int
    | str
    | tuple[int | str, int, int | str, str]
    | tuple[int | str, int, int | str]
    | tuple[int | str, int]
    | tuple[int | str]
)


def add_entry(d: Dis, address: Cmd2Args, name: str | None = None) -> None:
    """Add entry point.

    :param d: Dis instance
    :type d: Dis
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


def add_nonentry(d: Dis, address: int) -> None:
    """Add nonentry point.

    :param d: Dis instance
    :type d: Dis
    :param address: nonentry address
    :type address: int
    """
    try:
        d.add_nonentry(address)
    except DisError as exc:
        print(exc)


def make_byte(d: Dis, address: Cmd3Args, count: int = 1, name: str | None = None) -> None:
    """Make a byte classification.

    :param d: Dis instance
    :type d: Dis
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


def make_word(d: Dis, address: Cmd3Args, count: int = 1, name: str | None = None) -> None:
    """Make a word classification.

    :param d: Dis instance
    :type d: Dis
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


def make_dword(d: Dis, address: Cmd3Args, count: int = 1, name: str | None = None) -> None:
    """Make a dword classification.

    :param d: Dis instance
    :type d: Dis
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


def make_float(d: Dis, address: Cmd3Args, count: int = 1, name: str | None = None) -> None:
    """Make a float classification.

    :param d: Dis instance
    :type d: Dis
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


def make_double(d: Dis, address: Cmd3Args, count: int = 1, name: str | None = None) -> None:
    """Make a double classification.

    :param d: Dis instance
    :type d: Dis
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


def make_string(d: Dis, address: Cmd3Args, length: int | None = None, name: str | None = None) -> None:
    """Make a string classification.

    :param d: Dis instance
    :type d: Dis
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


def make_pstring(d: Dis, address: Cmd2Args, name: str | None = None) -> None:
    """Make a pascal string classification.

    :param d: Dis instance
    :type d: Dis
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


def make_cstring(d: Dis, address: Cmd2Args, name: str | None = None) -> None:
    """Make a c string classification.

    :param d: Dis instance
    :type d: Dis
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


def make_fstring(d: DisN32, address: Cmd2Args, name: str | None = None) -> None:
    """Make a fstring at address.

    :param d: DisN32 instance
    :type d: DisN32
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
        _ = d.make_fstring(address, name)
    except DisError as exc:
        print(exc)


def make_align(d: Dis, address: Cmd3Args, width: int = 4, name: str | None = None) -> None:
    """Make an alignment classification.

    :param d: Dis instance
    :type d: Dis
    :param address: address or tuple
    :type address: Cmd3Args|str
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
    d: DisN32, address: Cmd4Args, size: int = 1, address2: int | str | None = None, name: str | None = None
) -> None:
    """Make an indexdata definition for address.

    :param d: DisN32 instance
    :type d: DisN32
    :param address: referenced address
    :type address: Cmd4Args
    :param size: count of data
    :type size: int, optional
    :param address2: actual address of data
    :type address2: int|str, optional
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
    try:
        d.make_indexdata(address, size, address2, name)
    except DisError as exc:
        print(exc)
