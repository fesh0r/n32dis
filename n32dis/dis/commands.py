"""Disassembly commands."""

from .dis import Dis, DisError
from .dis_n32 import DisN32


def add_entry(d: Dis, address: int, *, name: str | None = None) -> None:
    """Add entry point.

    :param d: Dis instance
    :type d: Dis
    :param address: entry address
    :type address: int
    :param name: entry name
    :type name: str, optional
    """
    try:
        d.add_entry(address, name=name)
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


def make_byte(d: Dis, address: int | str, count: int = 1, *, name: str | None = None) -> None:
    """Make a byte classification.

    :param d: Dis instance
    :type d: Dis
    :param address: address
    :type address: int|str
    :param count: count
    :type count: int, optional
    :param name: label name
    :type name: str, optional
    """
    try:
        _ = d.make_byte(address, count, name=name)
    except DisError as exc:
        print(exc)


def make_word(d: Dis, address: int | str, count: int = 1, *, name: str | None = None) -> None:
    """Make a word classification.

    :param d: Dis instance
    :type d: Dis
    :param address: address
    :type address: int|str
    :param count: count
    :type count: int, optional
    :param name: label name
    :type name: str, optional
    """
    try:
        _ = d.make_word(address, count, name=name)
    except DisError as exc:
        print(exc)


def make_dword(d: Dis, address: int | str, count: int = 1, *, name: str | None = None) -> None:
    """Make a dword classification.

    :param d: Dis instance
    :type d: Dis
    :param address: address
    :type address: int|str
    :param count: count
    :type count: int, optional
    :param name: label name
    :type name: str, optional
    """
    try:
        _ = d.make_dword(address, count, name=name)
    except DisError as exc:
        print(exc)


def make_float(d: Dis, address: int | str, count: int = 1, *, name: str | None = None) -> None:
    """Make a float classification.

    :param d: Dis instance
    :type d: Dis
    :param address: address
    :type address: int|str
    :param count: count
    :type count: int, optional
    :param name: label name
    :type name: str, optional
    """
    try:
        _ = d.make_float(address, count, name=name)
    except DisError as exc:
        print(exc)


def make_double(d: Dis, address: int | str, count: int = 1, *, name: str | None = None) -> None:
    """Make a double classification.

    :param d: Dis instance
    :type d: Dis
    :param address: address
    :type address: int|str
    :param count: count
    :type count: int, optional
    :param name: label name
    :type name: str, optional
    """
    try:
        _ = d.make_double(address, count, name=name)
    except DisError as exc:
        print(exc)


def make_string(d: Dis, address: int | str, length: int, *, name: str | None = None) -> None:
    """Make a string classification.

    :param d: Dis instance
    :type d: Dis
    :param address: address of string
    :type address: int|str
    :param length: length of string
    :type length: int
    :param name: label name
    :type name: str, optional
    """
    try:
        _ = d.make_string(address, length, name=name)
    except DisError as exc:
        print(exc)


def make_pstring(d: Dis, address: int | str, *, name: str | None = None) -> None:
    """Make a pascal string classification.

    :param d: Dis instance
    :type d: Dis
    :param address: address of string
    :type address: int|str
    :param name: label name
    :type name: str, optional
    """
    try:
        _ = d.make_pstring(address, name=name)
    except DisError as exc:
        print(exc)


def make_cstring(d: Dis, address: int | str, *, name: str | None = None) -> None:
    """Make a c string classification.

    :param d: Dis instance
    :type d: Dis
    :param address: address of string
    :type address: int|str
    :param name: label name
    :type name: str, optional
    """
    try:
        _ = d.make_cstring(address, name=name)
    except DisError as exc:
        print(exc)


def make_fstring(d: DisN32, address: int) -> None:
    """Make a fstring at address.

    :param d: DisN32 instance
    :type d: DisN32
    :param address: address
    :type address: int
    :return: length
    :rtype: int
    """
    try:
        _ = d.make_fstring(address)
    except DisError as exc:
        print(exc)
