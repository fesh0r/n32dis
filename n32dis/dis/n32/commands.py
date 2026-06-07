"""N32 Disassembly commands."""

from n32dis.dis.base import DisError, DisRefABC
from n32dis.dis.commands import Cmd2Args, Cmd4Args

from .base import N32DisRefABC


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
    assert isinstance(d, N32DisRefABC)
    try:
        _ = d.make_fstring(address, name)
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
    assert isinstance(d, N32DisRefABC)
    try:
        d.make_indexdata(address, size, address2, name)
    except DisError as exc:
        print(exc)
