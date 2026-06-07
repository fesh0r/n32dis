"""AOF utils."""

from n32dis.dis.base import DisDataError


class AOFError(DisDataError):
    """Exception for aof file format errors."""


def full_sym(module: str, symbol: str) -> str:
    """Convert module and symbol to full symbol name.

    :param module: module name
    :type module: str
    :param symbol: symbol name
    :type symbol: str
    :return: full symbol name
    :rtype: str
    """
    if module:
        return f"{module!r}.{symbol!r}"
    return f"{symbol!r}"
