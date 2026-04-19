"""AOF utils."""


class Error(Exception):
    """Base class for aof exceptions."""


class AOFError(Error):
    """Exception for aof file format errors."""


def full_sym(module: str | None, symbol: str | None) -> str:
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
