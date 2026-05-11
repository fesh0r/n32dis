"""AOF utils."""


class Error(Exception):
    """Base class for aof exceptions."""


class AOFError(Error):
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


def offset_label(offset: int, *, include_zero: bool = False) -> str:
    """Convert offset to label suffix.

    :param offset: offset
    :type offset: int
    :param include_zero: return 0 instead of blank for 0 offset
    :type include_zero: bool, optional
    :return: label suffix
    :rtype: str
    """
    if offset > 0:
        return f"_{offset}"
    if offset < 0:
        return f"_neg{-offset}"
    if include_zero:
        return "_0"
    return ""


def offset_sign(offset: int, *, include_zero: bool = False) -> str:
    """Convert offset to offset and sign string.

    :param offset: offset:
    :type offset: int
    :param include_zero: return 0 instead of blank for 0 offset
    :type include_zero: bool, optional
    :return: offset string
    :rtype: str
    """
    if offset:
        return f"{offset:+}"
    if include_zero:
        return "+0"
    return ""
