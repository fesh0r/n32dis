"""General utility functions."""

from struct import Struct
from typing import cast

_FLT_s: Struct = Struct("<f")
_DBL_s: Struct = Struct("<d")


def sign_extend(value: int, bits: int) -> int:
    """Return sign extended value of the given bit size.

    :param value: value to sign extend
    :type value: int
    :param bits: size of value in bits
    :type bits: int
    :return: sign extended value
    :rtype: int
    """
    sign_bit: int = 1 << (bits - 1)
    return (value & (sign_bit - 1)) - (value & sign_bit)


def sign_extend4(value: int) -> int:
    """Return sign extended 4 bit value.

    :param value: value to sign extend
    :type value: int
    :return: sign extended value
    :rtype: int
    """
    return (value & 0x7) - (value & 0x8)


def sign_extend7(value: int) -> int:
    """Return sign extended 7 bit value.

    :param value: value to sign extend
    :type value: int
    :return: sign extended value
    :rtype: int
    """
    return (value & 0x3F) - (value & 0x40)


def sign_extend14(value: int) -> int:
    """Return sign extended 14 bit value.

    :param value: value to sign extend
    :type value: int
    :return: sign extended value
    :rtype: int
    """
    return (value & 0x1FFF) - (value & 0x2000)


def sign_extend29(value: int) -> int:
    """Return sign extended 29 bit value.

    :param value: value to sign extend
    :type value: int
    :return: sign extended value
    :rtype: int
    """
    return (value & 0x0FFF_FFFF) - (value & 0x1000_0000)


def sign_extend30(value: int) -> int:
    """Return sign extended 30 bit value.

    :param value: value to sign extend
    :type value: int
    :return: sign extended value
    :rtype: int
    """
    return (value & 0x1FFF_FFFF) - (value & 0x2000_0000)


def _make_ascii_trans() -> bytes:
    a: list[int] = list(range(256))
    b: list[int] = []
    for v in range(256):
        if 32 <= v <= 126:
            b.append(v)
        else:
            b.append(0xB7)  # centered dot in iso-8859-1
    return bytes.maketrans(bytes(a), bytes(b))


_ascii_trans: bytes = _make_ascii_trans()


def bytes_to_ascii(v: bytes) -> str:
    """Convert bytes to string replacing characters outside 0x20-0x7E.

    :param v: input bytes
    :type v: bytes
    :return: output string
    :rtype: str
    """
    return v.translate(_ascii_trans).decode("latin_1")


def chunk_bytes(v: bytes, s: int = 4) -> list[bytes]:
    """Split bytes or str to list limited to given length.

    :param v: input bytes
    :type v: bytes|str
    :param s: length
    :type s: int
    :return: output list
    :rtype: list[bytes]
    """
    if v == b"":
        return [b""]
    return [v[i : i + s] for i in range(0, len(v), s)]


def hexdump(address: int, v: bytes, *, cont: bool = False) -> str:
    """Hexdump of given bytes.

    :param address: address
    :type address: int
    :param v: bytes
    :type v: bytes
    :param cont: continuation line
    :type cont: bool, optional
    """
    s: str = f"{address:04x}:"
    if cont:
        s = "...".ljust(len(s))
    return f"{s} {bytes_to_ascii(v):8} {v.hex():16}"


def to_float(v: bytes | bytearray | int) -> float:
    """Convert bytes or int to little-endian float.

    :param v: input bytes or int
    :type v: bytes|bytearray|int
    :return: float value
    :rtype: float
    """
    b: bytes
    if isinstance(v, int):
        b = v.to_bytes(length=4, byteorder="little")
    elif isinstance(v, bytearray):
        b = bytes(v)
    elif isinstance(v, bytes):
        b = v
    else:
        raise TypeError
    if len(b) != 4:
        raise ValueError
    return cast(float, _FLT_s.unpack(b)[0])


def to_double(v: bytes | bytearray | int) -> float:
    """Convert bytes or int to little-endian double.

    :param v: input bytes or int
    :type v: bytes|bytearray|int
    :return: double value
    :rtype: float
    """
    b: bytes
    if isinstance(v, int):
        b = v.to_bytes(length=8, byteorder="little")
    elif isinstance(v, bytearray):
        b = bytes(v)
    elif isinstance(v, bytes):
        b = v
    else:
        raise TypeError
    if len(b) != 8:
        raise ValueError
    return cast(float, _FLT_s.unpack(b)[0])


def from_float_bytes(v: float) -> bytes:
    """Convert float to little-endian bytes.

    :param v: input float
    :type v: float
    :return: little-endian bytes
    :rtype: bytes
    """
    return _FLT_s.pack(v)


def from_double_bytes(v: float) -> bytes:
    """Convert double to little-endian bytes.

    :param v: input double
    :type v: float
    :return: little-endian bytes
    :rtype: bytes
    """
    return _DBL_s.pack(v)


def from_float(v: float) -> int:
    """Convert float to little-endian int.

    :param v: input float
    :type v: float
    :return: little-endian int
    :rtype: int
    """
    b: bytes = _FLT_s.pack(v)
    return int.from_bytes(b, byteorder="little")


def from_double(v: float) -> int:
    """Convert double to little-endian int.

    :param v: input double
    :type v: float
    :return: little-endian int
    :rtype: int
    """
    b: bytes = _DBL_s.pack(v)
    return int.from_bytes(b, byteorder="little")
