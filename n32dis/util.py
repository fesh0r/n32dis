"""General utility functions."""

from struct import Struct
from typing import TYPE_CHECKING, cast, override

if TYPE_CHECKING:
    from typing import ClassVar, Self

_FLT_s: Struct = Struct("<f")
_DBL_s: Struct = Struct("<d")


def sign_extend(v: int, bits: int) -> int:
    """Return sign extended value of the given bit size.

    :param v: value to sign extend
    :type v: int
    :param bits: size of value in bits
    :type bits: int
    :return: sign extended value
    :rtype: int
    """
    sign_bit: int = 1 << (bits - 1)
    return (v & (sign_bit - 1)) - (v & sign_bit)


def sign_extend4(v: int) -> int:
    """Return sign extended 4 bit value.

    :param v: value to sign extend
    :type v: int
    :return: sign extended value
    :rtype: int
    """
    return (v & 0x7) - (v & 0x8)


def sign_extend7(v: int) -> int:
    """Return sign extended 7 bit value.

    :param v: value to sign extend
    :type v: int
    :return: sign extended value
    :rtype: int
    """
    return (v & 0x3F) - (v & 0x40)


def sign_extend8(v: int) -> int:
    """Return sign extended 8 bit value.

    :param v: value to sign extend
    :type v: int
    :return: sign extended value
    :rtype: int
    """
    return (v & 0x7F) - (v & 0x80)


def sign_extend14(v: int) -> int:
    """Return sign extended 14 bit value.

    :param v: value to sign extend
    :type v: int
    :return: sign extended value
    :rtype: int
    """
    return (v & 0x1FFF) - (v & 0x2000)


def sign_extend16(v: int) -> int:
    """Return sign extended 16 bit value.

    :param v: value to sign extend
    :type v: int
    :return: sign extended value
    :rtype: int
    """
    return (v & 0x7FFF) - (v & 0x8000)


def sign_extend29(v: int) -> int:
    """Return sign extended 29 bit value.

    :param v: value to sign extend
    :type v: int
    :return: sign extended value
    :rtype: int
    """
    return (v & 0x0FFF_FFFF) - (v & 0x1000_0000)


def sign_extend30(v: int) -> int:
    """Return sign extended 30 bit value.

    :param v: value to sign extend
    :type v: int
    :return: sign extended value
    :rtype: int
    """
    return (v & 0x1FFF_FFFF) - (v & 0x2000_0000)


def sign_extend32(v: int) -> int:
    """Return sign extended 32 bit value.

    :param v: value to sign extend
    :type v: int
    :return: sign extended value
    :rtype: int
    """
    return (v & 0x7FFF_FFFF) - (v & 0x8000_0000)


def to_unsigned(v: int, bits: int) -> int:
    """Return unsigned value of given bit size.

    :param v: value
    :type v: int
    :param bits: size of value in bits
    :type bits: int
    :return: unsigned value
    :rtype: int
    """
    all_bits: int = (1 << bits) - 1
    return v & all_bits


def to_unsigned8(v: int) -> int:
    """Return unsigned 8 bit value.

    :param v: value
    :type v: int
    :return: unsigned value
    :rtype: int
    """
    return v & 0xFF


def to_unsigned16(v: int) -> int:
    """Return unsigned 16 bit value.

    :param v: value
    :type v: int
    :return: unsigned value
    :rtype: int
    """
    return v & 0xFFFF


def to_unsigned32(v: int) -> int:
    """Return unsigned 32 bit value.

    :param v: value
    :type v: int
    :return: unsigned value
    :rtype: int
    """
    return v & 0xFFFF_FFFF


def round_up(v: int, multiple: int = 4) -> int:
    """Round up an integer to the next multiple of the specified number.

    :param v: value to round
    :type v: int
    :param multiple: multiple
    :type multiple: int
    :return: rounded up number
    :rtype: int
    """
    return (v + (multiple - 1)) // multiple * multiple


def round_down(v: int, multiple: int = 4) -> int:
    """Round down an integer to the lowest multiple of the specified number.

    :param v: value to round
    :type v: int
    :param multiple: multiple
    :type multiple: int
    :return: rounded down number
    :rtype: int
    """
    return v // multiple * multiple


def is_printable(c: int) -> bool:
    """Check if character index is printable.

    :param c: character
    :type c: int
    :return: is printable
    :rtype: bool
    """
    return 32 <= c <= 126


def _make_ascii_trans() -> bytes:
    a: list[int] = list(range(256))
    b: list[int] = []
    v: int
    for v in range(256):
        if is_printable(v):
            b.append(v)
        else:
            b.append(0xB7)  # centered dot in iso-8859-1
    return bytes.maketrans(bytes(a), bytes(b))


_ascii_trans: bytes = _make_ascii_trans()


def bytes_to_ascii(b: bytes) -> str:
    """Convert bytes to string replacing characters outside 0x20-0x7E.

    :param b: input bytes
    :type b: bytes
    :return: output string
    :rtype: str
    """
    return b.translate(_ascii_trans).decode("latin_1")


def chunk_bytes(b: bytes, s: int = 4) -> list[bytes]:
    """Split bytes to list limited to given length.

    :param b: input bytes
    :type b: bytes
    :param s: length
    :type s: int
    :return: output list
    :rtype: list[bytes]
    """
    if b == b"":
        return [b""]
    return [b[i : i + s] for i in range(0, len(b), s)]


def hexdump(a: int, b: bytes) -> str:
    """Hexdump of given bytes.

    :param a: address
    :type a: int
    :param b: bytes
    :type b: bytes
    """
    return f"{a:04x}: {bytes_to_ascii(b):8} {b.hex():16}"


def emit(o: str, p: str = "", n: str = "") -> str:
    """Format opcode and parameters for output.

    :param o: opcode or directive
    :type o: str
    :param p: operands
    :type p: str, optional
    :param n: label
    :type n: str, optional
    :return: formatted output
    :rtype: str
    """
    return f"{n:7} {o:7} {p}".rstrip()


def int_from_bytes(b: bytes | bytearray, *, signed: bool = False) -> int:
    """Convert little-endian bytes to int.

    :param b: input bytes
    :type b: bytes|bytearray
    :param signed: output signed int
    :type signed: bool, optional
    :return: int value
    :rtype: int
    """
    return int.from_bytes(b, byteorder="little", signed=signed)


def int_from_bytes_be(b: bytes | bytearray, *, signed: bool = False) -> int:
    """Convert big-endian bytes to int.

    :param b: input bytes
    :type b: bytes|bytearray
    :param signed: output signed int
    :type signed: bool, optional
    :return: int value
    :rtype: int
    """
    return int.from_bytes(b, signed=signed)


def int_to_bytes(v: int, width: int = 1, *, signed: bool = False) -> bytes:
    """Convert int to little-endian bytes.

    :param v: input int
    :type v: int
    :param width: width of int in bytes
    :type width: int, optional
    :param signed: signed int input
    :type signed: bool, optional
    :return: int value
    :rtype: int
    """
    return v.to_bytes(byteorder="little", length=width, signed=signed)


def int_to_bytes_be(v: int, width: int = 1, *, signed: bool = False) -> bytes:
    """Convert int to big-endian bytes.

    :param v: input bytes
    :type v: int
    :param width: width of int in bytes
    :type width: int, optional
    :param signed: signed int input
    :type signed: bool, optional
    :return: int value
    :rtype: int
    """
    return v.to_bytes(length=width, signed=signed)


def float_from_bytes(b: bytes | bytearray) -> float:
    """Convert little-endian bytes to float.

    :param b: input bytes
    :type b: bytes|bytearray
    :return: float value
    :rtype: float
    """
    if len(b) == 4:
        return cast(float, _FLT_s.unpack(b)[0])
    if len(b) == 8:
        return cast(float, _DBL_s.unpack(b)[0])
    raise ValueError


def float_to_bytes(v: float, width: int = 4) -> bytes:
    """Convert float to little-endian bytes.

    :param v: input float
    :type v: float
    :param width: width of float in bytes
    :type width: int, optional
    :return: little-endian bytes
    :rtype: bytes
    """
    if width == 4:
        return _FLT_s.pack(v)
    if width == 8:
        return _DBL_s.pack(v)
    raise ValueError


def float_from_int(v: int, width: int = 4) -> float:
    """Convert int to little-endian float.

    :param v: input int
    :type v: int
    :param width: width of float in bytes
    :type width: int, optional
    :return: float value
    :rtype: float
    """
    return float_from_bytes(int_to_bytes(v, width))


def cn(o: object) -> str:
    """Return class name for given object.

    :param o: object
    :type o: object
    """
    return o.__class__.__name__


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
    """Convert offset to sign and offset string.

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


def offset_sign_pc(offset: int, *, include_zero: bool = False) -> str:
    """Convert offset to plus/minus operator and offset string.

    Intended for use in PC relative expressions.

    :param offset: offset:
    :type offset: int
    :param include_zero: return 0 instead of blank for 0 offset
    :type include_zero: bool, optional
    :return: offset string
    :rtype: str
    """
    return offset_sign(offset, include_zero=include_zero).replace("+", " + ").replace("-", " - ")


class Sentinel:
    """Sentinel placeholder class."""

    _existing_instances: ClassVar[dict[str, Self]] = {}

    def __init__(self, name: str) -> None:
        """Initialise Sentinel object.

        :param name: name of sentinel
        :type name: str
        """
        super().__init__()
        self._name: str = name

    def __new__(cls, name: str) -> Self:
        """Return existing instance of Sentinel if exists.

        :param name: name of sentinel
        :type name: str
        :return: existing or new sentinel
        :rtype: Self
        """
        existing_instance: Self | None = cls._existing_instances.get(name)
        if existing_instance is not None:
            return existing_instance
        return super().__new__(cls)

    @override
    def __repr__(self) -> str:
        return f"<{self._name}>"
