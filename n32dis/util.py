"""General utility functions."""

from struct import Struct
from typing import TYPE_CHECKING, cast, override

if TYPE_CHECKING:
    from typing import ClassVar, Self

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


def sign_extend8(value: int) -> int:
    """Return sign extended 8 bit value.

    :param value: value to sign extend
    :type value: int
    :return: sign extended value
    :rtype: int
    """
    return (value & 0x7F) - (value & 0x80)


def sign_extend14(value: int) -> int:
    """Return sign extended 14 bit value.

    :param value: value to sign extend
    :type value: int
    :return: sign extended value
    :rtype: int
    """
    return (value & 0x1FFF) - (value & 0x2000)


def sign_extend16(value: int) -> int:
    """Return sign extended 16 bit value.

    :param value: value to sign extend
    :type value: int
    :return: sign extended value
    :rtype: int
    """
    return (value & 0x7FFF) - (value & 0x8000)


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


def sign_extend32(value: int) -> int:
    """Return sign extended 32 bit value.

    :param value: value to sign extend
    :type value: int
    :return: sign extended value
    :rtype: int
    """
    return (value & 0x7FFF_FFFF) - (value & 0x8000_0000)


def to_unsigned(value: int, bits: int) -> int:
    """Return unsigned value of given bit size.

    :param value: value
    :type value: int
    :param bits: size of value in bits
    :type bits: int
    :return: unsigned value
    :rtype: int
    """
    all_bits: int = (1 << bits) - 1
    return value & all_bits


def to_unsigned8(value: int) -> int:
    """Return unsigned 8 bit value.

    :param value: value
    :type value: int
    :return: unsigned value
    :rtype: int
    """
    return value & 0xFF


def to_unsigned16(value: int) -> int:
    """Return unsigned 16 bit value.

    :param value: value
    :type value: int
    :return: unsigned value
    :rtype: int
    """
    return value & 0xFFFF


def to_unsigned32(value: int) -> int:
    """Return unsigned 32 bit value.

    :param value: value
    :type value: int
    :return: unsigned value
    :rtype: int
    """
    return value & 0xFFFF_FFFF


def round_up(value: int, multiple: int = 4) -> int:
    """Round up an integer to the next multiple of the specified number.

    :param value: value to round
    :type value: int
    :param multiple: multiple
    :type multiple: int
    :return: rounded up number
    :rtype: int
    """
    return ((value + (multiple - 1)) // multiple) * multiple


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


def hexdump(address: int, v: bytes) -> str:
    """Hexdump of given bytes.

    :param address: address
    :type address: int
    :param v: bytes
    :type v: bytes
    """
    return f"{address:04x}: {bytes_to_ascii(v):8} {v.hex():16}"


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


def float_from_bytes(v: bytes | bytearray) -> float:
    """Convert bytes to little-endian float.

    :param v: input bytes
    :type v: bytes|bytearray
    :return: float value
    :rtype: float
    """
    if len(v) == 4:
        return cast(float, _FLT_s.unpack(v)[0])
    if len(v) == 8:
        return cast(float, _DBL_s.unpack(v)[0])
    raise ValueError


def int_to_float(v: int, width: int) -> float:
    """Convert int to little-endian float.

    :param v: input int
    :type v: int
    :param width: width of float in bytes
    :type width: int
    :return: float value
    :rtype: float
    """
    return float_from_bytes(v.to_bytes(length=width, byteorder="little"))


def float_to_bytes(v: float, width: int) -> bytes:
    """Convert float to little-endian bytes.

    :param v: input float
    :type v: float
    :param width: width of float in bytes
    :type width: int
    :return: little-endian bytes
    :rtype: bytes
    """
    if width == 4:
        return _FLT_s.pack(v)
    if width == 8:
        return _DBL_s.pack(v)
    raise ValueError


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


def merge_regions(regions: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Sort and merge list of regions.

    Each region is a tuple consisting of an inclusive start address, and exclusive end address.

    :param regions: list of regions
    :type regions: list[tuple[int, int]]
    :return: sorted and merged list of regions
    :rtype: list[tuple[int, int]]
    """
    m: list[tuple[int, int]] = []
    start: int
    end: int
    for start, end in sorted(regions):
        if m and start <= m[-1][1] + 1:
            m[-1] = (m[-1][0], max(m[-1][1], end))
        else:
            m.append((start, end))
    return m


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
