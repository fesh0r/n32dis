"""Assembler base class."""

from abc import ABC
from typing import TYPE_CHECKING, override

from n32dis.base import AsmABC, DisError
from n32dis.formatter import uint_fmt
from n32dis.util import chunk_bytes, hexdump, is_printable

if TYPE_CHECKING:
    from n32dis.base import CfABC, Fmt, FmtStoreABC, MemorySpaceABC
    from n32dis.config import Config


class AsmBase(AsmABC, ABC):
    """Assembler base class."""

    def __init__(self) -> None:
        """Initialise AsmBase."""
        self._mem: MemorySpaceABC | None = None
        """Memory space instance."""
        self._config: Config | None = None
        """Disassembler config instance."""
        self._fmt: FmtStoreABC | None = None
        """Format store instance."""

    @override
    def set(self, *, mem: MemorySpaceABC, config: Config, fmt: FmtStoreABC) -> None:
        """Set class instances.

        :param mem: Memory space instance
        :type mem: MemorySpaceABC
        :param config: Disassembler config instance
        :type config: Config
        :param fmt: Format store instance
        :type fmt: FmtStoreABC
        """
        self._mem = mem
        self._config = config
        self._fmt = fmt

    @property
    @override
    def config(self) -> Config:
        """Get disassembler config.

        :return: config instance
        :rtype: Config
        """
        assert self._config is not None
        return self._config

    @override
    def get_bytes(self, address: int, count: int) -> bytes:
        """Get bytes at given address.

        :param address: data address
        :type address: int
        :param count: count of bytes
        :type count: int
        :return: data at address
        :rtype: bytes
        """
        assert self._mem is not None
        return self._mem.get_bytes(address, count)

    @property
    @override
    def default_fmt(self) -> Fmt:
        """Get default data formatter.

        :return: formatter
        :rtype: Fmt
        """
        return uint_fmt

    @override
    def get_fmt(self, a: int, o: int | None = None, *, default: Fmt | None = None) -> Fmt:
        """Get formatter for address and operand.

        Falls back to address without operand.

        :param a:address
        :type a: int
        :param o: operand index
        :type o: int, optional
        :param default: default formatter
        :type default: Fmt, optional
        :return: formatter
        :rtype: Fmt
        """
        assert self._fmt is not None
        if default is None:
            default = self.default_fmt
        return self._fmt.get_fmt(a, o, default=default)

    @override
    def hex2(self, value: int) -> str:
        """Format two digit hex value.

        :param value: value
        :type: value: int
        :return: formatted value
        :rtype: str
        """
        assert 0 <= value <= 0xFF
        return f"0x{value:02X}"

    @override
    def hex4(self, value: int) -> str:
        """Format four digit hex value.

        :param value: value
        :type: value: int
        :return: formatted value
        :rtype: str
        """
        assert 0 <= value <= 0xFFFF
        return f"0x{value:04X}"

    @override
    def hex8(self, value: int) -> str:
        """Format eight digit hex value.

        :param value: value
        :type: value: int
        :return: formatted value
        :rtype: str
        """
        assert 0 <= value <= 0xFFFF_FFFF
        return f"0x{value:08X}"

    @override
    def hex(self, value: int) -> str:
        """Format hex value.

        :param value: value
        :type: value: int
        :return: formatted value
        :rtype: str
        """
        assert 0 <= value <= 0xFFFF_FFFF
        if value < 0x100:
            return self.hex2(value)
        if value < 0x1_0000:
            return self.hex4(value)
        return self.hex8(value)

    @override
    def get_align_string(self, width: int) -> str:
        """Convert alignment to string.

        :param width: alignment width
        :type width: int
        :return: alignment string
        :rtype: str
        """
        return str(width)

    @override
    def format_char(self, b: bytes, *, quote: str = "'") -> str:
        """Format char literal for assembler.

        :param b: string
        :type b: bytes
        :param quote: quote character
        :type quote: str
        :return: formatted char literal
        :rtype: str
        """
        msg: str
        if len(b) != 1:
            msg = f"Invalid char literal length: {len(b)}"
            raise DisError(msg)
        return self.format_string(b, skip_cstring=True, quote=quote)

    @override
    def format_string(self, b: bytes, *, is_pstring: bool = False, skip_cstring: bool = False, quote: str = "'") -> str:
        """Format string for assembler.

        :param b: string
        :type b: bytes
        :param is_pstring: is this a pstring
        :type is_pstring: bool, optional
        :param skip_cstring: don't detect cstring
        :type skip_cstring: bool, optional
        :param quote: quote character
        :type quote: str
        :return: formatted string
        :rtype: str
        """
        out: list[str] = []
        if is_pstring:
            length: int = b[0]
            out.append(str(length))
            b = b[1:]
            if length != len(b):
                msg: str = "Invalid pstring length"
                raise DisError(msg)
        substring: list[str] = [quote]
        c: int
        for c in b:
            if not is_printable(c):
                if len(substring) > 1:
                    substring.append(quote)
                    out.append("".join(substring))
                    substring = [quote]
                out.append(str(c))
            else:
                cc: str = chr(c)
                if cc == quote:
                    substring.append(quote + quote)
                else:
                    substring.append(cc)
        if len(substring) > 1:
            substring.append(quote)
            out.append("".join(substring))
        return ", ".join(out)

    @override
    def format_line(self, address: int, line: str, b: bytes, cf: CfABC | None = None) -> list[str]:
        """Format output line including hexdump if required.

        :param address: address
        :type address: int
        :param line: output
        :type line: str
        :param b: line bytes
        :type b: bytes
        :param cf: classification for line
        :type cf: CfABC, optional
        :return: list of lines
        :rtype: list[str]
        """
        out: list[str] = []
        hd: str
        comment: str = ""
        if self.config.hexdump:
            bc: list[bytes] = chunk_bytes(b, self.config.hex_bytes_per_line)
            hd = hexdump(address, bc[0])
            comment = f"; {hd:32}"
            if cf is not None and self.config.dump_cf:
                comment = f"{comment} {cf}"
            out.append(f"{line:58} {comment}".rstrip())
            line = ""
            i: int
            bs: bytes
            for i, bs in enumerate(bc[1:], start=1):
                hd = hexdump(address + i * self.config.hex_bytes_per_line, bs)
                comment = f"; {hd:32}"
                out.append(f"{line:58} {comment}".rstrip())
        else:
            if cf is not None and self.config.dump_cf:
                hd = ""
                comment = f"; {hd:32} {cf}"
            out.append(f"{line:58} {comment}".rstrip())
        return out

    @override
    def format_header(self, line: str, d: object | None = None) -> str:
        """Format output heading line.

        :param line: output
        :type line: str
        :param d: object for line
        :type d: object, optional
        :return: line
        :rtype: str
        """
        comment: str = ""
        if d is not None and self.config.dump_cf:
            if self.config.hexdump:
                hd = ""
                # noinspection PyStringConversionWithoutDunderMethod
                comment = f"; {hd:32} {d}"
            else:
                # noinspection PyStringConversionWithoutDunderMethod
                comment = f"; {d}"
        return f"{line:58} {comment}".rstrip()
