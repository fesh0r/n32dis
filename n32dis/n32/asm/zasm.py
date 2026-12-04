"""Acorn ZASM N32 assembler."""

from typing import override

from n32dis.asm import AsmBase
from n32dis.base import DataDir, DisError, ProcessorType
from n32dis.n32.base import ALIGN_STR
from n32dis.util import emit, is_printable

_ASM_DATA: dict[DataDir, dict[int, str]] = {
    DataDir.DATA: {
        1: "DCB",
        2: "DCW",
        4: "DCD",
    },
    DataDir.FLOAT: {
        4: "DCF",
        8: "DCL",
    },
    DataDir.UNINIT: {
        1: "ALLOCB",
        2: "ALLOCW",
        4: "ALLOCD",
    },
    DataDir.STRING: {
        1: "DCS",
    },
    DataDir.ALIGN: {
        1: "ALIGN",
    },
    DataDir.REPEATD: {
        1: "ALLOCB",
        2: "ALLOCW",
        4: "ALLOCD",
    },
}


class Zasm(AsmBase):
    """ZASM assembler class."""

    @property
    @override
    def processors(self) -> list[ProcessorType]:
        """Get supported processors for assembler.

        :return: list of processors
        :rtype: list[ProcessorType]
        """
        return [ProcessorType.N32]

    @override
    def hex2(self, value: int) -> str:
        """Format two digit hex value.

        :param value: value
        :type: value: int
        :return: formatted value
        :rtype: str
        """
        assert 0 <= value <= 0xFF
        return f":{value:02X}"

    @override
    def hex4(self, value: int) -> str:
        """Format four digit hex value.

        :param value: value
        :type: value: int
        :return: formatted value
        :rtype: str
        """
        assert 0 <= value <= 0xFFFF
        return f":{value:04X}"

    @override
    def hex8(self, value: int) -> str:
        """Format eight digit hex value.

        :param value: value
        :type: value: int
        :return: formatted value
        :rtype: str
        """
        assert 0 <= value <= 0xFFFF_FFFF
        return f":{value:08X}"

    @override
    def get_data_directive(self, data_type: DataDir, width: int = 1) -> str | None:
        """Get the assembler directive for given data type and size.

        :param data_type: data type
        :type data_type: DataDir
        :param width: data width in bytes
        :type width: int, optional
        :return: assembler directive
        :rtype: str|None
        """
        if data_type not in _ASM_DATA:
            return None
        return _ASM_DATA[data_type].get(width)

    @override
    def get_align_string(self, width: int) -> str:
        """Convert alignment to string.

        :param width: alignment width
        :type width: int
        :return: alignment string
        :rtype: str
        """
        return ALIGN_STR.get(width, str(width))

    @override
    def format_label(self, name: str) -> str:
        """Format inline label.

        :param name: label name
        :type name: str
        :return: label string
        :rtype: str
        """
        return name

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
        if not 0 < len(b) <= 4:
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
        is_cstring: bool = False
        if is_pstring:
            quote = '"'
            length: int = b[0]
            b = b[1:]
            if length != len(b):
                msg: str = "Invalid pstring length"
                raise DisError(msg)
        else:
            quote = "'"
            if not skip_cstring and b[-1] == 0:
                b = b[:-1]
                is_cstring = True
        out: list[str] = [quote]
        c: int
        for c in b:
            if not is_printable(c):
                out.append(f"*{c:02X}")
            else:
                cc: str = chr(c)
                if cc == quote:
                    out.append(quote + quote)
                elif cc == "*":
                    out.append("**")
                else:
                    out.append(cc)
        out.append(quote)
        if is_cstring:
            out.append(", 0")
        return "".join(out)

    @override
    def emit_constant(self, name: str, value: str, *, directive: str | None = None) -> str:
        """Emit constant.

        :param name: constant name
        :type name: str
        :param value: constant value
        :type value: str
        :param directive: directive for constant
        :type directive: str, optional
        :return: constant string
        :rtype: str
        """
        if directive is None:
            directive = "EQU"
        return emit(directive, value, name)

    @override
    def emit_explicit_label(self, name: str, value: int | str) -> str:
        """Emit explicit label.

        :param name: explicit label name
        :type name: str
        :param value: explicit label value
        :type value: int|str
        :return: explicit label string
        :rtype: str
        """
        if isinstance(value, int):
            assert 0 <= value <= 0xFFFF_FFFF
            value = self.hex(value)
        return self.emit_constant(name, value)
