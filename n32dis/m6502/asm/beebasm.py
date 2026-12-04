"""BeebASM M6502 assembler."""

from typing import override

from n32dis.asm import AsmBase
from n32dis.base import DataDir, ProcessorType
from n32dis.util import emit

_ASM_DATA: dict[DataDir, dict[int, str]] = {
    DataDir.DATA: {
        1: "EQUB",
        2: "EQUW",
        4: "EQUD",
    },
    DataDir.STRING: {
        1: "EQUS",
    },
    DataDir.ALIGN: {
        1: "ALIGN",
    },
    DataDir.REPEAT: {
        1: "SKIP",
    },
}


class BeebAsm(AsmBase):
    """BeebASM assembler class."""

    @property
    @override
    def processors(self) -> list[ProcessorType]:
        """Get supported processors for assembler.

        :return: list of processors
        :rtype: list[ProcessorType]
        """
        return [ProcessorType.M6502]

    @override
    def hex2(self, value: int) -> str:
        """Format two digit hex value.

        :param value: value
        :type: value: int
        :return: formatted value
        :rtype: str
        """
        assert 0 <= value <= 0xFF
        return f"&{value:02X}"

    @override
    def hex4(self, value: int) -> str:
        """Format four digit hex value.

        :param value: value
        :type: value: int
        :return: formatted value
        :rtype: str
        """
        assert 0 <= value <= 0xFFFF
        return f"&{value:04X}"

    @override
    def hex8(self, value: int) -> str:
        """Format eight digit hex value.

        :param value: value
        :type: value: int
        :return: formatted value
        :rtype: str
        """
        assert 0 <= value <= 0xFFFF_FFFF
        return f"&{value:08X}"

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
    def format_label(self, name: str) -> str:
        """Format inline label.

        :param name: label name
        :type name: str
        :return: label string
        :rtype: str
        """
        return f".{name}"

    @override
    def format_string(self, b: bytes, *, is_pstring: bool = False, skip_cstring: bool = False, quote: str = '"') -> str:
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
        return super().format_string(b, is_pstring=is_pstring, quote=quote)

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
            directive = "="
        operand: str = f"{directive} {value}"
        return emit(operand, n=name)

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
            assert 0 <= value <= 0xFFFF
            value = self.hex(value)
        return self.emit_constant(name, value)
