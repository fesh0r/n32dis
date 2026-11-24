"""BeebASM M6502 assembler."""

from typing import override

from n32dis.asm import AsmBase
from n32dis.base import DataDir, DisError, ProcessorType
from n32dis.util import emit, is_printable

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
        """Emit label name.

        :param name: label name
        :type name: str
        :return: label string
        :rtype: str
        """
        return f".{name}"

    @override
    def format_string(self, b: bytes, *, is_pstring: bool = False) -> str:
        """Format string for assembler.

        :param b: string
        :type b: bytes
        :param is_pstring: is this a pstring
        :type is_pstring: bool, optional
        return: formatted string
        :rtype: str
        """
        if is_pstring:
            msg: str = "pstring not supported"
            raise DisError(msg)
        quote: str = '"'
        out: list[str] = []
        substring: list[str] = [quote]
        c: int
        for c in b:
            if is_printable(c):
                cc: str = chr(c)
                if cc == quote:
                    substring.append(quote + quote)
                else:
                    substring.append(cc)
            else:
                if len(substring) > 1:
                    substring.append(quote)
                    out.append("".join(substring))
                    substring = [quote]
                out.append(str(c))
        if len(substring) > 1:
            substring.append(quote)
            out.append("".join(substring))
        return ", ".join(out)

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
    def emit_label_constant(self, name: str, value: int | str) -> str:
        """Emit label constant.

        :param name: label constant name
        :type name: str
        :param value: label constant value
        :type value: int|str
        :return: label constant string
        :rtype: str
        """
        if isinstance(value, int):
            if value < 0x100:
                value = f"&{value:02X}"
            else:
                value = f"&{value:04X}"
        return self.emit_constant(name, value)
