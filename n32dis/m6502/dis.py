"""M6502 Disassembler."""

from typing import TYPE_CHECKING, override

from n32dis.base import DataDir, DisError, LoaderABC, ProcessorType, RefType
from n32dis.dis import DisBase
from n32dis.m6502.cpu import ADDRESS_BITS, M6502Cpu, M6502Variant
from n32dis.memory import MemorySpaceFull
from n32dis.util import emit, is_printable

if TYPE_CHECKING:
    from n32dis.base import CpuABC, MemorySpaceABC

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


class M6502Dis(DisBase):
    """M6502 disassembler class."""

    def __init__(
        self,
        *,
        mem: MemorySpaceABC | None = None,
        cpu: CpuABC | None = None,
        loader: LoaderABC | None = None,
        variant: M6502Variant = M6502Variant.NMOS,
    ) -> None:
        """Initialise M6502Dis.

        :param mem: instance of MemorySpaceABC
        :type mem: MemorySpaceABC, optional
        :param cpu: instance of CpuABC
        :type cpu: CpuABC
        :param loader: instance of LoaderABC
        :type loader: LoaderABC
        :param variant: 6502 variant
        :type variant: M6502Variant, optional
        """
        msg: str
        if loader is not None:
            if ProcessorType.M6502 not in loader.processors:
                msg = "M6502 not supported by loader"
                raise DisError(msg)
            if mem is None:
                mem = loader.mem
        if mem is None:
            mem = MemorySpaceFull(ADDRESS_BITS)
        if cpu is None:
            cpu = M6502Cpu(mem=mem, variant=variant)
        assert isinstance(cpu, M6502Cpu)
        super().__init__(mem=mem, cpu=cpu, loader=loader)
        mem.add_label_region(address=0, count=mem.address_space)

    @override
    def generate_label(self, address: int, ref_type: RefType) -> str | None:
        """Generate name for label.

        :param address: address for label
        :type address: int
        :param ref_type: type of label
        :type ref_type: RefType
        :return: label name
        :rtype: str
        """
        label: str | None
        if label := super().generate_label(address, ref_type):
            return label
        match ref_type:
            case RefType.JSR:
                return f"s_{address:04X}"
            case RefType.JUMP:
                return f"j_{address:04X}"
            case RefType.DATA:
                if address < 0x100:
                    return f"z_{address:02X}"
                return f"l_{address:04X}"
            case _:
                msg = f"Unhandled RefType: {ref_type}"
                raise DisError(msg)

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
