"""M6502 Disassembler."""

from typing import TYPE_CHECKING, override

from n32dis.base import DataDir, DisError, ProcessorType
from n32dis.dis import Dis
from n32dis.m6502.cpu import ADDRESS_BITS, M6502Cpu, M6502Variant
from n32dis.memory import MemorySpaceFull
from n32dis.util import emit, is_printable

if TYPE_CHECKING:
    from n32dis.base import CpuABC, DisDataABC, MemorySpaceABC, OpcodeABC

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


class M6502Dis(Dis):
    """M6502 disassembler class."""

    def __init__(
        self,
        dc: DisDataABC,
        *,
        mem: MemorySpaceABC | None = None,
        cpu: CpuABC | None = None,
        variant: M6502Variant = M6502Variant.NMOS,
    ) -> None:
        """Initialise M6502Dis, providing memory dump.

        :param dc: instance of DisDataABC providing data
        :type dc: DisDataABC
        :param mem: instance of MemorySpaceABC
        :type mem: MemorySpaceABC, optional
        :param variant: 6502 variant
        :type variant: M6502Variant, optional
        """
        msg: str
        if ProcessorType.M6502 not in dc.processors:
            msg = "M6502 not supported by data class"
            raise DisError(msg)
        if mem is None:
            mem = dc.mem
        if mem is None:
            mem = MemorySpaceFull(ADDRESS_BITS)
        if cpu is None:
            cpu = M6502Cpu(mem=mem, variant=variant)
        assert isinstance(cpu, M6502Cpu)
        super().__init__(dc, mem=mem)
        self._cpu: CpuABC = cpu
        """CPU instance."""
        mem.add_label_region(address=0, count=mem.address_space)

    @property
    @override
    def address_bits(self) -> int:
        """Get size of CPU address space in bits.

        :return: address space bits
        :rtype: int
        """
        return self._cpu.address_bits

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
    def emit_constant(self, name: str, value: str, *, directive: str = "=") -> str:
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
        operand: str = f"{name} {directive}"
        return emit(operand, value)

    @override
    def emit_label_constant(self, name: str, address: int) -> str:
        """Emit constant.

        :param name: constant name
        :type name: str
        :param address: constant value
        :type address: int
        :return: constant string
        :rtype: str
        """
        value: str
        if address < 0x100:
            value = f"&{address:02X}"
        else:
            value = f"&{address:04X}"
        operand: str = f"{name} ="
        return emit(operand, value)

    @override
    def disassemble_single(self, address: int) -> OpcodeABC:
        """Disassemble single instruction at given address.

        :param address: address to disassemble
        :type address: int
        """
        return self._cpu.disassemble_single(address)
