"""M6502 Disassembler."""

from typing import TYPE_CHECKING, override

from n32dis.base import DisError, ProcessorType, RefType
from n32dis.dis import DisBase
from n32dis.m6502.asm.beebasm import BeebAsm
from n32dis.m6502.cpu import ADDRESS_BITS, M6502Cpu, M6502Variant
from n32dis.memory import MemorySpaceFull

if TYPE_CHECKING:
    from n32dis.base import AsmABC, LoaderABC, MemorySpaceABC


class M6502Dis(DisBase):
    """M6502 disassembler class."""

    def __init__(
        self,
        *,
        asm: AsmABC | None = None,
        loader: LoaderABC | None = None,
        variant: M6502Variant = M6502Variant.NMOS,
    ) -> None:
        """Initialise M6502Dis.

        :param asm: instance of AsmABC
        :type asm: AsmABC
        :param loader: instance of LoaderABC
        :type loader: LoaderABC
        :param variant: 6502 variant
        :type variant: M6502Variant, optional
        """
        msg: str
        mem: MemorySpaceABC | None = None
        if loader is not None:
            if ProcessorType.M6502 not in loader.processors:
                msg = "M6502 not supported by loader"
                raise DisError(msg)
            mem = loader.mem
        if mem is None:
            mem = MemorySpaceFull(ADDRESS_BITS)
        assert mem is not None
        cpu = M6502Cpu(mem=mem, variant=variant)
        if asm is None:
            asm = BeebAsm()
        if ProcessorType.M6502 not in asm.processors:
            msg = "M6502 not supported by assembler"
            raise DisError(msg)
        super().__init__(mem=mem, cpu=cpu, asm=asm, loader=loader)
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
