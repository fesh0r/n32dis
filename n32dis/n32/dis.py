"""N32 disassembler."""

from typing import TYPE_CHECKING, override

from n32dis.base import DataDir, DisError, ProcessorType
from n32dis.classification import CfError
from n32dis.classifications import (
    AddressCf,
    ByteCf,
    DoubleUninitCf,
    DWordCf,
    DWordRelocCf,
    DWordUninitCf,
    FloatUninitCf,
    OffsetDataCf,
    WordCf,
)
from n32dis.dis import Dis
from n32dis.memory import MemorySpaceSparse
from n32dis.n32.base import (
    ALIGN_STR,
    IndexData,
    N32DisDataABC,
    N32DisRefABC,
)
from n32dis.n32.cpu import ADDRESS_BITS, N32Cpu
from n32dis.util import emit, is_printable

if TYPE_CHECKING:
    from n32dis.base import CfABC, CpuABC, DisDataABC, MemorySpaceABC, OpcodeABC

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


class N32Dis(Dis, N32DisRefABC):
    """N32 disassembler class."""

    def __init__(
        self,
        dc: DisDataABC,
        *,
        mem: MemorySpaceABC | None = None,
        cpu: CpuABC | None = None,
        cfg_f: bool = True,
        cfg_m: bool = False,
    ) -> None:
        """Initialise N32Dis, providing memory dump.

        :param dc: instance of DisDataABC providing data
        :type dc: DisDataABC
        :param mem: instance of MemorySpaceABC
        :type mem: MemorySpaceABC, optional
        :param cfg_f: FPU configuration flag
        :type cfg_f: bool, optional
        :param cfg_m: MMU configuration flag
        :type cfg_m: bool, optional
        """
        msg: str
        if not isinstance(dc, N32DisDataABC):
            msg = "Invalid data class"
            raise DisError(msg)
        if ProcessorType.N32 not in dc.processors:
            msg = "N32 not supported by data class"
            raise DisError(msg)
        if mem is None:
            mem = dc.mem
        if mem is None:
            mem = MemorySpaceSparse(ADDRESS_BITS)
        if cpu is None:
            cpu = N32Cpu(mem=mem, cfg_f=cfg_f, cfg_m=cfg_m)
        assert isinstance(cpu, N32Cpu)
        super().__init__(dc, mem=mem)
        self._cpu: CpuABC = cpu
        """CPU Instance."""
        self.allow_pstrings: bool = True
        """Allow pstrings."""
        self.index_data: dict[int, IndexData] = {}
        """Dict of Index operand data references."""
        self.indextarget: dict[int, int] = {}
        """Dict of CASE target overrides."""
        self.svc: dict[int, str] = {}
        """Dict of SVC names."""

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
    def get_align_string(self, width: int) -> str:
        """Convert alignment to string.

        :param width: alignment width
        :type width: int
        :return: alignment string
        :rtype: str
        """
        return ALIGN_STR.get(width, str(width))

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
        quote: str
        is_cstring: bool = False
        if is_pstring:
            quote = '"'
            b = b[1:]
        else:
            quote = "'"
            if b[-1] == 0:
                b = b[:-1]
                is_cstring = True
        out: list[str] = [quote]
        c: int
        for c in b:
            if is_printable(c):
                cc: str = chr(c)
                if cc == quote:
                    out.append(quote + quote)
                elif cc == "*":
                    out.append("**")
                else:
                    out.append(cc)
            else:
                out.append(f"*{c:02X}")
        out.append(quote)
        if is_cstring:
            out.append(", 0")
        return "".join(out)

    @override
    def emit_constant(self, name: str, value: str, *, directive: str = "EQU") -> str:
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
        return emit(directive, value, name)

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
        value: str = f":{address:04X}"
        return emit("EQU", value, name)

    @override
    def add_indexdata(self, address: int, size: int, offset: int) -> None:
        """Add an indexdata definition for address.

        :param address: referenced address
        :type address: int
        :param size: count of data
        :type size: int
        :param offset: offset of data
        :type offset: int
        """
        self.index_data[address] = IndexData(size, offset)

    @override
    def get_indexdata(self, address: int) -> IndexData | None:
        """Get IndexData for address.

        :param address: address
        :type address: int
        :return: index data
        :rtype: IndexData|None
        """
        return self.index_data.get(address)

    @override
    def add_indextarget(self, address: int, address2: int) -> None:
        """Add a target override for address.

        :param address: referenced address
        :type address: int
        :param address2: target address
        :type address2: int
        """
        self.indextarget[address] = address2

    @override
    def get_indextarget(self, address: int) -> int | None:
        """Get target override for address.

        :param address: referenced address
        :type address: int
        :return: target address
        :rtype: int|None
        """
        return self.indextarget.get(address)

    @override
    def _change_cf(self, address: int, c: CfABC, old_c: CfABC) -> bool:
        """Change Cf if able.

        :param address: address of classification
        :type address: int
        :param c: new Cf
        :type c: CfABC
        :parm old_c: old Cf
        :type old_c: CfABC
        :return: Cf changed succesfully
        :rtype: bool
        """
        if isinstance(c, FloatUninitCf) and c.length == 4:
            if isinstance(old_c, DoubleUninitCf) and old_c.length == 8:
                # split Uninit Double, this happens with F77 COMPLEX
                self._cf.remove_cf(address)
                self._cf.add_cf(address, c)
                self._cf.add_cf(address + c.length, c)
                msg = f"Split UNINIT Double: 0x{address:04X}"
                raise CfError(msg)
            if isinstance(old_c, DWordUninitCf) and old_c.length == 4:
                # promote Uninit DWord to Float, this happens with F77 COMPLEX
                self._cf.remove_cf(address)
                self._cf.add_cf(address, c)
                msg = f"Promote UNINIT DWord to Float: 0x{address:04X}"
                raise CfError(msg)
        elif isinstance(c, (ByteCf, WordCf, DWordCf)) and isinstance(old_c, OffsetDataCf):
            if c.width == old_c.width and c.length == old_c.length:
                # ignore trying to change offset_data to same size data
                return True
        elif isinstance(c, (ByteCf, WordCf, DWordCf)) and isinstance(old_c, AddressCf):
            if c.width == old_c.width and c.length == old_c.length:
                # ignore trying to change address to same size data
                return True
        elif isinstance(c, (ByteCf, WordCf, DWordCf)) and type(c) is type(old_c):
            if c.length > old_c.length:
                if not self._cf.has_cf(address + old_c.length, c.length - old_c.length):
                    # extend array if extra bytes not in use
                    self._cf.remove_cf(address)
                    self._cf.add_cf(address, c)
                    msg = f"Extend array: 0x{address:04X} {old_c} {c}"
                    raise CfError(msg)
        elif isinstance(c, DWordUninitCf) and c.length == 4:
            if isinstance(old_c, FloatUninitCf) and old_c.length == 4:
                # ignore trying to set Uninit Float to Uninit DWord
                return True
        elif isinstance(c, DWordCf) and c.length == 4:
            if isinstance(old_c, DWordRelocCf) and old_c.length == 4:
                # ignore trying to set Reloc DWord to DWord
                return True
        return False

    @override
    def get_ext_address(self, ext_no: int, address: int, offset: int = 0) -> int | None:
        """Get address for given ext_no and offset.

        :param ext_no: ext_no
        :type ext_no: int
        :param address: source address
        :type address: int
        :param offset: ext_no offset
        :type offset: int, optional
        :return: address
        :rtype: int|None
        """
        assert isinstance(self.dc, N32DisDataABC)
        return self.dc.get_ext_address(ext_no, address, self, offset)

    @override
    def get_ext_label(self, ext_no: int, address: int) -> str | None:
        """Get label for given ext_no.

        :param ext_no: ext_no
        :type ext_no: int
        :param address: source address
        :type address: int
        :return: label
        :rtype: str|None
        """
        assert isinstance(self.dc, N32DisDataABC)
        return self.dc.get_ext_label(ext_no, address, self)

    @override
    def get_sb_address(self, offset: int, address: int) -> int | None:
        """Get address for given SB offset.

        :param offset: SB offset
        :type offset: int
        :param address: source address
        :type address: int
        :return: address
        :rtype: int|None
        """
        assert isinstance(self.dc, N32DisDataABC)
        return self.dc.get_sb_address(offset, address, self)

    @override
    def get_sb_label(self, address: int) -> str | None:
        """Get label for SB.

        :param address: source address
        :type address: int
        :return: label
        :rtype: str|None
        """
        assert isinstance(self.dc, N32DisDataABC)
        return self.dc.get_sb_label(address, self)

    @override
    def add_svc(self, svc: int, name: str) -> None:
        """Add SVC name.

        :param svc: SVC number
        :type svc: int
        :param name: SVC name
        :type name: str
        """
        self.svc[svc] = name

    @override
    def get_svc(self, svc: int) -> str:
        """Get SVC name.

        :param svc: SVC number
        :type svc: int
        :return: SVC name
        :rtype: str
        """
        return self.svc.get(svc, f"SVC_{svc}")

    @override
    def disassemble_single(self, address: int) -> OpcodeABC:
        """Disassemble single instruction at given address.

        :param address: address to disassemble
        :type address: int
        """
        return self._cpu.disassemble_single(address)
