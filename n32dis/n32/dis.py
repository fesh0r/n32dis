"""N32 disassembler."""

from typing import TYPE_CHECKING, NamedTuple, override

from n32dis.base import DataDir, DisError, ProcessorType
from n32dis.classification import CfError
from n32dis.classifications import (
    AddressCf,
    ByteCf,
    CondJumpOpcode,
    DoubleUninitCf,
    DWordCf,
    DWordRelocCf,
    DWordUninitCf,
    FloatUninitCf,
    JsrOpcode,
    JumpOpcode,
    OffsetDataCf,
    Opcode,
    Operand,
    OperandType,
    StopOpcode,
    WordCf,
)
from n32dis.cpu import UndError
from n32dis.dis import Dis
from n32dis.memory import MemorySpaceSparse
from n32dis.n32.base import (
    ALIGN_STR,
    INDEXSCALE_STR,
    MMUREG_STR,
    PROCREG_STR,
    REG_SIZE,
    IndexData,
    N32DisDataABC,
    N32DisRefABC,
)
from n32dis.n32.classifications import (
    AbsGenOperand,
    CaseOpcode,
    CfgListOperand,
    CheckOpcode,
    CxpdOpcode,
    CxpOpcode,
    ExternalOperand,
    ExtGenOperand,
    GenOperand,
    ImmFGenOperand,
    ImmGenOperand,
    IndexGenOperand,
    MemGenOperand,
    MemRelGenOperand,
    MMURegOperand,
    PCDispOperand,
    PCGenOperand,
    ProcRegOperand,
    QuickOperand,
    RegFGenOperand,
    RegGenOperand,
    RegListOperand,
    RegListROperand,
    RegOperand,
    RegRelGenOperand,
    RxpOpcode,
    SBGenOperand,
    SBRelGenOperand,
    StrOperand,
    SvcOpcode,
    TOSGenOperand,
)
from n32dis.util import emit, is_printable, sign_extend4, sign_extend7, sign_extend14, sign_extend30

if TYPE_CHECKING:
    from n32dis.base import CfABC, DisDataABC, MemorySpaceABC, OpcodeABC

ADDRESS_BITS: int = 32
"""Size of address space in bits."""

_INT_STR: list[str] = ["B", "W", "u", "D"]
_FLT_STR: list[str] = ["L", "F"]
_DBLREG: dict[str, str] = {
    "B": "W",
    "W": "D",
    "D": "Q",
}
_IMMF_UNPACK: dict[str, str] = {
    "F": ">f",
    "L": ">d",
}
_COND_STR: list[str] = [
    "EQ",
    "NE",
    "CS",
    "CC",
    "HI",
    "LS",
    "GT",
    "LE",
    "FS",
    "FC",
    "LO",
    "HS",
    "LT",
    "GE",
    "R",
    "N",
]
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


class GenError(UndError):
    """Invalid gen operand exception."""

    @override
    def __str__(self) -> str:
        if self.msg:
            return f"operand:{self.op8},pc:0x{self.pc:X},{self.msg}"
        return f"operand:{self.op8},pc:0x{self.pc:X}"


class GenMode(NamedTuple):
    """namedtuple of Gen addressing mode fields."""

    gen: int
    size: str


class GenIndex(NamedTuple):
    """namedtuple of Gen index mode fields."""

    reg: int
    scale: str


class N32Dis(Dis, N32DisRefABC):
    """N32 disassembler class."""

    def __init__(self, dc: DisDataABC, *, mem: MemorySpaceABC | None = None) -> None:
        """Initialise N32Dis, providing memory dump.

        :param dc: instance of DisDataABC providing data
        :type dc: DisDataABC
        :param mem: instance of MemorySpaceABC
        :type mem: MemorySpaceABC, optional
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
            mem = MemorySpaceSparse(self.address_bits)
        if mem.address_bits > self.address_bits:
            msg = f"Invalid address space: {mem.address_bits} > {self.address_bits} bits"
            raise DisError(msg)
        super().__init__(dc, mem=mem)
        self.cfg_F: bool = True
        """FPU configuration flag."""
        self.cfg_M: bool = False
        """MMU configuration flag."""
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
        return ADDRESS_BITS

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
        msg: str
        self.pc: int = address
        self.offset: int = 0
        op8: int = self.fetch_byte()
        if op8 & 0b11 != 0b10:
            if op8 & 0b0111_1100 == 0b0111_1100:
                return self._decode3(op8)
            if op8 & 0b0000_1100 == 0b0000_1100:
                return self._decode2(op8)
            return self._decode4(op8)
        # op8 & 0b11 equals 0b10
        match op8 & 0b1111:
            case 0x2:
                return self._decode1(op8)
            case 0x6:
                if op8 & 0b1_0000:
                    return self._decode15(op8)
                return self._decode19(op8)
            case 0xA:
                return self._decode0(op8)
            case _:
                # op8 & 0b1111 equals 0xE
                pass
        match op8:
            case 0x2E | 0x6E | 0xAE | 0xEE:
                return self._decode8(op8)
            case 0x0E:
                return self._decode5(op8)
            case 0x1E:
                return self._decode14(op8)
            case 0x3E:
                return self._decode9(op8)
            case 0x4E:
                return self._decode6(op8)
            case 0x5E:
                return self._decode16(op8)
            case 0x7E:
                return self._decode10(op8)
            case 0x8E:
                return self._decode18(op8)
            case 0x9E:
                return self._decode13(op8)
            case 0xBE:
                return self._decode11(op8)
            case 0xCE:
                return self._decode7(op8)
            case 0xDE:
                return self._decode17(op8)
            case 0xFE:
                return self._decode12(op8)
            case _:
                # can't get here
                pass
        msg = "Unknown opcode"
        raise UndError(op8, self.pc, msg)

    def _disp(self) -> int:
        byte0: int = self.fetch_byte()
        if byte0 & 0b1000_0000:
            byte1: int = self.fetch_byte()
            if byte0 & 0b0100_0000:
                byte2: int = self.fetch_byte()
                byte3: int = self.fetch_byte()
                return sign_extend30((byte0 & 0b0011_1111) << 24 | byte1 << 16 | byte2 << 8 | byte3)
            return sign_extend14((byte0 & 0b0011_1111) << 8 | byte1)
        return sign_extend7(byte0 & 0b0111_1111)

    def _gen(self, gen: list[GenMode]) -> list[GenOperand]:
        msg: str
        assert 0 < len(gen) <= 2
        op: list[GenOperand] = [GenOperand(m.size, m.gen) for m in gen]
        indexed: dict[int, GenIndex] = {}
        disp1: int
        disp2: int
        i: int
        m: GenMode
        for i, m in enumerate(gen):
            if m.gen >= 28:
                index8: int = self.fetch_byte()
                indexed[i] = GenIndex(index8 & 0b111, INDEXSCALE_STR[m.gen & 0b11])
                if index8 >> 3 in {19, 20, 28, 29, 30, 31}:
                    msg = f"Invalid basemode: {index8 >> 3}"
                    raise GenError(i, self.pc, msg)
                gen[i] = GenMode(index8 >> 3, m.size)
        for i, m in enumerate(gen):
            assert 0 <= m.gen <= 27
            if 0 <= m.gen <= 7:
                if m.size in {"F", "L"}:
                    op[i] = RegFGenOperand(m.size, m.gen & 0b111)
                else:
                    op[i] = RegGenOperand(m.size, m.gen & 0b111)
            elif 8 <= m.gen <= 15:
                disp1 = self._disp()
                op[i] = RegRelGenOperand(m.size, m.gen & 0b111, disp1)
            elif 16 <= m.gen <= 17:
                disp1 = self._disp()
                disp2 = self._disp()
                op[i] = MemRelGenOperand(m.size, m.gen & 0b11, disp1, disp2)
            elif m.gen == 18:
                disp1 = self._disp()
                disp2 = self._disp()
                op[i] = SBRelGenOperand(m.size, disp1, disp2)
            elif m.gen == 19:
                msg = f"Reserved mode: {m.gen}"
                raise GenError(i, self.pc, msg)
            elif m.gen == 20:
                b: bytes = self.fetch_bytes(REG_SIZE[m.size])
                vi: int
                if m.size in {"F", "L"}:
                    vi = int.from_bytes(b)
                    op[i] = ImmFGenOperand(m.size, vi)
                else:
                    vi = int.from_bytes(b, signed=True)
                    op[i] = ImmGenOperand(m.size, vi)
            elif m.gen == 21:
                disp1 = self._disp()
                op[i] = AbsGenOperand(m.size, disp1)
            elif m.gen == 22:
                disp1 = self._disp()
                disp2 = self._disp()
                op[i] = ExtGenOperand(m.size, disp1, disp2)
            elif m.gen == 23:
                op[i] = TOSGenOperand(m.size)
            elif 24 <= m.gen <= 25:
                disp1 = self._disp()
                op[i] = MemGenOperand(m.size, m.gen & 0b11, disp1)
            elif m.gen == 26:
                disp1 = self._disp()
                op[i] = SBGenOperand(m.size, disp1)
            elif m.gen == 27:
                disp1 = self._disp()
                op[i] = PCGenOperand(m.size, disp1)
            if i in indexed:
                op[i] = IndexGenOperand(m.size, indexed[i].reg, indexed[i].scale, op[i])
        return op

    def _decode0(self, op8: int) -> OpcodeABC:
        # format 0: cccc_1010
        op_cond: int = op8 >> 4 & 0b1111
        if self.debug_dis:
            print(f"f0 cond:{op_cond:04b}")
        op_imp1: int = self._disp()
        inst: str = f"B{_COND_STR[op_cond]}"
        operands: list[Operand] = [PCDispOperand(op_imp1)]
        match op_cond:
            case 14:
                return JumpOpcode(self.offset, inst, operands, t=0)
            case 15:
                return Opcode(self.offset, inst, operands)
            case _:
                return CondJumpOpcode(self.offset, inst, operands, t=0)

    def _decode1(self, op8: int) -> OpcodeABC:
        # format 1: oooo_0010
        opcode: int = op8 >> 4 & 0b1111
        op_imp1: int
        op_imp2: int
        if self.debug_dis:
            print(f"f1 opcode:{opcode:04b}")
        inst: str = ""
        operands: list[Operand] = []
        match opcode:
            case 0x0:
                op_imp1 = self._disp()
                inst = "BSR"
                operands = [PCDispOperand(op_imp1)]
                return JsrOpcode(self.offset, inst, operands, t=0)
            case 0x1:
                op_imp1 = self._disp()
                inst = "RET"
                operands = [Operand(op_imp1)]
                return StopOpcode(self.offset, inst, operands)
            case 0x2:
                op_imp1 = self._disp()
                inst = "CXP"
                operands = [ExternalOperand(op_imp1)]
                return CxpOpcode(self.offset, inst, operands, t=0)
            case 0x3:
                op_imp1 = self._disp()
                inst = "RXP"
                operands = [Operand(op_imp1)]
                return RxpOpcode(self.offset, inst, operands)
            case 0x4:
                op_imp1 = self._disp()
                inst = "RETT"
                operands = [Operand(op_imp1)]
                return StopOpcode(self.offset, inst, operands)
            case 0x5:
                inst = "RETI"
                return StopOpcode(self.offset, inst, operands)
            case 0x6:
                op_imp1 = self.fetch_byte()
                inst = "SAVE"
                operands = [RegListOperand(op_imp1)]
            case 0x7:
                op_imp1 = self.fetch_byte()
                inst = "RESTORE"
                operands = [RegListROperand(op_imp1)]
            case 0x8:
                op_imp1 = self.fetch_byte()
                op_imp2 = self._disp()
                inst = "ENTER"
                operands = [RegListOperand(op_imp1), Operand(op_imp2)]
            case 0x9:
                op_imp1 = self.fetch_byte()
                inst = "EXIT"
                operands = [RegListROperand(op_imp1)]
            case 0xA:
                inst = "NOP"
            case 0xB:
                inst = "WAIT"
            case 0xC:
                inst = "DIA"
                return StopOpcode(self.offset, inst, operands)
            case 0xD:
                inst = "FLAG"
            case 0xE:
                inst = "SVC"
                return SvcOpcode(self.offset, inst, operands)
            case 0xF:
                inst = "BPT"
                return StopOpcode(self.offset, inst, operands)
            case _:
                raise UndError(op8, self.pc)
        return Opcode(self.offset, inst, operands)

    def _decode2(self, op8: int) -> OpcodeABC:
        # format 2: gggg_gsss_sooo_11ii
        msg: str
        byte1: int = self.fetch_byte()
        op16: int = op8 | byte1 << 8
        op_int: int = op16 & 0b11
        opcode: int = op16 >> 4 & 0b111
        op_short: int = op16 >> 7 & 0b1111
        op_gen1: int = op16 >> 11 & 0b11111
        op_imp1: int
        if self.debug_dis:
            print(f"f2 opcode:{opcode:03b} int:{op_int:02b} short:{op_short} gen1:{op_gen1:05b}")
        if opcode in {2, 6} and op_short not in PROCREG_STR:
            msg = f"Invalid PROCREG in f2 opcode: {op_short:04b}"
            raise UndError(op8, self.pc, msg)
        inst: str = ""
        s: str = _INT_STR[op_int]
        gen: list[GenOperand] = self._gen([GenMode(op_gen1, s)])
        gen[0].set_type(OperandType.DATA)
        operands: list[Operand] = []
        match opcode:
            case 0:
                inst = f"ADDQ{s}"
                operands = [QuickOperand(sign_extend4(op_short)), gen[0]]
            case 1:
                inst = f"CMPQ{s}"
                operands = [QuickOperand(sign_extend4(op_short)), gen[0]]
            case 2:
                inst = f"SPR{s}"
                operands = [ProcRegOperand(op_short), gen[0]]
            case 3:
                inst = f"S{_COND_STR[op_short]}{s}"
                operands = [gen[0]]
            case 4:
                op_imp1 = self._disp()
                inst = f"ACB{s}"
                operands = [QuickOperand(sign_extend4(op_short)), gen[0], PCDispOperand(op_imp1)]
                return CondJumpOpcode(self.offset, inst, operands, t=2)
            case 5:
                inst = f"MOVQ{s}"
                operands = [QuickOperand(sign_extend4(op_short)), gen[0]]
            case 6:
                inst = f"LPR{s}"
                operands = [ProcRegOperand(op_short), gen[0]]
            case _:
                raise UndError(op8, self.pc)
        return Opcode(self.offset, inst, operands)

    def _decode3(self, op8: int) -> OpcodeABC:
        # format 3: gggg_gooo_o111_11ii
        msg: str
        byte1: int = self.fetch_byte()
        op16: int = op8 | byte1 << 8
        op_int: int = op16 & 0b11
        opcode: int = op16 >> 7 & 0b1111
        op_gen1: int = op16 >> 11 & 0b11111
        if self.debug_dis:
            print(f"f3 opcode:{opcode:04b} int:{op_int:02b} gen1:{op_gen1:05b}")
        if opcode in {0x1, 0x3, 0x5, 0x7, 0x8, 0x9, 0xB, 0xD, 0xF}:
            msg = f"Invalid f3 opcode: {opcode:04b}"
            raise UndError(op8, self.pc, msg)
        if opcode in {0x0, 0x4, 0xC} and op_int != 0b11:
            msg = f"Invalid size in f3 opcode: {op_int:02b}"
            raise UndError(op8, self.pc, msg)
        inst: str = ""
        s: str = _INT_STR[op_int]
        gen: list[GenOperand] = self._gen([GenMode(op_gen1, s)])
        gen[0].set_type(OperandType.DATA)
        operands: list[Operand] = [gen[0]]
        match opcode:
            case 0x0:
                inst = "CXPD"
                gen[0].set_type(OperandType.ADDRESS)
                return CxpdOpcode(self.offset, inst, operands, t=0)
            case 0x2:
                inst = f"BICPSR{s}"
            case 0x4:
                inst = "JUMP"
                gen[0].set_type(OperandType.ADDRESS)
                return JumpOpcode(self.offset, inst, operands, t=0)
            case 0x6:
                inst = f"BISPSR{s}"
            case 0xA:
                inst = f"ADJSP{s}"
            case 0xC:
                inst = "JSR"
                gen[0].set_type(OperandType.ADDRESS)
                return CondJumpOpcode(self.offset, inst, operands, t=0)
            case 0xE:
                inst = f"CASE{s}"
                gen[0].set_type(OperandType.OTHER)
                return CaseOpcode(self.offset, inst, operands, t=0)
            case _:
                raise UndError(op8, self.pc)
        return Opcode(self.offset, inst, operands)

    def _decode4(self, op8: int) -> OpcodeABC:
        # format 4: gggg_gggg_ggoo_ooii
        msg: str
        byte1: int = self.fetch_byte()
        op16: int = op8 | byte1 << 8
        op_int: int = op16 & 0b11
        opcode: int = op16 >> 2 & 0b1111
        op_gen2: int = op16 >> 6 & 0b11111
        op_gen1: int = op16 >> 11 & 0b11111
        if self.debug_dis:
            print(f"f4 opcode:{opcode:04b} int:{op_int:02b} gen1:{op_gen1:05b} gen2:{op_gen2:05b}")
        if opcode == 0x9 and op_int != 0b11:
            msg = f"Invalid size in f4 opcode: {op_int:02b}"
            raise UndError(op8, self.pc, msg)
        inst: str = ""
        s: str = _INT_STR[op_int]
        gen: list[GenOperand] = self._gen([GenMode(op_gen1, s), GenMode(op_gen2, s)])
        gen[0].set_type(OperandType.DATA)
        gen[1].set_type(OperandType.DATA)
        operands: list[Operand] = [gen[0], gen[1]]
        match opcode:
            case 0x0:
                inst = f"ADD{s}"
            case 0x1:
                inst = f"CMP{s}"
            case 0x2:
                inst = f"BIC{s}"
            case 0x4:
                inst = f"ADDC{s}"
            case 0x5:
                inst = f"MOV{s}"
            case 0x6:
                inst = f"OR{s}"
            case 0x8:
                inst = f"SUB{s}"
            case 0x9:
                inst = "ADDR"
                gen[0].set_type(OperandType.ADDRESS)
            case 0xA:
                inst = f"AND{s}"
            case 0xC:
                inst = f"SUBC{s}"
            case 0xD:
                inst = f"TBIT{s}"
                gen[1].set_type(OperandType.OTHER)
            case 0xE:
                inst = f"XOR{s}"
            case _:
                raise UndError(op8, self.pc)
        return Opcode(self.offset, inst, operands)

    def _decode5(self, op8: int) -> OpcodeABC:
        # format 5: 0000_0sss_s0oo_ooii_0000_1110
        msg: str
        byte1: int = self.fetch_byte()
        byte2: int = self.fetch_byte()
        op24: int = op8 | byte1 << 8 | byte2 << 16
        op_int: int = op24 >> 8 & 0b11
        opcode: int = op24 >> 10 & 0b1111
        op_short: int = op24 >> 15 & 0b1111
        if self.debug_dis:
            print(f"f5 opcode:{opcode:04b} int:{op_int:02b} short:{op_short:04b}")
        if op24 & 0b1111_1000_0100_0000_0000_0000:
            msg = "Invalid fixed bits in f5 opcode"
            raise UndError(op8, self.pc, msg)
        if opcode > 3:
            msg = f"Invalid f5 opcode: {opcode:04b}"
            raise UndError(op8, self.pc, msg)
        if op_int == 0b10:
            msg = "Invalid size in f5 opcode"
            raise UndError(op8, self.pc, msg)
        if opcode != 2:
            if op_short & 0b1100 == 0b1000:
                msg = f"Invalid uw in f5 opcode: {op_short:04b}"
                raise UndError(op8, self.pc, msg)
            if op_short & 0b0001 and op_int != 0b00:
                msg = f"Invalid size in f5 T opcode: {op_int:02b}"
                raise UndError(op8, self.pc, msg)
        inst: str = ""
        s: str = _INT_STR[op_int]
        if op_short & 0b0001:
            s = "T"
        operands: list[Operand] = []
        match opcode:
            case 0x0:
                inst = f"MOVS{s}"
                operands = [StrOperand(op_short)]
            case 0x1:
                inst = f"CMPSI{s}"
                operands = [StrOperand(op_short)]
            case 0x2:
                inst = "SETCFG"
                operands = [CfgListOperand(op_short)]
            case 0x3:
                inst = f"SKPS{s}"
                operands = [StrOperand(op_short)]
            case _:
                raise UndError(op8, self.pc)
        return Opcode(self.offset, inst, operands)

    def _decode6(self, op8: int) -> OpcodeABC:
        # format 6: gggg_gggg_ggoo_ooii_0100_1110
        msg: str
        byte1: int = self.fetch_byte()
        byte2: int = self.fetch_byte()
        op24: int = op8 | byte1 << 8 | byte2 << 16
        op_int: int = op24 >> 8 & 0b11
        opcode: int = op24 >> 10 & 0b1111
        op_gen2: int = op24 >> 14 & 0b11111
        op_gen1: int = op24 >> 19 & 0b11111
        if self.debug_dis:
            print(f"f6 opcode:{opcode:04b} int:{op_int:02b} gen1:{op_gen1:05b} gen2:{op_gen2:05b}")
        if opcode in {0x4, 0xA}:
            msg = f"Invalid f6 opcode: {opcode:04b}"
            raise UndError(op8, self.pc, msg)
        if op_int == 0b10:
            msg = "Invalid size in f6 opcode"
            raise UndError(op8, self.pc, msg)
        inst: str = ""
        s: str = _INT_STR[op_int]
        s1: str = s
        if opcode in {0x0, 0x1, 0x5}:
            s1 = "B"
        gen: list[GenOperand] = self._gen([GenMode(op_gen1, s1), GenMode(op_gen2, s)])
        gen[0].set_type(OperandType.DATA)
        gen[1].set_type(OperandType.DATA)
        operands: list[Operand] = [gen[0], gen[1]]
        match opcode:
            case 0x0:
                inst = f"ROT{s}"
            case 0x1:
                inst = f"ASH{s}"
            case 0x2:
                inst = f"CBIT{s}"
                gen[1].set_type(OperandType.OTHER)
            case 0x3:
                inst = f"CBITI{s}"
                gen[1].set_type(OperandType.OTHER)
            case 0x5:
                inst = f"LSH{s}"
            case 0x6:
                inst = f"SBIT{s}"
                gen[1].set_type(OperandType.OTHER)
            case 0x7:
                inst = f"SBITI{s}"
                gen[1].set_type(OperandType.OTHER)
            case 0x8:
                inst = f"NEG{s}"
            case 0x9:
                inst = f"NOT{s}"
            case 0xB:
                inst = f"SUBP{s}"
            case 0xC:
                inst = f"ABS{s}"
            case 0xD:
                inst = f"COM{s}"
            case 0xE:
                inst = f"IBIT{s}"
                gen[1].set_type(OperandType.OTHER)
            case 0xF:
                inst = f"ADDP{s}"
            case _:
                raise UndError(op8, self.pc)
        return Opcode(self.offset, inst, operands)

    def _decode7(self, op8: int) -> OpcodeABC:
        # format 7: gggg_gggg_ggoo_ooii_1100_1110
        msg: str
        byte1: int = self.fetch_byte()
        byte2: int = self.fetch_byte()
        op24: int = op8 | byte1 << 8 | byte2 << 16
        op_int: int = op24 >> 8 & 0b11
        opcode: int = op24 >> 10 & 0b1111
        op_gen2: int = op24 >> 14 & 0b11111
        op_gen1: int = op24 >> 19 & 0b11111
        op_imp1: int
        if self.debug_dis:
            print(f"f7 opcode:{opcode:04b} int:{op_int:02b} gen1:{op_gen1:05b} gen2:{op_gen2:05b}")
        if opcode == 0xA:
            msg = f"Invalid f7 opcode: {opcode:04b}"
            raise UndError(op8, self.pc, msg)
        if op_int == 0b10:
            msg = "Invalid size in f7 opcode"
            raise UndError(op8, self.pc, msg)
        if opcode in {0x4, 0x5} and op_int != 0b00:
            msg = f"Invalid size in f7 opcode: {op_int:02b}"
            raise UndError(op8, self.pc, msg)
        if opcode in {0x6, 0x7} and op_int == 0b11:
            msg = f"Invalid size in f7 opcode: {op_int:02b}"
            raise UndError(op8, self.pc, msg)
        inst: str = ""
        s: str = _INT_STR[op_int]
        s1: str = s
        s2: str = s
        if opcode in {0x4, 0x5}:
            s1 = "B"
            s2 = "W"
        elif opcode in {0x6, 0x7}:
            s2 = "D"
        elif opcode in {0x9, 0xB}:
            s2 = _DBLREG[s]
        gen: list[GenOperand] = self._gen([GenMode(op_gen1, s1), GenMode(op_gen2, s2)])
        gen[0].set_type(OperandType.DATA)
        gen[1].set_type(OperandType.DATA)
        operands: list[Operand] = [gen[0], gen[1]]
        match opcode:
            case 0x0:
                op_imp1 = self._disp()
                inst = f"MOVM{s}"
                operands.append(Operand(op_imp1 // REG_SIZE[s] + 1))
                gen[0].set_type(OperandType.ADDRESS)
                gen[1].set_type(OperandType.ADDRESS)
            case 0x1:
                op_imp1 = self._disp()
                inst = f"CMPM{s}"
                operands.append(Operand(op_imp1 // REG_SIZE[s] + 1))
                gen[0].set_type(OperandType.ADDRESS)
                gen[1].set_type(OperandType.ADDRESS)
            case 0x2:
                op_imp1 = self.fetch_byte()
                inst = f"INSS{s}"
                operands.append(Operand(op_imp1 >> 5))
                operands.append(Operand(op_imp1 & 0b11111 + 1))
                gen[1].set_type(OperandType.OTHER)
            case 0x3:
                op_imp1 = self.fetch_byte()
                inst = f"EXTS{s}"
                operands.append(Operand(op_imp1 >> 5))
                operands.append(Operand(op_imp1 & 0b11111 + 1))
                gen[0].set_type(OperandType.OTHER)
            case 0x4:
                inst = f"MOVX{s1}{s2}"
            case 0x5:
                inst = f"MOVZ{s1}{s2}"
            case 0x6:
                inst = f"MOVZ{s1}{s2}"
            case 0x7:
                inst = f"MOVX{s1}{s2}"
            case 0x8:
                inst = f"MUL{s}"
            case 0x9:
                inst = f"MEI{s}"
            case 0xB:
                inst = f"DEI{s}"
            case 0xC:
                inst = f"QUO{s}"
            case 0xD:
                inst = f"REM{s}"
            case 0xE:
                inst = f"MOD{s}"
            case 0xF:
                inst = f"DIV{s}"
            case _:
                raise UndError(op8, self.pc)
        return Opcode(self.offset, inst, operands)

    def _decode8(self, op8: int) -> OpcodeABC:
        # format 8: gggg_gggg_ggrr_roii_oo10_1110
        msg: str
        byte1: int = self.fetch_byte()
        byte2: int = self.fetch_byte()
        op24: int = op8 | byte1 << 8 | byte2 << 16
        opcode: int = op24 >> 6 & 0b011 | op24 >> 8 & 0b100
        op_int: int = op24 >> 8 & 0b11
        op_reg: int = op24 >> 11 & 0b111
        op_gen2: int = op24 >> 14 & 0b11111
        op_gen1: int = op24 >> 19 & 0b11111
        op_imp1: int
        if self.debug_dis:
            print(f"f8 opcode:{opcode:03b} int:{op_int:02b} gen1:{op_gen1:05b} gen2:{op_gen2:05b} reg:{op_reg:03b}")
        if opcode == 0x7:
            msg = f"Invalid f8 opcode: {opcode:03b}"
            raise UndError(op8, self.pc, msg)
        if op_int == 0b10:
            msg = "Invalid size in f8 opcode"
            raise UndError(op8, self.pc, msg)
        if opcode == 0x6 and op_reg not in {0b001, 0b011}:
            msg = f"Invalid reg in f8 opcode: {op_reg:03b}"
            raise UndError(op8, self.pc, msg)
        inst: str = ""
        s: str = _INT_STR[op_int]
        s2: str = s
        if opcode == 0x1:
            s2 = "D"
        elif opcode == 0x5:
            s2 = "B"
        gen: list[GenOperand] = self._gen([GenMode(op_gen1, s), GenMode(op_gen2, s2)])
        gen[0].set_type(OperandType.DATA)
        gen[1].set_type(OperandType.DATA)
        operands: list[Operand] = []
        match opcode:
            case 0x0:
                op_imp1 = self._disp()
                inst = f"EXT{s}"
                operands = [RegOperand(op_reg), gen[0], gen[1], Operand(op_imp1)]
                gen[0].set_type(OperandType.OTHER)
            case 0x1:
                inst = "CVTP"
                operands = [RegOperand(op_reg), gen[0], gen[1]]
                gen[0].set_type(OperandType.ADDRESS)
            case 0x2:
                op_imp1 = self._disp()
                inst = f"INS{s}"
                operands = [RegOperand(op_reg), gen[0], gen[1], Operand(op_imp1)]
                gen[1].set_type(OperandType.OTHER)
            case 0x3:
                inst = f"CHECK{s}"
                operands = [RegOperand(op_reg), gen[0], gen[1]]
                gen[0].set_type(OperandType.ADDRESS)
                return CheckOpcode(self.offset, inst, operands)
            case 0x4:
                inst = f"INDEX{s}"
                operands = [RegOperand(op_reg), gen[0], gen[1]]
            case 0x5:
                inst = f"FFS{s}"
                operands = [gen[0], gen[1]]
            case 0x6:
                if op_reg == 0b011:
                    inst = f"MOVUS{s}"
                else:
                    inst = f"MOVSU{s}"
                operands = [gen[0], gen[1]]
                gen[0].set_type(OperandType.ADDRESS)
                gen[0].set_type(OperandType.ADDRESS)
            case _:
                raise UndError(op8, self.pc)
        return Opcode(self.offset, inst, operands)

    def _decode9(self, op8: int) -> OpcodeABC:
        # format 9: gggg_gggg_ggoo_ofii_0011_1110
        msg: str
        byte1: int = self.fetch_byte()
        byte2: int = self.fetch_byte()
        op24: int = op8 | byte1 << 8 | byte2 << 16
        op_int: int = op24 >> 8 & 0b11
        op_flt: int = op24 >> 10 & 0b1
        opcode: int = op24 >> 11 & 0b111
        op_gen2: int = op24 >> 14 & 0b11111
        op_gen1: int = op24 >> 19 & 0b11111
        if self.debug_dis:
            print(f"f9 opcode:{opcode:03b} int:{op_int:02b} flt:{op_flt:01b} gen1:{op_gen1:05b} gen2:{op_gen2:05b}")
        if not self.cfg_F:
            msg = "F not set in f9 opcode"
            raise UndError(op8, self.pc, msg)
        if opcode != 0x2 and op_int == 0b10:
            msg = "Invalid size in f9 opcode"
            raise UndError(op8, self.pc, msg)
        if opcode == 0x1 and op_gen2 != 0b00000:
            msg = f"Invalid gen2 in f9 opcode: {op_gen2:05b}"
            raise UndError(op8, self.pc, msg)
        if opcode == 0x6 and op_gen1 != 0b00000:
            msg = f"Invalid gen1 in f9 opcode: {op_gen1:05b}"
            raise UndError(op8, self.pc, msg)
        if opcode in {0x1, 0x6} and (op_int != 0b11 or op_flt != 0b1):
            msg = f"Invalid size in f9 opcode: {op_int:2b},{op_flt:01b}"
            raise UndError(op8, self.pc, msg)
        if opcode == 0x2 and (op_int != 0b10 or op_flt != 0b1):
            msg = f"Invalid size in f9 opcode: {op_int:2b},{op_flt:01b}"
            raise UndError(op8, self.pc, msg)
        if opcode == 0x3 and (op_int != 0b11 or op_flt != 0b0):
            msg = f"Invalid size in f9 opcode: {op_int:2b},{op_flt:01b}"
            raise UndError(op8, self.pc, msg)
        inst: str = ""
        si: str = _INT_STR[op_int]
        sf: str = _FLT_STR[op_flt]
        gen: list[GenOperand]
        operands: list[Operand] = []
        match opcode:
            case 0x0:
                gen = self._gen([GenMode(op_gen1, si), GenMode(op_gen2, sf)])
                inst = f"MOV{si}{sf}"
                gen[0].set_type(OperandType.DATA)
                gen[1].set_type(OperandType.DATA)
                operands = [gen[0], gen[1]]
            case 0x1:
                gen = self._gen([GenMode(op_gen1, "D"), GenMode(op_gen2, "D")])
                inst = "LFSR"
                gen[0].set_type(OperandType.DATA)
                operands = [gen[0]]
            case 0x2:
                gen = self._gen([GenMode(op_gen1, "L"), GenMode(op_gen2, "F")])
                inst = "MOVLF"
                gen[0].set_type(OperandType.DATA)
                gen[1].set_type(OperandType.DATA)
                operands = [gen[0], gen[1]]
            case 0x3:
                gen = self._gen([GenMode(op_gen1, "F"), GenMode(op_gen2, "L")])
                inst = "MOVFL"
                gen[0].set_type(OperandType.DATA)
                gen[1].set_type(OperandType.DATA)
                operands = [gen[0], gen[1]]
            case 0x4:
                gen = self._gen([GenMode(op_gen1, sf), GenMode(op_gen2, si)])
                inst = f"ROUND{sf}{si}"
                gen[0].set_type(OperandType.DATA)
                gen[1].set_type(OperandType.DATA)
                operands = [gen[0], gen[1]]
            case 0x5:
                gen = self._gen([GenMode(op_gen1, sf), GenMode(op_gen2, si)])
                inst = f"TRUNC{sf}{si}"
                gen[0].set_type(OperandType.DATA)
                gen[1].set_type(OperandType.DATA)
                operands = [gen[0], gen[1]]
            case 0x6:
                gen = self._gen([GenMode(op_gen1, "D"), GenMode(op_gen2, "D")])
                inst = "SFSR"
                gen[1].set_type(OperandType.DATA)
                operands = [gen[1]]
            case 0x7:
                gen = self._gen([GenMode(op_gen1, sf), GenMode(op_gen2, si)])
                inst = f"FLOOR{sf}{si}"
                gen[0].set_type(OperandType.DATA)
                gen[1].set_type(OperandType.DATA)
                operands = [gen[0], gen[1]]
            case _:
                raise UndError(op8, self.pc)
        return Opcode(self.offset, inst, operands)

    def _decode10(self, op8: int) -> OpcodeABC:
        # format 10: 0111_1110
        msg: str
        if self.debug_dis:
            print("f10 opcode")
        msg = "f10 opcode"
        raise UndError(op8, self.pc, msg)

    def _decode11(self, op8: int) -> OpcodeABC:
        # format 11: gggg_gggg_ggoo_oo0f_1011_1110
        msg: str
        byte1: int = self.fetch_byte()
        byte2: int = self.fetch_byte()
        op24: int = op8 | byte1 << 8 | byte2 << 16
        op_flt: int = op24 >> 8 & 0b1
        opcode: int = op24 >> 10 & 0b1111
        op_gen2: int = op24 >> 14 & 0b11111
        op_gen1: int = op24 >> 19 & 0b11111
        if self.debug_dis:
            print(f"f11 opcode:{opcode:04b} flt:{op_flt:02b} gen1:{op_gen1:05b} gen2:{op_gen2:05b}")
        if not self.cfg_F:
            msg = "F not set in f11 opcode"
            raise UndError(op8, self.pc, msg)
        if op24 & 0b0000_0000_0000_0010_0000_0000:
            msg = "Invalid fixed bits in f11 opcode"
            raise UndError(op8, self.pc, msg)
        if opcode in {0x3, 0x6, 0x7, 0x9, 0xA, 0xB, 0xE, 0xF}:
            msg = f"Invalid f11 opcode: {opcode:04b}"
            raise UndError(op8, self.pc, msg)
        inst: str = ""
        s: str = _FLT_STR[op_flt]
        gen: list[GenOperand] = self._gen([GenMode(op_gen1, s), GenMode(op_gen2, s)])
        gen[0].set_type(OperandType.DATA)
        gen[1].set_type(OperandType.DATA)
        operands: list[Operand] = [gen[0], gen[1]]
        match opcode:
            case 0x0:
                inst = f"ADD{s}"
            case 0x1:
                inst = f"MOV{s}"
            case 0x2:
                inst = f"CMP{s}"
            case 0x4:
                inst = f"SUB{s}"
            case 0x5:
                inst = f"NEG{s}"
            case 0x8:
                inst = f"DIV{s}"
            case 0xC:
                inst = f"MUL{s}"
            case 0xD:
                inst = f"ABS{s}"
            case _:
                raise UndError(op8, self.pc)
        return Opcode(self.offset, inst, operands)

    def _decode12(self, op8: int) -> OpcodeABC:
        # format 12: 1111_1110
        msg: str
        if self.debug_dis:
            print("f12 opcode")
        msg = "f12 opcode"
        raise UndError(op8, self.pc, msg)

    def _decode13(self, op8: int) -> OpcodeABC:
        # format 13: 1001_1110
        msg: str
        if self.debug_dis:
            print("f13 opcode")
        msg = "f13 opcode"
        raise UndError(op8, self.pc, msg)

    def _decode14(self, op8: int) -> OpcodeABC:
        # format 14: gggg_gsss_s0oo_ooii_0001_1110
        msg: str
        byte1: int = self.fetch_byte()
        byte2: int = self.fetch_byte()
        op24: int = op8 | byte1 << 8 | byte2 << 16
        op_int: int = op24 >> 8 & 0b11
        opcode: int = op24 >> 10 & 0b1111
        op_short: int = op24 >> 15 & 0b1111
        op_gen1: int = op24 >> 19 & 0b11111
        if self.debug_dis:
            print(f"f14 opcode:{opcode:04b} int:{op_int:02b} short:{op_short:04b} gen1:{op_gen1:05b}")
        if not self.cfg_M:
            msg = "M not set in f14 opcode"
            raise UndError(op8, self.pc, msg)
        if opcode > 3:
            msg = f"Invalid f14 opcode: {opcode:04b}"
            raise UndError(op8, self.pc, msg)
        if op_int == 0b10:
            msg = "Invalid size in f14 opcode"
            raise UndError(op8, self.pc, msg)
        if opcode in {0x0, 0x1} and op_short != 0:
            msg = f"Invalid short in f14 opcode: {op_short:04b}"
            raise UndError(op8, self.pc, msg)
        if opcode in {0x2, 0x3} and op_short not in MMUREG_STR:
            msg = f"Invalid mmureg in f14 opcode: {op_short:04b}"
            raise UndError(op8, self.pc, msg)
        if op_int != 0b11:
            msg = f"Invalid size in f14 opcode: {op_int:02b}"
            raise UndError(op8, self.pc, msg)
        inst: str = ""
        s: str = _INT_STR[op_int]
        gen: list[GenOperand] = self._gen([GenMode(op_gen1, s)])
        operands: list[Operand] = []
        match opcode:
            case 0x0:
                inst = "RDVAL"
                gen[0].set_type(OperandType.ADDRESS)
                operands = [gen[0]]
            case 0x1:
                inst = "WRVAL"
                gen[0].set_type(OperandType.ADDRESS)
                operands = [gen[0]]
            case 0x2:
                inst = "LMR"
                gen[0].set_type(OperandType.DATA)
                operands = [MMURegOperand(op_short), gen[0]]
            case 0x3:
                inst = "SMR"
                gen[0].set_type(OperandType.DATA)
                operands = [MMURegOperand(op_short), gen[0]]
            case _:
                raise UndError(op8, self.pc)
        return Opcode(self.offset, inst, operands)

    def _decode15(self, op8: int) -> OpcodeABC:
        # format 15: nnn1_0110
        msg: str
        op_form: int = op8 >> 5 & 0b111
        if self.debug_dis:
            print(f"f15 opcode form:{op_form:03b}")
        msg = f"f15 opcode: {op_form:03b}"
        raise UndError(op8, self.pc, msg)

    def _decode16(self, op8: int) -> OpcodeABC:
        # format 16: 0101_1110
        msg: str
        if self.debug_dis:
            print("f16 opcode")
        msg = "f16 opcode"
        raise UndError(op8, self.pc, msg)

    def _decode17(self, op8: int) -> OpcodeABC:
        # format 17: 1101_1110
        msg: str
        if self.debug_dis:
            print("f17 opcode")
        msg = "f17 opcode"
        raise UndError(op8, self.pc, msg)

    def _decode18(self, op8: int) -> OpcodeABC:
        # format 18: 1000_1110
        msg: str
        if self.debug_dis:
            print("f18 opcode")
        msg = "f18 opcode"
        raise UndError(op8, self.pc, msg)

    def _decode19(self, op8: int) -> OpcodeABC:
        # format 19: xxx0_0110
        msg: str
        op_ignored: int = op8 >> 5 & 0b111
        if self.debug_dis:
            print(f"f19 opcode ign:{op_ignored:03b}")
        msg = f"f19 opcode: {op_ignored:03b}"
        raise UndError(op8, self.pc, msg)
