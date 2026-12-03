"""N32 cpu class."""

from typing import TYPE_CHECKING, NamedTuple, override

from n32dis.base import Fmt, RefType
from n32dis.classification import CfError
from n32dis.commands import make_byte, make_double, make_dword, make_float, make_word
from n32dis.cpu import (
    CondJumpOpcode,
    CpuBase,
    JsrOpcode,
    JumpOpcode,
    Opcode,
    OperandBase,
    OperandType,
    StopOpcode,
    UndError,
)
from n32dis.formatter import flt_fmt, sdec_fmt, uhex_fmt
from n32dis.n32.base import IndexData, N32DisRefABC
from n32dis.n32.classifications import CaseDataCf, SvcNumCf
from n32dis.util import (
    cn,
    int_from_bytes_be,
    int_to_bytes,
    offset_sign,
    offset_sign_pc,
    sign_extend4,
    sign_extend7,
    sign_extend14,
    sign_extend30,
    to_unsigned32,
)

if TYPE_CHECKING:
    from n32dis.base import AsmABC, CfType, DisRefABC, MemorySpaceABC, OpcodeABC

ADDRESS_BITS: int = 24
"""Size of address space in bits."""

INDEXSCALE_STR: list[str] = ["B", "W", "D", "Q"]
REG_SIZE: dict[str, int] = {
    "B": 1,
    "W": 2,
    "D": 4,
    "Q": 8,
    "F": 4,
    "L": 8,
}
PROCREG_STR: dict[int, str] = {
    0: "UPSR",
    8: "FP",
    9: "SP",
    10: "SB",
    13: "PSR",
    14: "INTBASE",
    15: "MOD",
}
GENPR_STR: list[str] = ["FP", "SP", "SB", "PC"]
MMUREG_STR: dict[int, str] = {
    0: "BPO0",
    1: "BPR1",
    4: "PF0",
    5: "PF1",
    8: "SC",
    10: "MSR",
    12: "PTB0",
    13: "PTB1",
    15: "EIA",
}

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


class N32Cpu(CpuBase):
    """N32 CPU class."""

    def __init__(self, *, mem: MemorySpaceABC, cfg_f: bool = True, cfg_m: bool = False) -> None:
        """Initialise N32Cpu, providing memory dump.

        :param mem: instance of MemorySpaceABC
        :type mem: MemorySpaceABC, optional
        :param cfg_f: FPU configuration flag
        :type cfg_f: bool, optional
        :param cfg_m: MMU configuration flag
        :type cfg_m: bool, optional
        """
        super().__init__(mem=mem)
        self.cfg_F: bool = cfg_f
        """FPU configuration flag."""
        self.cfg_M: bool = cfg_m
        """MMU configuration flag."""
        self.debug_dis: bool = False
        """Print disassembler debug output."""

    @property
    @override
    def address_bits(self) -> int:
        """Get size of CPU address space in bits.

        :return: address space bits
        :rtype: int
        """
        return ADDRESS_BITS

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

    def _gen(self, gen: list[GenMode]) -> list[GenOperandBase]:
        msg: str
        assert 0 < len(gen) <= 2
        op_list: list[GenOperandBase] = []
        indexed: dict[int, GenIndex] = {}
        i: int
        m: GenMode
        for i, m in enumerate(gen):
            if m.gen >= 28:
                assert 28 <= m.gen <= 31
                index8: int = self.fetch_byte()
                indexed[i] = GenIndex(index8 & 0b111, INDEXSCALE_STR[m.gen & 0b11])
                if index8 >> 3 in {19, 20, 28, 29, 30, 31}:
                    msg = f"Invalid basemode: {index8 >> 3}"
                    raise GenError(i, self.pc, msg)
                gen[i] = GenMode(index8 >> 3, m.size)
        for i, m in enumerate(gen):
            assert 0 <= m.gen <= 27
            op: GenOperandBase | None = None
            disp1: int
            disp2: int
            if 0 <= m.gen <= 7:
                if m.size in {"F", "L"}:
                    op = RegFGenOperand(m.size, m.gen & 0b111)
                else:
                    op = RegGenOperand(m.size, m.gen & 0b111)
            elif 8 <= m.gen <= 15:
                disp1 = self._disp()
                op = RegRelGenOperand(m.size, m.gen & 0b111, disp1)
            elif 16 <= m.gen <= 17:
                disp1 = self._disp()
                disp2 = self._disp()
                op = MemRelGenOperand(m.size, m.gen & 0b11, disp1, disp2)
            elif m.gen == 18:
                disp1 = self._disp()
                disp2 = self._disp()
                op = SBRelGenOperand(m.size, disp1, disp2)
            elif m.gen == 19:
                msg = f"Reserved mode: {m.gen}"
                raise GenError(i, self.pc, msg)
            elif m.gen == 20:
                b: bytes = self.fetch_bytes(REG_SIZE[m.size])
                vi: int
                if m.size in {"F", "L"}:
                    vi = int_from_bytes_be(b)
                    op = ImmFGenOperand(m.size, vi)
                else:
                    vi = int_from_bytes_be(b, signed=True)
                    op = ImmGenOperand(m.size, vi)
            elif m.gen == 21:
                disp1 = self._disp()
                op = AbsGenOperand(m.size, disp1)
            elif m.gen == 22:
                disp1 = self._disp()
                disp2 = self._disp()
                op = ExtGenOperand(m.size, disp1, disp2)
            elif m.gen == 23:
                op = TOSGenOperand(m.size)
            elif 24 <= m.gen <= 25:
                disp1 = self._disp()
                op = MemGenOperand(m.size, m.gen & 0b11, disp1)
            elif m.gen == 26:
                disp1 = self._disp()
                op = SBGenOperand(m.size, disp1)
            elif m.gen == 27:
                disp1 = self._disp()
                op = PCGenOperand(m.size, disp1)
            if i in indexed:
                assert op is not None
                op = IndexGenOperand(m.size, indexed[i].reg, indexed[i].scale, op)
            assert op is not None
            op_list.append(op)
        return op_list

    def _decode0(self, op8: int) -> OpcodeABC:
        # format 0: cccc_1010
        op_cond: int = op8 >> 4 & 0b1111
        if self.debug_dis:
            print(f"f0 cond:{op_cond:04b}")
        op_imp1: int = self._disp()
        inst: str = f"B{_COND_STR[op_cond]}"
        operands: list[OperandBase] = [PCDispOperand(op_imp1)]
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
        operands: list[OperandBase] = []
        match opcode:
            case 0x0:
                op_imp1 = self._disp()
                inst = "BSR"
                operands = [PCDispOperand(op_imp1)]
                return JsrOpcode(self.offset, inst, operands, t=0)
            case 0x1:
                op_imp1 = self._disp()
                inst = "RET"
                operands = [OperandBase(op_imp1)]
                return StopOpcode(self.offset, inst, operands)
            case 0x2:
                op_imp1 = self._disp()
                inst = "CXP"
                operands = [ExternalOperand(op_imp1)]
                return CxpOpcode(self.offset, inst, operands, t=0)
            case 0x3:
                op_imp1 = self._disp()
                inst = "RXP"
                operands = [OperandBase(op_imp1)]
                return RxpOpcode(self.offset, inst, operands)
            case 0x4:
                op_imp1 = self._disp()
                inst = "RETT"
                operands = [OperandBase(op_imp1)]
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
                operands = [RegListOperand(op_imp1), OperandBase(op_imp2)]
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
        gen: list[GenOperandBase] = self._gen([GenMode(op_gen1, s)])
        gen[0].set_type(OperandType.DATA)
        operands: list[OperandBase] = []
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
        gen: list[GenOperandBase] = self._gen([GenMode(op_gen1, s)])
        gen[0].set_type(OperandType.DATA)
        operands: list[OperandBase] = [gen[0]]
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
        gen: list[GenOperandBase] = self._gen([GenMode(op_gen1, s), GenMode(op_gen2, s)])
        gen[0].set_type(OperandType.DATA)
        gen[1].set_type(OperandType.DATA)
        operands: list[OperandBase] = [gen[0], gen[1]]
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
        operands: list[OperandBase] = []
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
        gen: list[GenOperandBase] = self._gen([GenMode(op_gen1, s1), GenMode(op_gen2, s)])
        gen[0].set_type(OperandType.DATA)
        gen[1].set_type(OperandType.DATA)
        operands: list[OperandBase] = [gen[0], gen[1]]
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
        gen: list[GenOperandBase] = self._gen([GenMode(op_gen1, s1), GenMode(op_gen2, s2)])
        gen[0].set_type(OperandType.DATA)
        gen[1].set_type(OperandType.DATA)
        operands: list[OperandBase] = [gen[0], gen[1]]
        match opcode:
            case 0x0:
                op_imp1 = self._disp()
                inst = f"MOVM{s}"
                operands.append(OperandBase(op_imp1 // REG_SIZE[s] + 1))
                gen[0].set_type(OperandType.ADDRESS)
                gen[1].set_type(OperandType.ADDRESS)
            case 0x1:
                op_imp1 = self._disp()
                inst = f"CMPM{s}"
                operands.append(OperandBase(op_imp1 // REG_SIZE[s] + 1))
                gen[0].set_type(OperandType.ADDRESS)
                gen[1].set_type(OperandType.ADDRESS)
            case 0x2:
                op_imp1 = self.fetch_byte()
                inst = f"INSS{s}"
                operands.append(OperandBase(op_imp1 >> 5))
                operands.append(OperandBase(op_imp1 & 0b11111 + 1))
                gen[1].set_type(OperandType.OTHER)
            case 0x3:
                op_imp1 = self.fetch_byte()
                inst = f"EXTS{s}"
                operands.append(OperandBase(op_imp1 >> 5))
                operands.append(OperandBase(op_imp1 & 0b11111 + 1))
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
        gen: list[GenOperandBase] = self._gen([GenMode(op_gen1, s), GenMode(op_gen2, s2)])
        gen[0].set_type(OperandType.DATA)
        gen[1].set_type(OperandType.DATA)
        operands: list[OperandBase] = []
        match opcode:
            case 0x0:
                op_imp1 = self._disp()
                inst = f"EXT{s}"
                operands = [RegOperand(op_reg), gen[0], gen[1], OperandBase(op_imp1)]
                gen[0].set_type(OperandType.OTHER)
            case 0x1:
                inst = "CVTP"
                operands = [RegOperand(op_reg), gen[0], gen[1]]
                gen[0].set_type(OperandType.ADDRESS)
            case 0x2:
                op_imp1 = self._disp()
                inst = f"INS{s}"
                operands = [RegOperand(op_reg), gen[0], gen[1], OperandBase(op_imp1)]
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
        gen: list[GenOperandBase]
        operands: list[OperandBase] = []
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
        gen: list[GenOperandBase] = self._gen([GenMode(op_gen1, s), GenMode(op_gen2, s)])
        gen[0].set_type(OperandType.DATA)
        gen[1].set_type(OperandType.DATA)
        operands: list[OperandBase] = [gen[0], gen[1]]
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
        gen: list[GenOperandBase] = self._gen([GenMode(op_gen1, s)])
        operands: list[OperandBase] = []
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


def make_gen_data(d: DisRefABC, size: str, address: int, count: int = 1) -> int:
    """Make a data classification based on gen operand size.

    :param d: DisRefABC instance
    :type d: DisRefABC
    :param size: operand size
    :type size: str
    :param address: target address
    :type address: int
    :param count: count
    :type count: int, optional
    :return: length of classification
    :rtype: int
    """
    msg: str
    if size == "B":
        return make_byte(d, address, count)
    if size == "W":
        return make_word(d, address, count)
    if size == "D":
        return make_dword(d, address, count)
    if size == "Q":
        return make_dword(d, address, count * 2)
    if size == "F":
        return make_float(d, address, count)
    if size == "L":
        return make_double(d, address, count)
    msg = f"Invalid size: {size!r}"
    raise CfError(msg)


def make_case_data(d: DisRefABC, size: str, address: int, base: int, count: int = 1) -> int:
    """Make a data classification based on case gen operand size.

    :param d: DisRefABC instance
    :type d: DisRefABC
    :param size: operand size
    :type size: str
    :param address: target address
    :type address: int
    :param base: base address
    :type base: int
    :param count: count
    :type count: int, optional
    :return: length of classification
    :rtype: int
    """
    msg: str
    width: int
    if size == "B":
        width = 1
    elif size == "W":
        width = 2
    elif size == "D":
        width = 4
    else:
        msg = f"Invalid size: {size!r}"
        raise CfError(msg)
    length: int = count * width
    if not d.is_all_init(address, length):
        msg = f"CASE data has UNINIT: 0x{address:04X}"
        raise CfError(msg)
    d.add_cf(address, CaseDataCf(length, width, base))
    return length


class QuickOperand(OperandBase):
    """Quick Operand class."""

    @override
    def __str__(self) -> str:
        return f"={self.value}"

    @property
    @override
    def default_fmt(self) -> Fmt | None:
        """Get default data formatter for Cf.

        :return: formatter
        :rtype: Fmt|None
        """
        return sdec_fmt

    @override
    def emit(self, d: AsmABC) -> str:
        """Emit string representation of operand.

        :param d: assembler instance
        :type d: AsmABC
        :return: string representation of operand
        :rtype: str
        """
        assert self._address is not None
        assert self._index is not None
        assert self._finalised
        value: str = self.fmt(int_to_bytes(self.value, signed=True), d)
        return f"={value}"


class ExternalOperand(OperandBase):
    """External Operand class."""

    @override
    def __str__(self) -> str:
        return f"EXTERNAL({self.value})"

    @override
    def target(self, d: DisRefABC) -> int | None:
        """Return target address of operand.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: target address
        :rtype: int|None
        """
        assert self._address is not None
        assert isinstance(d, N32DisRefABC)
        return d.get_ext_address(self.value, self._address)

    @override
    def finalise(self, d: DisRefABC) -> None:
        """Finalise target and label.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        assert self._address is not None
        assert isinstance(d, N32DisRefABC)
        super().finalise(d)
        self._label: str | None = d.get_ext_label(self.value, self._address)

    @override
    def emit(self, d: AsmABC) -> str:
        """Emit string representation of operand.

        :param d: assembler instance
        :type d: AsmABC
        :return: string representation of operand
        :rtype: str
        """
        assert self._address is not None
        assert self._index is not None
        assert self._finalised
        value: str
        if self._label is not None:
            value = self._label
        else:
            value = str(self)
        return value


class PCDispOperand(OperandBase):
    """PCDisp Operand class."""

    def __init__(self, v: int, *, t: OperandType = OperandType.ADDRESS) -> None:
        """Initialise PCDispOperand.

        :param v: value
        :type v: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        super().__init__(v, t=t)

    @override
    def __str__(self) -> str:
        return f"${offset_sign_pc(self.value)}"

    @override
    def target(self, d: DisRefABC) -> int | None:
        """Return target address of operand.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: target address
        :rtype: int|None
        """
        assert self._address is not None
        return self._address + self.value

    @override
    def emit(self, d: AsmABC) -> str:
        """Emit string representation of operand.

        :param d: assembler instance
        :type d: AsmABC
        :return: string representation of operand
        :rtype: str
        """
        assert self._address is not None
        assert self._index is not None
        assert self._finalised
        assert self._target is not None
        assert self._label is not None
        return self._label


class RegListOperand(OperandBase):
    """RegList Operand class."""

    def __init__(self, v: int, *, t: OperandType = OperandType.OTHER) -> None:
        """Initialise RegListOperand.

        :param v: reglist
        :type v: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        assert 0x00 <= v <= 0xFF
        super().__init__(v, t=t)

    @override
    def __str__(self) -> str:
        regs: str = ",".join([f"R{i}" for i in range(8) if self.value & 1 << i])
        return f"[{regs}]"


class RegListROperand(RegListOperand):
    """RegListR Operand class."""

    @override
    def __str__(self) -> str:
        regs: str = ",".join([f"R{i}" for i in range(8) if self.value & 1 << (7 - i)])
        return f"[{regs}]"


class ProcRegOperand(OperandBase):
    """ProcReg Operand class."""

    def __init__(self, v: int, *, t: OperandType = OperandType.OTHER) -> None:
        """Initialise ProcRegOperand.

        :param v: procreg
        :type v: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        assert v in PROCREG_STR
        super().__init__(v, t=t)

    @override
    def __str__(self) -> str:
        return PROCREG_STR[self.value]


class StrOperand(OperandBase):
    """Str Operand class."""

    def __init__(self, v: int, *, t: OperandType = OperandType.OTHER) -> None:
        """Initialise StrOperand.

        :param v: str operand
        :type v: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        assert 0b0000 <= v <= 0b1111
        super().__init__(v, t=t)

    @override
    def __str__(self) -> str:
        o: list[str] = []
        if self.value & 0b1100 == 0b0100:
            o.append("W")
        elif self.value & 0b1100 == 0b1100:
            o.append("U")
        if self.value & 0b0010:
            o.append("B")
        if o:
            return f"[{','.join(o)}]"
        return ""


class CfgListOperand(OperandBase):
    """CfgList Operand class."""

    def __init__(self, v: int, *, t: OperandType = OperandType.OTHER) -> None:
        """Initialise CfgListOperand.

        :param v: cfglist
        :type v: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        assert 0b0000 <= v <= 0b1111
        super().__init__(v, t=t)

    @override
    def __str__(self) -> str:
        o: list[str] = []
        if self.value & 0b0001:
            o.append("I")
        if self.value & 0b0010:
            o.append("F")
        if self.value & 0b0100:
            o.append("M")
        if self.value & 0b1000:
            o.append("C")
        return f"[{','.join(o)}]"


class RegOperand(OperandBase):
    """Register Operand class."""

    def __init__(self, v: int, *, t: OperandType = OperandType.OTHER) -> None:
        """Initialise RegOperand.

        :param v: register
        :type v: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        assert 0 <= v <= 7
        super().__init__(v, t=t)

    @override
    def __str__(self) -> str:
        return f"R{self.value}"


class MMURegOperand(OperandBase):
    """MMUReg Operand class."""

    def __init__(self, v: int, *, t: OperandType = OperandType.OTHER) -> None:
        """Initialise MMURegOperand.

        :param v: mmureg
        :type v: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        assert v in MMUREG_STR
        super().__init__(v, t=t)

    @override
    def __str__(self) -> str:
        return MMUREG_STR[self.value]


class GenOperandBase(OperandBase):
    """Gen Operand class."""

    def __init__(self, s: str, v: int, *, t: OperandType = OperandType.OTHER) -> None:
        """Initialise GenOperand.

        :param s: gen size
        :type s: str
        :param v: operand value
        :type v: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        assert s in REG_SIZE
        super().__init__(v, t=t)
        self.size: str = s
        """gen size."""
        self.indexed: bool = False
        """Is this part of an indexed operand?"""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(s={self.size!r},v={self.value},t={self.type})"

    @override
    def __str__(self) -> str:
        return f"gen{self.size}({self.value})"

    @override
    def __eq__(self, value: object, /) -> bool:
        if type(self) is not type(value):
            return NotImplemented
        if not isinstance(value, GenOperandBase):
            return NotImplemented
        return (self.size, self.value) == (value.size, value.value)

    @override
    def __hash__(self) -> int:
        return hash((type(self), self.size, self.value))

    @override
    def update_references(self, d: DisRefABC) -> None:
        """Update references for operands.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        assert self._address is not None
        assert not self.indexed
        super().update_references(d)
        assert isinstance(d, N32DisRefABC)
        target: int | None = self.target(d)
        if target is not None and d.data_valid(target):
            if self.type == OperandType.DATA:
                try:
                    _ = make_gen_data(d, self.size, target)
                except CfError as exc:
                    d.add_note(self._address, str(exc))


class RegGenOperand(GenOperandBase):
    """Register Gen Operand class."""

    def __init__(self, s: str, v: int, *, t: OperandType = OperandType.OTHER) -> None:
        """Initialise RegGenOperand.

        :param s: gen size
        :type s: str
        :param v: register
        :type v: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        assert 0 <= v <= 7
        super().__init__(s, v, t=t)

    @override
    def __str__(self) -> str:
        return f"R{self.value}"


class RegFGenOperand(RegGenOperand):
    """Float Register Gen Operand class."""

    def __init__(self, s: str, v: int, *, t: OperandType = OperandType.OTHER) -> None:
        """Initialise RegFGenOperand.

        :param s: gen size
        :type s: str
        :param v: register
        :type v: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        assert s in {"F", "L"}
        super().__init__(s, v, t=t)

    @override
    def __str__(self) -> str:
        return f"F{self.value}"


class RegRelGenOperand(RegGenOperand):
    """Register Relative Gen Operand class."""

    def __init__(self, s: str, v: int, o: int, *, t: OperandType = OperandType.OTHER) -> None:
        """Initialise RegRelGenOperand.

        :param s: gen size
        :type s: str
        :param v: register
        :type v: int
        :param o: relative offset
        :type o: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        super().__init__(s, v, t=t)
        self.offset: int = o
        """Relative offset."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(s={self.size!r},v={self.value},o={self.offset},t={self.type})"

    @override
    def __str__(self) -> str:
        return f"{self.offset}(R{self.value})"

    @override
    def __eq__(self, value: object, /) -> bool:
        if type(self) is not type(value):
            return NotImplemented
        if not isinstance(value, RegRelGenOperand):
            return NotImplemented
        return (self.size, self.value, self.offset) == (value.size, value.value, value.offset)

    @override
    def __hash__(self) -> int:
        return hash((type(self), self.size, self.value, self.offset))


class MemRelGenOperand(GenOperandBase):
    """Memory Relative Gen Operand class."""

    def __init__(self, s: str, v: int, o1: int, o2: int, *, t: OperandType = OperandType.OTHER) -> None:
        """Initialise MemRelGenOperand.

        :param s: gen size
        :type s: str
        :param v: proc reg
        :type v: int
        :param o1: offset 1
        :type o1: int
        :param o2: offset 2
        :type o2: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        assert 0 <= v <= 2
        _ = t
        super().__init__(s, v)
        self.offset1: int = o1
        """Inner offset."""
        self.offset2: int = o2
        """Outer offset."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(s={self.size!r},v={self.value},o1={self.offset1},o2={self.offset2},t={self.type})"

    @override
    def __str__(self) -> str:
        return f"{self.offset2}({self.offset1}({GENPR_STR[self.value]}))"

    @override
    def __eq__(self, value: object, /) -> bool:
        if type(self) is not type(value):
            return NotImplemented
        if not isinstance(value, MemRelGenOperand):
            return NotImplemented
        return (self.size, self.value, self.offset1, self.offset2) == (
            value.size,
            value.value,
            value.offset1,
            value.offset2,
        )

    @override
    def __hash__(self) -> int:
        return hash((type(self), self.size, self.value, self.offset1, self.offset2))


class SBRelGenOperand(MemRelGenOperand):
    """SB Relative Gen Operand class."""

    def __init__(self, s: str, o1: int, o2: int, *, t: OperandType = OperandType.OTHER) -> None:
        """Initialise SBRelGenOperand.

        :param s: gen size
        :type s: str
        :param o1: offset 1
        :type o1: int
        :param o2: offset 2
        :type o2: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        super().__init__(s, 2, o1, o2, t=t)

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(s={self.size!r},o1={self.offset1},o2={self.offset2},t={self.type})"

    @override
    def __str__(self) -> str:
        return f"{self.offset2}({self.offset1}({GENPR_STR[self.value]}))"

    @override
    def target_indirect(self, d: DisRefABC) -> int | None:
        """Return indirect target address of operand.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: indirect target address
        :rtype: int|None
        """
        assert self._address is not None
        assert isinstance(d, N32DisRefABC)
        return d.get_sb_address(self.offset1, self._address)

    @override
    def finalise(self, d: DisRefABC) -> None:
        """Finalise target and label.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        assert self._address is not None
        assert isinstance(d, N32DisRefABC)
        super().finalise(d)
        if self._label is None:
            self._label: str | None = d.get_sb_label(self._address)

    @override
    def emit(self, d: AsmABC) -> str:
        """Emit string representation of operand.

        :param d: assembler instance
        :type d: AsmABC
        :return: string representation of operand
        :rtype: str
        """
        assert self._address is not None
        assert self._index is not None
        assert self._finalised
        value: str
        if self._label is not None:
            if self._target is not None:
                value = f"{self.offset2}({self._label})"
            else:
                value = f"{self.offset2}({self._label}{offset_sign(self.offset1)})"
        else:
            value = str(self)
        return value


class ImmGenOperand(GenOperandBase):
    """Immediate Gen Operand class."""

    @override
    def __str__(self) -> str:
        return f"={self.value}"

    @property
    @override
    def default_fmt(self) -> Fmt | None:
        """Get default data formatter for Cf.

        :return: formatter
        :rtype: Fmt|None
        """
        return sdec_fmt

    @override
    def emit(self, d: AsmABC) -> str:
        """Emit string representation of operand.

        :param d: assembler instance
        :type d: AsmABC
        :return: string representation of operand
        :rtype: str
        """
        assert self._address is not None
        assert self._index is not None
        assert self._finalised
        value: str = self.fmt(int_to_bytes(self.value, width=REG_SIZE[self.size], signed=True), d)
        return f"={value}"


class ImmFGenOperand(GenOperandBase):
    """Immediate Float Gen Operand class."""

    @override
    def __str__(self) -> str:
        return f"=0x{self.value:X}"

    @property
    @override
    def default_fmt(self) -> Fmt | None:
        """Get default data formatter for Cf.

        :return: formatter
        :rtype: Fmt|None
        """
        return flt_fmt

    @override
    def emit(self, d: AsmABC) -> str:
        """Emit string representation of operand.

        :param d: assembler instance
        :type d: AsmABC
        :return: string representation of operand
        :rtype: str
        """
        assert self._address is not None
        assert self._finalised
        value: str = self.fmt(int_to_bytes(self.value, width=REG_SIZE[self.size]), d)
        return f"={value}"


class AbsGenOperand(GenOperandBase):
    """Absolute Gen Operand class."""

    @override
    def __str__(self) -> str:
        v: int = to_unsigned32(self.value)
        return f"@0x{v:X}"

    @override
    def target(self, d: DisRefABC) -> int | None:
        """Return target address of operand.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: target address
        :rtype: int|None
        """
        assert self._address is not None
        _ = d
        v: int = to_unsigned32(self.value)
        return v

    @property
    @override
    def default_fmt(self) -> Fmt | None:
        """Get default data formatter for Cf.

        :return: formatter
        :rtype: Fmt|None
        """
        if self._opcode == "ADDR" and self._index == 0:
            # ADDR @xxx, xxx is usually loading a constant value, rather than an address
            return sdec_fmt
        return uhex_fmt

    @override
    def emit(self, d: AsmABC) -> str:
        """Emit string representation of operand.

        :param d: assembler instance
        :type d: AsmABC
        :return: string representation of operand
        :rtype: str
        """
        assert self._address is not None
        assert self._index is not None
        assert self._finalised
        value: str
        if self._label is not None:
            value = self._label
        else:
            value = self.fmt(int_to_bytes(self.value, width=4, signed=True), d)
        return f"@{value}"


class ExtGenOperand(GenOperandBase):
    """External Gen Operand class."""

    def __init__(self, s: str, v: int, o: int, *, t: OperandType = OperandType.OTHER) -> None:
        """Initialise ExtGenOperand.

        :param s: gen size
        :type s: str
        :param v: link entry
        :type v: int
        :param o: offset from link entry
        :type o: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        super().__init__(s, v, t=t)
        self.offset: int = o
        """Link offset."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(s={self.size!r},v={self.value},o={self.offset},t={self.type})"

    @override
    def __str__(self) -> str:
        return f"EXT({self.value}){offset_sign(self.offset)}"

    @override
    def __eq__(self, value: object, /) -> bool:
        if type(self) is not type(value):
            return NotImplemented
        if not isinstance(value, ExtGenOperand):
            return NotImplemented
        return (self.size, self.value, self.offset) == (value.size, value.value, value.offset)

    @override
    def __hash__(self) -> int:
        return hash((type(self), self.size, self.value, self.offset))

    @override
    def target(self, d: DisRefABC) -> int | None:
        """Return target address of operand.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: target address
        :rtype: int|None
        """
        assert self._address is not None
        assert isinstance(d, N32DisRefABC)
        return d.get_ext_address(self.value, self._address, self.offset)

    @override
    def finalise(self, d: DisRefABC) -> None:
        """Finalise target and label.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        assert self._address is not None
        assert isinstance(d, N32DisRefABC)
        super().finalise(d)
        if self._label is None:
            self._label: str | None = d.get_ext_label(self.value, self._address)

    @override
    def emit(self, d: AsmABC) -> str:
        """Emit string representation of operand.

        :param d: assembler instance
        :type d: AsmABC
        :return: string representation of operand
        :rtype: str
        """
        assert self._address is not None
        assert self._index is not None
        assert self._finalised
        value: str
        if self._label is not None:
            if self._target is not None:
                value = self._label
            else:
                value = f"{self._label}{offset_sign(self.offset)}"
        else:
            value = str(self)
        return value


class TOSGenOperand(GenOperandBase):
    """TOS Gen Operand class."""

    def __init__(self, s: str, *, t: OperandType = OperandType.OTHER) -> None:
        """Initialise TOSGenOperand.

        :param s: gen size
        :type s: str
        :param t: operand data type
        :type t: OperandType, optional
        """
        super().__init__(s, v=0, t=t)

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(s={self.size!r},t={self.type})"

    @override
    def __str__(self) -> str:
        return "TOS"


class MemGenOperand(GenOperandBase):
    """Memory Gen Operand class."""

    def __init__(self, s: str, v: int, o: int, *, t: OperandType = OperandType.OTHER) -> None:
        """Initialise MemGenOperand.

        :param s: gen size
        :type s: str
        :param v: proc reg
        :type v: int
        :param o: offset
        :type o: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        assert 0 <= v <= 3
        super().__init__(s, v, t=t)
        self.offset: int = o
        """Memory offset."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(s={self.size!r},v={self.value},o={self.offset},t={self.type})"

    @override
    def __str__(self) -> str:
        return f"{self.offset}({GENPR_STR[self.value]})"

    @override
    def __eq__(self, value: object, /) -> bool:
        if type(self) is not type(value):
            return NotImplemented
        if not isinstance(value, MemGenOperand):
            return NotImplemented
        return (self.size, self.value, self.offset) == (value.size, value.value, value.offset)

    @override
    def __hash__(self) -> int:
        return hash((type(self), self.size, self.value, self.offset))


class SBGenOperand(MemGenOperand):
    """SB Gen Operand class."""

    def __init__(self, s: str, o: int, *, t: OperandType = OperandType.OTHER) -> None:
        """Initialise SBGenOperand.

        :param s: gen size
        :type s: str
        :param o: offset
        :type o: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        super().__init__(s, v=2, o=o, t=t)

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(s={self.size!r},o={self.offset},t={self.type})"

    @override
    def __str__(self) -> str:
        return f"{self.offset}({GENPR_STR[self.value]})"

    @override
    def target(self, d: DisRefABC) -> int | None:
        """Return target address of operand.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: target address
        :rtype: int|None
        """
        assert self._address is not None
        assert isinstance(d, N32DisRefABC)
        return d.get_sb_address(self.offset, self._address)

    @override
    def finalise(self, d: DisRefABC) -> None:
        """Finalise target and label.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        assert self._address is not None
        assert isinstance(d, N32DisRefABC)
        super().finalise(d)
        if self._label is None:
            self._label: str | None = d.get_sb_label(self._address)

    @override
    def emit(self, d: AsmABC) -> str:
        """Emit string representation of operand.

        :param d: assembler instance
        :type d: AsmABC
        :return: string representation of operand
        :rtype: str
        """
        assert self._address is not None
        assert self._index is not None
        assert self._finalised
        value: str
        if self._label is not None:
            if self._target is not None:
                value = self._label
            else:
                value = f"{self._label}{offset_sign(self.offset)}"
        else:
            value = str(self)
        return value


class PCGenOperand(MemGenOperand):
    """PC Gen Operand class."""

    def __init__(self, s: str, o: int, *, t: OperandType = OperandType.OTHER) -> None:
        """Initialise PCGenOperand.

        :param s: gen size
        :type s: str
        :param o: offset
        :type o: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        super().__init__(s, v=3, o=o, t=t)

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(s={self.size!r},o={self.offset},t={self.type})"

    @override
    def __str__(self) -> str:
        return f"${offset_sign_pc(self.offset)}"

    @override
    def target(self, d: DisRefABC) -> int | None:
        """Return target address of operand.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: target address
        :rtype: int|None
        """
        assert self._address is not None
        return self._address + self.offset

    @override
    def emit(self, d: AsmABC) -> str:
        """Emit string representation of operand.

        :param d: assembler instance
        :type d: AsmABC
        :return: string representation of operand
        :rtype: str
        """
        assert self._address is not None
        assert self._index is not None
        assert self._finalised
        assert self._target is not None
        assert self._label is not None
        return self._label


class IndexGenOperand(GenOperandBase):
    """Indexed Gen Operand class."""

    def __init__(self, s: str, v: int, sc: str, op: GenOperandBase, *, t: OperandType = OperandType.OTHER) -> None:
        """Initialise IndexGenOperand.

        :param s: gen size
        :type s: str
        :param v: index register
        :type v: int
        :param sc: index scale
        :type sc: str
        :param op: base operand
        :type op: GenOperandBase
        :param t: operand data type
        :type t: OperandType, optional
        """
        assert 0 <= v <= 7
        assert sc in INDEXSCALE_STR
        super().__init__(s, v, t=t)
        self.scale: str = sc
        """Index scale."""
        self.operand: GenOperandBase = op
        """Base Operand."""
        self._index_target: int | None = None
        """Target address for operand."""
        self._index_data: IndexData | None = None
        """Index data for operand."""
        self._has_target_override: bool = False
        """Does an index target exist for operand."""
        self.operand.indexed = True

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(s={self.size!r},v={self.value},sc={self.scale!r},op={self.operand!r},t={self.type})"

    @override
    def __str__(self) -> str:
        return f"{self.operand!s}[R{self.value}:{self.scale}]"

    @override
    def __eq__(self, value: object, /) -> bool:
        if type(self) is not type(value):
            return NotImplemented
        if not isinstance(value, IndexGenOperand):
            return NotImplemented
        return (self.size, self.value, self.scale, self.operand) == (
            value.size,
            value.value,
            value.scale,
            value.operand,
        )

    @override
    def __hash__(self) -> int:
        return hash((type(self), self.size, self.value, self.scale, self.operand))

    @override
    def set(self, address: int, index: int, opcode: str) -> None:
        """Set base address, index and parent opcode name of operand.

        :param address: address of classification
        :type address: int
        :param index: operand index
        :type index: int
        :param opcode: parent opcode name
        :type opcode: str
        """
        assert self._address is None
        assert self._index is None
        assert self._opcode is None
        super().set(address, index, opcode)
        self.operand.set(address, index, opcode)

    @override
    def set_jump_target(self, *, is_jump_target: bool = True) -> None:
        """Set if this operand is a jump target.

        :param is_jump_target: is this a jump target
        :type is_jump_target: bool
        """
        super().set_jump_target(is_jump_target=is_jump_target)
        self.operand.set_jump_target(is_jump_target=is_jump_target)

    @override
    def target_indirect(self, d: DisRefABC) -> int | None:
        """Return indirect target address of operand.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: indirect target address
        :rtype: int|None
        """
        assert self._address is not None
        if self._index_target is not None:
            return self._index_target
        return self.operand.target(d)

    @override
    def update_references(self, d: DisRefABC) -> None:
        """Update references for operands.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        assert self._address is not None
        assert isinstance(d, N32DisRefABC)
        base: int | None = self.operand.target(d)
        target_override: int | None = d.get_indextarget(self._address)
        if target_override is not None:
            base = target_override
            self._has_target_override = True
        if base is not None:
            self._index_data = d.get_indexdata(base)
            if self._index_data is not None:
                self._index_target = base + self._index_data.offset
                assert self._index_target is not None
                d.add_note(self._index_target, f"IndexGen ref: 0x{self._address:04X}")
                try:
                    if self.is_jump_target and self.type == OperandType.OTHER:
                        _ = make_case_data(d, self.size, self._index_target, self._address, self._index_data.size)
                    elif self.type == OperandType.DATA:
                        _ = make_gen_data(d, self.size, self._index_target, self._index_data.size)
                except CfError as exc:
                    d.add_note(self._address, str(exc))
            else:
                d.add_note(base, f"IndexGen without index_data ref: 0x{self._address:04X} {self!r}")
        # super call done after self._index_target update
        super().update_references(d)
        # don't call update_references on operand to avoid a direct reference to the base of the case data

    @override
    def finalise(self, d: DisRefABC) -> None:
        """Finalise target and label.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        assert self._address is not None
        assert isinstance(d, N32DisRefABC)
        super().finalise(d)
        self.operand.finalise(d)
        if self._index_target is not None and self._index_data is not None and not self._has_target_override:
            assert self._target == self._index_target
            assert self._target is not None
        else:
            # clear label set in super so we use base_operand instead
            self._label: str | None = None

    @override
    def emit(self, d: AsmABC) -> str:
        """Emit string representation of operand.

        :param d: assembler instance
        :type d: AsmABC
        :return: string representation of operand
        :rtype: str
        """
        assert self._address is not None
        assert self._index is not None
        assert self._finalised
        base_operand: str
        if self._label is not None:
            assert self._index_data is not None
            base_operand = f"{self._label}{offset_sign(-self._index_data.offset)}"
        else:
            base_operand = self.operand.emit(d)
        return f"{base_operand}[R{self.value}:{self.scale}]"


class CxpOpcode(JsrOpcode):
    """CXP jump Opcode class."""

    @override
    def update_references(self, d: DisRefABC) -> None:
        """Update references for classification.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        assert self._address is not None
        super().update_references(d)
        assert isinstance(d, N32DisRefABC)
        assert self.target_operand is not None
        o: OperandBase = self.operands[self.target_operand]
        assert isinstance(o, ExternalOperand)
        sub: int | str | None = d.get_ext_address(o.value, self._address)
        if sub is None:
            sub = d.get_ext_label(o.value, self._address)
        self._next_pc: int | None = d.sub_callback(sub, self._address + self.length)


class CxpdOpcode(JsrOpcode):
    """CXPD jump Opcode class."""

    @override
    def jump_target(self, d: DisRefABC) -> int | None:
        """Return jump target address.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: jump address
        :rtype: int|None
        """
        assert self._address is not None
        return None


class RxpOpcode(StopOpcode):
    """RXP return Opcode class."""


class SvcOpcode(JumpOpcode):
    """SVC Opcode class."""

    def __init__(self, l: int, i: str, op: list[OperandBase]) -> None:
        """Initialise SvcOpcode.

        :param l: length of instruction in bytes
        :type l: int
        :param i: instruction
        :type i: str
        :param op: operands
        :type op: list[OperandBase]
        """
        super().__init__(l, i, op, t=None)

    @property
    @override
    def end_of_block(self) -> bool:
        """Is this opcode the end of a block.

        :return: end of block
        :rtype: bool
        """
        return False

    @override
    def update_references(self, d: DisRefABC) -> None:
        """Update references for classification.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        assert self._address is not None
        super().update_references(d)
        d.add_cf(self._address + self.length, SvcNumCf(a=self._address))

    @override
    def next_pc(self, d: DisRefABC) -> list[int | None]:
        """Get list of possible next pc addresses.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: list of next pc addresses
        :rtype: list[int|None]
        """
        assert self._address is not None
        cf: CfType = d.get_cf(self._address + self.length)
        assert isinstance(cf, SvcNumCf)
        return cf.next_pc(d)


class CaseOpcode(JumpOpcode):
    """CASE jump Opcode class."""

    @override
    def update_references(self, d: DisRefABC) -> None:
        """Update references for classification.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        assert self._address is not None
        super().update_references(d)
        d.add_reference(self._address, RefType.JUMP)

    @override
    def jump_target(self, d: DisRefABC) -> int | None:
        """Return jump target address.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: jump address
        :rtype: int|None
        """
        assert self._address is not None
        if self.target_operand is not None:
            o: OperandBase = self.operands[self.target_operand]
            if isinstance(o, ImmGenOperand):
                return self._address + o.value
        return None

    @override
    def next_pc(self, d: DisRefABC) -> list[int | None]:
        """Get list of possible next pc addresses.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: list of next pc addresses
        :rtype: list[int|None]
        """
        assert self._address is not None
        if self.target_operand is not None:
            o: OperandBase = self.operands[self.target_operand]
            if isinstance(o, IndexGenOperand):
                target: int | None = o.target_indirect(d)
                if target is not None:
                    cf: CfType = d.get_cf(target)
                    if isinstance(cf, CaseDataCf):
                        return cf.next_pc(d)
        return super().next_pc(d)


class CheckOpcode(Opcode):
    """CHECK Opcode class."""

    @override
    def update_references(self, d: DisRefABC) -> None:
        """Update references for classification.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        assert self._address is not None
        super().update_references(d)
        o: OperandBase = self.operands[1]
        assert isinstance(o, GenOperandBase)
        target: int | None = o.target(d)
        if target is not None and d.data_valid(target):
            try:
                _ = make_gen_data(d, o.size, target, 2)
                d.add_fmt(target, sdec_fmt)
            except CfError as exc:
                d.add_note(self._address, str(exc))
