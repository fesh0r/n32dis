"""N32 disassembler."""

from abc import ABC, abstractmethod
from typing import NamedTuple, override

from n32dis.util import (
    cn,
    emit,
    int_to_float,
    is_printable,
    sign_extend4,
    sign_extend7,
    sign_extend14,
    sign_extend30,
    to_unsigned,
)

from .base import CfABC, DisDataABC, DisError, DisRefABC, ProcessorType
from .callbacks import noreturn_sub, pstring_sub
from .classification import (
    CfError,
    CondJumpOpcode,
    DoubleUninitCf,
    DWordCf,
    DWordRelocCf,
    DWordUninitCf,
    FloatUninitCf,
    JsrOpcode,
    JumpOpcode,
    Opcode,
    Operand,
    OperandType,
    StopOpcode,
)
from .data_n32 import PANDORA_SVC, SYMBOL_NORETURN, SYMBOL_PSTRING
from .dis import Dis, UndError

ALIGN_STR: dict[int, str] = {
    1: "BYTE",
    2: "WORD",
    4: "DOUBLE",
    8: "QUAD",
}

_INT_STR: list[str] = ["B", "W", "u", "D"]
_FLT_STR: list[str] = ["L", "F"]
_INDEXSCALE_STR: list[str] = ["B", "W", "D", "Q"]
_REG_SIZE: dict[str, int] = {
    "B": 1,
    "W": 2,
    "D": 4,
    "Q": 8,
    "F": 4,
    "L": 8,
}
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
_PROCREG_STR: dict[int, str] = {
    0: "UPSR",
    8: "FP",
    9: "SP",
    10: "SB",
    13: "PSR",
    14: "INTBASE",
    15: "MOD",
}
_GENPR_STR: list[str] = ["FP", "SP", "SB", "PC"]
_MMUREG_STR: dict[int, str] = {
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
_ASM_DATA: dict[str, dict[int, str]] = {
    "data": {
        1: "DCB",
        2: "DCW",
        4: "DCD",
    },
    "float": {
        4: "DCF",
        8: "DCL",
    },
    "uninit": {
        1: "ALLOCB",
        2: "ALLOCW",
        4: "ALLOCD",
    },
    "string": {
        1: "DCS",
    },
    "align": {
        1: "ALIGN",
    },
}


def _short_off_sign(value: int) -> str:
    if value:
        return f"{value:+}"
    return ""


def _short_off_pc(value: int) -> str:
    return _short_off_sign(value).replace("+", " + ").replace("-", " - ")


class N32DisDataABC(DisDataABC, ABC):
    """N32DisDataABC abstract base class."""

    @abstractmethod
    def get_ext_address(self, ext_no: int, offset: int) -> int | None:
        """Get address for given ext_no and offset.

        :param ext_no: ext_no
        :type ext_no: int
        :param offset: ext_no offset
        :type offset: int
        :return: address
        :rtype: int|None
        """
        ...

    @abstractmethod
    def get_ext_label(self, ext_no: int) -> str | None:
        """Get label for given ext_no.

        :param ext_no: ext_no
        :type ext_no: int
        :return: label
        :rtype: str|None
        """
        ...

    @abstractmethod
    def get_sb_address(self, offset: int) -> int | None:
        """Get address for given SB offset.

        :param offset: SB offset
        :type offset: int
        :return: address
        :rtype: int|None
        """
        ...

    @abstractmethod
    def get_sb_label(self) -> str | None:
        """Get label for SB.

        :return: label
        :rtype: str|None
        """
        ...


class GenError(DisError):
    """Invalid gen operand exception."""


class GenMode(NamedTuple):
    """namedtuple of Gen addressing mode fields."""

    gen: int
    size: str


class GenIndex(NamedTuple):
    """namedtuple of Gen index mode fields."""

    reg: int
    scale: str


class IndexData(NamedTuple):
    """namedtuple of Gen index data details."""

    size: int
    offset: int


class DisN32(Dis):
    """N32 disassembler class."""

    def __init__(self, dc: DisDataABC) -> None:
        """Initialise DisN32, providing memory dump.

        :param dc: instance of DisDataABC providing data
        :type dc: DisDataABC
        """
        msg: str
        if not isinstance(dc, N32DisDataABC):
            msg = "Invalid data class"
            raise DisError(msg)
        if dc.processor != ProcessorType.N32:
            msg = f"Invalid processor: {dc.processor.name}"
            raise DisError(msg)
        super().__init__(dc)
        self.cfg_F: bool = True
        """FPU configuration flag."""
        self.cfg_M: bool = False
        """MMU configuration flag."""
        self.allow_pstrings: bool = True
        """Allow pstrings."""
        self.index_data: dict[int, IndexData] = {}
        """Dict of Index operand data references."""
        name: str
        for name in SYMBOL_NORETURN:
            self.add_sub_callback(name, noreturn_sub)
        for name in SYMBOL_PSTRING:
            self.add_sub_callback(name, pstring_sub)

    @override
    def get_data_directive(self, data_type: str, width: int) -> str | None:
        """Get the assembler directive for given data type and size.

        :param data_type: data type
        :type data_type: str
        :param width: data width in bytes
        :type width: int
        :return: assembler directive
        :rtype: str|None
        """
        msg: str
        if data_type not in _ASM_DATA:
            msg = f"Invalid data directive type: {data_type!r}"
            raise ValueError(msg)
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
        quote: str = "'"
        if is_pstring:
            quote = '"'
            b = b[1:]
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
                    out.append(chr(c))
            else:
                out.append(f"*{c:02X}")
        out.append(quote)
        return "".join(out)

    def make_fstring(self, address: int, name: str | None = None) -> int:
        """Make a fstring at address.

        :param address: address
        :type address: int
        :param name: label name
        :type name: str, optional
        :return: length
        :rtype: int
        """
        msg: str
        cfa: CfABC | int | None = self.get_cf(address)
        if not isinstance(cfa, DWordRelocCf):
            msg = f"Missing address Reloc in fstring: {address:04X}"
            raise CfError(msg)
        target: int | None = cfa.reloc.get_address()
        if target is None:
            msg = f"Missing address in fstring: {address:04X}"
            raise CfError(msg)
        if self.has_label(address + 4):
            msg = f"Length has label in fstring: {address:04X}"
            raise CfError(msg)
        if name is not None:
            _ = self.make_label(address, name=name)
        _ = self.make_dword(address + 4)
        length: int = int.from_bytes(self.get_bytes(address + 4, 4), byteorder="little")
        _ = self.make_string(target, length)
        return 8

    def make_indexdata(self, address: int, size: int = 1, address2: int | None = None, name: str | None = None) -> None:
        """Make an indexdata definition for address.

        :param address: referenced address
        :type address: int
        :param size: count of data
        :type size: int, optional
        :param address2: actual address of data
        :type address2: int, optional
        :param name: label name
        :type name: str, optional
        """
        if address2 is None:
            address2 = address
        if name is not None:
            _ = self.make_label(address2, name=name)
        offset: int = address2 - address
        self.index_data[address] = IndexData(size, offset)

    @override
    def change_cf(self, address: int, c: CfABC, old_c: CfABC) -> bool:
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
        if c.length == 4:
            if isinstance(c, FloatUninitCf):
                if isinstance(old_c, DoubleUninitCf) and old_c.length == 8:
                    # split Uninit Double, this happens with F77 COMPLEX
                    self.set_cf(address, c)
                    self.set_cf(address + c.length, c)
                    msg = f"Split UNINIT Double: 0x{address:04X}"
                    raise CfError(msg)
                if isinstance(old_c, DWordUninitCf) and old_c.length == 4:
                    # promote Uninit DWord to Float, this happens with F77 COMPLEX
                    self.set_cf(address, c)
                    msg = f"Promote UNINIT DWord to Float: 0x{address:04X}"
                    raise CfError(msg)
            elif isinstance(c, DWordUninitCf):
                if isinstance(old_c, FloatUninitCf) and old_c.length == 4:
                    # ignore trying to set Uninit Float to Uninit DWord
                    return True
            elif isinstance(c, DWordCf):
                if isinstance(old_c, DWordRelocCf) and old_c.length == 4:
                    # ignore trying to set Reloc DWord to DWord
                    return True
        return False

    def get_ext_address(self, ext_no: int, offset: int) -> int | None:
        """Get address for given ext_no and offset.

        :param ext_no: ext_no
        :type ext_no: int
        :param offset: ext_no offset
        :type offset: int
        :return: address
        :rtype: int|None
        """
        assert isinstance(self.dc, N32DisDataABC)
        return self.dc.get_ext_address(ext_no, offset)

    def get_ext_label(self, ext_no: int) -> str | None:
        """Get label for given ext_no.

        :param ext_no: ext_no
        :type ext_no: int
        :return: label
        :rtype: str|None
        """
        assert isinstance(self.dc, N32DisDataABC)
        return self.dc.get_ext_label(ext_no)

    def get_sb_address(self, offset: int) -> int | None:
        """Get address for given SB offset.

        :param offset: SB offset
        :type offset: int
        :return: address
        :rtype: int|None
        """
        assert isinstance(self.dc, N32DisDataABC)
        return self.dc.get_sb_address(offset)

    def get_sb_label(self) -> str | None:
        """Get label for SB.

        :return: label
        :rtype: str|None
        """
        assert isinstance(self.dc, N32DisDataABC)
        return self.dc.get_sb_label()

    @override
    def disassemble_single(self, pc: int) -> Opcode:
        """Disassemble single instuction at given address.

        :param pc: address to disassemble
        :type pc: int
        """
        msg: str
        self.pc: int = pc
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

    def _gen(self, gen: list[GenMode]) -> "list[GenOperand]":
        msg: str
        assert 0 < len(gen) <= 2
        op: list[GenOperand] = [GenOperand(m.size, m.gen) for m in gen]
        indexed: dict[int, GenIndex] = {}
        disp1: int
        disp2: int
        for i, m in enumerate(gen):
            if m.gen >= 28:
                index8: int = self.fetch_byte()
                indexed[i] = GenIndex(index8 & 0b111, _INDEXSCALE_STR[m.gen & 0b11])
                if index8 >> 3 in {19, 20, 28, 29, 30, 31}:
                    msg = f"Invalid basemode: {index8 >> 3}"
                    raise GenError(msg)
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
                msg = "Reserved mode"
                raise GenError(msg)
            elif m.gen == 20:
                b: bytes = self.fetch_bytes(_REG_SIZE[m.size])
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

    def _decode0(self, op8: int) -> Opcode:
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

    def _decode1(self, op8: int) -> Opcode:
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

    def _decode2(self, op8: int) -> Opcode:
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
        if opcode in {2, 6} and op_short not in _PROCREG_STR:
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

    def _decode3(self, op8: int) -> Opcode:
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

    def _decode4(self, op8: int) -> Opcode:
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

    def _decode5(self, op8: int) -> Opcode:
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

    def _decode6(self, op8: int) -> Opcode:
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

    def _decode7(self, op8: int) -> Opcode:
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
                operands.append(Operand(op_imp1 // _REG_SIZE[s] + 1))
                gen[0].set_type(OperandType.ADDRESS)
                gen[1].set_type(OperandType.ADDRESS)
            case 0x1:
                op_imp1 = self._disp()
                inst = f"CMPM{s}"
                operands.append(Operand(op_imp1 // _REG_SIZE[s] + 1))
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

    def _decode8(self, op8: int) -> Opcode:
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

    def _decode9(self, op8: int) -> Opcode:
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

    def _decode10(self, op8: int) -> Opcode:
        # format 10: 0111_1110
        msg: str
        if self.debug_dis:
            print("f10 opcode")
        msg = "f10 opcode"
        raise UndError(op8, self.pc, msg)

    def _decode11(self, op8: int) -> Opcode:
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

    def _decode12(self, op8: int) -> Opcode:
        # format 12: 1111_1110
        msg: str
        if self.debug_dis:
            print("f12 opcode")
        msg = "f12 opcode"
        raise UndError(op8, self.pc, msg)

    def _decode13(self, op8: int) -> Opcode:
        # format 13: 1001_1110
        msg: str
        if self.debug_dis:
            print("f13 opcode")
        msg = "f13 opcode"
        raise UndError(op8, self.pc, msg)

    def _decode14(self, op8: int) -> Opcode:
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
        if opcode in {0x2, 0x3} and op_short not in _MMUREG_STR:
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

    def _decode15(self, op8: int) -> Opcode:
        # format 15: nnn1_0110
        msg: str
        op_form: int = op8 >> 5 & 0b111
        if self.debug_dis:
            print(f"f15 opcode form:{op_form:03b}")
        msg = f"f15 opcode: {op_form:03b}"
        raise UndError(op8, self.pc, msg)

    def _decode16(self, op8: int) -> Opcode:
        # format 16: 0101_1110
        msg: str
        if self.debug_dis:
            print("f16 opcode")
        msg = "f16 opcode"
        raise UndError(op8, self.pc, msg)

    def _decode17(self, op8: int) -> Opcode:
        # format 17: 1101_1110
        msg: str
        if self.debug_dis:
            print("f17 opcode")
        msg = "f17 opcode"
        raise UndError(op8, self.pc, msg)

    def _decode18(self, op8: int) -> Opcode:
        # format 18: 1000_1110
        msg: str
        if self.debug_dis:
            print("f18 opcode")
        msg = "f18 opcode"
        raise UndError(op8, self.pc, msg)

    def _decode19(self, op8: int) -> Opcode:
        # format 19: xxx0_0110
        msg: str
        op_ignored: int = op8 >> 5 & 0b111
        if self.debug_dis:
            print(f"f19 opcode ign:{op_ignored:03b}")
        msg = f"f19 opcode: {op_ignored:03b}"
        raise UndError(op8, self.pc, msg)

    def make_gen_data(self, size: str, address: int, count: int = 1) -> int:
        """Make a data classification based on gen operand size.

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
        # print(f"??? 0x{address:04X}: {size}x{count}")
        if size == "B":
            return self.make_byte(address, count)
        if size == "W":
            return self.make_word(address, count)
        if size == "D":
            return self.make_dword(address, count)
        if size == "Q":
            return self.make_dword(address, count * 2)
        if size == "F":
            return self.make_float(address, count)
        if size == "L":
            return self.make_double(address, count)
        msg = f"Invalid size: {size!r}"
        raise DisError(msg)


class QuickOperand(Operand):
    """Quick Operand class."""

    @override
    def __str__(self) -> str:
        return f"={self.value}"


class ExternalOperand(Operand):
    """External Operand class."""

    @override
    def __str__(self) -> str:
        return f"EXTERNAL({self.value})"

    @override
    def target(self, address: int, d: DisRefABC) -> int | None:
        """Return target address of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: target address
        :rtype: int|None
        """
        assert isinstance(d, DisN32)
        return d.get_ext_address(self.value, 0)

    @override
    def emit(self, address: int, d: DisRefABC) -> str:
        """Emit string representation of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: string representation of operand
        :rtype: str
        """
        assert isinstance(d, DisN32)
        label: str | None
        if label := d.get_ext_label(self.value):
            return label
        return str(self)


class PCDispOperand(Operand):
    """PCDisp Operand class."""

    @override
    def __str__(self) -> str:
        return f"${_short_off_pc(self.value)}"

    @override
    def target(self, address: int, d: DisRefABC) -> int | None:
        """Return target address of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: target address
        :rtype: int|None
        """
        return address + self.value

    @override
    def emit(self, address: int, d: DisRefABC) -> str:
        """Emit string representation of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: string representation of operand
        :rtype: str
        """
        target: int | None = self.target(address, d)
        assert target is not None
        if label := d.get_label(target):
            return label
        return f":{target:X}"


class RegListOperand(Operand):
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


class ProcRegOperand(Operand):
    """ProcReg Operand class."""

    def __init__(self, v: int, *, t: OperandType = OperandType.OTHER) -> None:
        """Initialise ProcRegOperand.

        :param v: procreg
        :type v: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        assert v in _PROCREG_STR
        super().__init__(v, t=t)

    @override
    def __str__(self) -> str:
        return _PROCREG_STR[self.value]


class StrOperand(Operand):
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


class CfgListOperand(Operand):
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


class RegOperand(Operand):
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


class MMURegOperand(Operand):
    """MMUReg Operand class."""

    def __init__(self, v: int, *, t: OperandType = OperandType.OTHER) -> None:
        """Initialise MMURegOperand.

        :param v: mmureg
        :type v: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        assert v in _MMUREG_STR
        super().__init__(v, t=t)

    @override
    def __str__(self) -> str:
        return _MMUREG_STR[self.value]


class GenOperand(Operand):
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
        assert s in _REG_SIZE
        super().__init__(v, t=t)
        self.size: str = s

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
        if not isinstance(value, GenOperand):
            return NotImplemented
        return (self.size, self.value) == (value.size, value.value)

    @override
    def __hash__(self) -> int:
        return hash((type(self), self.size, self.value))

    @override
    def update_references(self, address: int, d: DisRefABC) -> None:
        """Update references for operands.

        :param address: address of classification
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        """
        super().update_references(address, d)
        try:
            if not self.is_jump_target and self.type == OperandType.DATA:
                assert isinstance(d, DisN32)
                target: int | None = self.target(address, d)
                if target is not None and d.address_valid(target):
                    _ = d.make_gen_data(self.size, target)
        except CfError as exc:
            d.add_note(address, str(exc))


class RegGenOperand(GenOperand):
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


class MemRelGenOperand(GenOperand):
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
        self.offset2: int = o2

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(s={self.size!r},v={self.value},o1={self.offset1},o2={self.offset2},t={self.type})"

    @override
    def __str__(self) -> str:
        return f"{self.offset2}({self.offset1}({_GENPR_STR[self.value]}))"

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

    @override
    def set_type(self, t: OperandType) -> None:
        """Set operand data type.

        :param t: operand data type
        :type t: OperandType
        """
        super().set_type(OperandType.OTHER)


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
        return f"{self.offset2}({self.offset1}({_GENPR_STR[self.value]}))"

    @override
    def target(self, address: int, d: DisRefABC) -> int | None:
        """Return target address of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: target address
        :rtype: int|None
        """
        assert isinstance(d, DisN32)
        return d.get_sb_address(self.offset1)

    @override
    def emit(self, address: int, d: DisRefABC) -> str:
        """Emit string representation of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: string representation of operand
        :rtype: str
        """
        assert isinstance(d, DisN32)
        label: str | None
        target: int | None = self.target(address, d)
        if target is not None and (label := d.get_label(target)):
            return f"{self.offset2}({label})"
        if label := d.get_sb_label():
            return f"{self.offset2}({label}{_short_off_sign(self.offset1)})"
        return str(self)


class ImmGenOperand(GenOperand):
    """Immediate Gen Operand class."""

    @override
    def __str__(self) -> str:
        return f"={self.value}"


class ImmFGenOperand(GenOperand):
    """Immediate Float Gen Operand class."""

    @override
    def __str__(self) -> str:
        return f"=:{self.value:X}"

    @override
    def emit(self, address: int, d: DisRefABC) -> str:
        """Emit string representation of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: string representation of operand
        :rtype: str
        """
        v: float = int_to_float(self.value, _REG_SIZE[self.size])
        return f"={v}"


class AbsGenOperand(GenOperand):
    """Absolute Gen Operand class."""

    @override
    def __str__(self) -> str:
        v: int = to_unsigned(self.value, 4)
        return f"@:{v:X}"

    @override
    def target(self, address: int, d: DisRefABC) -> int | None:
        """Return target address of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: target address
        :rtype: int|None
        """
        _ = address
        _ = d
        return self.value

    @override
    def emit(self, address: int, d: DisRefABC) -> str:
        """Emit string representation of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: string representation of operand
        :rtype: str
        """
        if self.is_jump_target:
            target: int | None = self.target(address, d)
            assert target is not None
            if label := d.get_label(target):
                return f"@{label}"
        return str(self)


class ExtGenOperand(GenOperand):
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

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(s={self.size!r},v={self.value},o={self.offset},t={self.type})"

    @override
    def __str__(self) -> str:
        return f"EXT({self.value}){_short_off_sign(self.offset)}"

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
    def target(self, address: int, d: DisRefABC) -> int | None:
        """Return target address of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: target address
        :rtype: int|None
        """
        assert isinstance(d, DisN32)
        return d.get_ext_address(self.value, self.offset)

    @override
    def emit(self, address: int, d: DisRefABC) -> str:
        """Emit string representation of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: string representation of operand
        :rtype: str
        """
        assert isinstance(d, DisN32)
        label: str | None
        target: int | None = self.target(address, d)
        if target is not None and (label := d.get_label(target)):
            return label
        if label := d.get_ext_label(self.value):
            return f"{label}{_short_off_sign(self.offset)}"
        return str(self)


class TOSGenOperand(GenOperand):
    """TOS Gen Operand class."""

    def __init__(self, s: str, *, t: OperandType = OperandType.OTHER) -> None:
        """Initialise TOSGenOperand.

        :param s: gen size
        :type s: str
        :param t: operand data type
        :type t: OperandType, optional
        """
        super().__init__(s, 0, t=t)

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(s={self.size!r},t={self.type})"

    @override
    def __str__(self) -> str:
        return "TOS"


class MemGenOperand(GenOperand):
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

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(s={self.size!r},v={self.value},o={self.offset},t={self.type})"

    @override
    def __str__(self) -> str:
        return f"{self.offset}({_GENPR_STR[self.value]})"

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
        """Initialise PCGenOperand.

        :param s: gen size
        :type s: str
        :param o: offset
        :type o: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        super().__init__(s, 2, o, t=t)

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(s={self.size!r},o={self.offset},t={self.type})"

    @override
    def __str__(self) -> str:
        return f"{self.offset}({_GENPR_STR[self.value]})"

    @override
    def target(self, address: int, d: DisRefABC) -> int | None:
        """Return target address of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: target address
        :rtype: int|None
        """
        assert isinstance(d, DisN32)
        return d.get_sb_address(self.offset)

    @override
    def emit(self, address: int, d: DisRefABC) -> str:
        """Emit string representation of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: string representation of operand
        :rtype: str
        """
        assert isinstance(d, DisN32)
        label: str | None
        target: int | None = self.target(address, d)
        if target is not None and (label := d.get_label(target)):
            return label
        if label := d.get_sb_label():
            return f"{label}{_short_off_sign(self.offset)}"
        return str(self)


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
        super().__init__(s, 3, o, t=t)

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(s={self.size!r},o={self.offset},t={self.type})"

    @override
    def __str__(self) -> str:
        return f"${_short_off_pc(self.offset)}"

    @override
    def target(self, address: int, d: DisRefABC) -> int | None:
        """Return target address of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: target address
        :rtype: int|None
        """
        return address + self.offset

    @override
    def emit(self, address: int, d: DisRefABC) -> str:
        """Emit string representation of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: string representation of operand
        :rtype: str
        """
        target: int | None = self.target(address, d)
        assert target is not None
        if label := d.get_label(target):
            return label
        return f":{target:X}"


class IndexGenOperand(GenOperand):
    """Indexed Gen Operand class."""

    def __init__(self, s: str, v: int, sc: str, op: GenOperand, *, t: OperandType = OperandType.OTHER) -> None:
        """Initialise IndexGenOperand.

        :param s: gen size
        :type s: str
        :param v: index register
        :type v: int
        :param sc: index scale
        :type sc: str
        :param op: base operand
        :type op: GenOperand
        :param t: operand data type
        :type t: OperandType, optional
        """
        assert 0 <= v <= 7
        assert sc in _INDEXSCALE_STR
        _ = t
        super().__init__(s, v)
        self.scale: str = sc
        """Index scale."""
        self.operand: GenOperand = op
        """Base Operand."""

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
    def set_jump_target(self, *, is_jump_target: bool = True) -> None:
        """Set if this operand is a jump target.

        :param is_jump_target: is this a jump target
        :type is_jump_target: bool
        """
        super().set_jump_target(is_jump_target=is_jump_target)
        self.operand.set_jump_target(is_jump_target=is_jump_target)

    @override
    def emit(self, address: int, d: DisRefABC) -> str:
        """Emit string representation of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: string representation of operand
        :rtype: str
        """
        base: str = self.operand.emit(address, d)
        return f"{base}[R{self.value}:{self.scale}]"

    @override
    def target(self, address: int, d: DisRefABC) -> int | None:
        """Return target address of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: target address
        :rtype: int|None
        """
        return None

    @override
    def update_references(self, address: int, d: DisRefABC) -> None:
        """Update references for operands.

        :param address: address of classification
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        """
        super().update_references(address, d)
        self.operand.update_references(address, d)
        try:
            if not self.is_jump_target and self.type == OperandType.DATA:
                base: int | None = self.operand.target(address, d)
                if base is not None:
                    assert isinstance(d, DisN32)
                    if base in d.index_data:
                        target: int = base + d.index_data[base].offset
                        if d.address_valid(target):
                            d.add_note(target, f"IndexGen ref: 0x{address:04X}")
                            _ = d.make_gen_data(self.size, target, d.index_data[base].size)
                    else:
                        d.add_note(base, f"IndexGen without index_data ref: 0x{address:04X} {self!r}")
        except CfError as exc:
            d.add_note(address, str(exc))


class CxpOpcode(JsrOpcode):
    """CXP jump Opcode class."""

    @property
    @override
    def end_of_block(self) -> bool:
        """Is this opcode the end of a block.

        :return: end of block
        :rtype: bool
        """
        return self._next_pc is None

    @override
    def update_references(self, address: int, d: DisRefABC) -> None:
        """Update references for classification.

        :param address: address of classification
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        """
        super().update_references(address, d)
        assert isinstance(d, DisN32)
        assert self.target_operand is not None
        operand: Operand = self.operands[self.target_operand]
        assert isinstance(operand, ExternalOperand)
        self._next_pc: int | None = d.sub_callback(d.get_ext_label(operand.value), address + self.length)


class CxpdOpcode(JsrOpcode):
    """CXPD jump Opcode class."""

    @override
    def jump_target(self, address: int, d: DisRefABC) -> int | None:
        """Return jump target address.

        :param address: opcode address
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: jump address
        :rtype: int|None
        """
        return None


class RxpOpcode(StopOpcode):
    """RXP return Opcode class."""


class SvcOpcode(StopOpcode):
    """SVC Opcode class."""

    @property
    @override
    def end_of_block(self) -> bool:
        """Is this opcode the end of a block.

        :return: end of block
        :rtype: bool
        """
        return False

    @override
    def update_references(self, address: int, d: DisRefABC) -> None:
        """Update references for classification.

        :param address: address of classification
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        """
        super().update_references(address, d)
        d.add_cf(address + self.length, SvcNumCf())

    @override
    def next_pc(self, address: int, d: DisRefABC) -> list[int | None]:
        """Get list of possible next pc addresses.

        :param address: instruction address
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: list of next pc addresses
        :rtype: list[int|None]
        """
        svc_cf: CfABC | int | None = d.get_cf(address + self.length)
        assert isinstance(svc_cf, SvcNumCf)
        return svc_cf.next_pc(address, d)


class CaseOpcode(JumpOpcode):
    """CASE jump Opcode class."""

    def __init__(self, l: int, i: str, op: list[Operand], *, t: int | None = None) -> None:
        """Initialise CaseOpcode.

        :param l: length of instruction in bytes
        :type l: int
        :param i: instruction
        :type i: str
        :param op: operands
        :type op: list[Operand]
        :param t: operand index of jump target
        :type t: int|None, optional
        """
        assert t is not None
        if isinstance(op[t], IndexGenOperand):
            t = None
        super().__init__(l, i, op, t=t)

    @override
    def update_references(self, address: int, d: DisRefABC) -> None:
        """Update references for classification.

        :param address: address of classification
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        """
        super().update_references(address, d)
        _ = d.make_label(address)

    @override
    def jump_target(self, address: int, d: DisRefABC) -> int | None:
        """Return jump target address.

        :param address: opcode address
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: jump address
        :rtype: int|None
        """
        if self.target_operand is not None:
            o: Operand = self.operands[self.target_operand]
            if isinstance(o, ImmGenOperand):
                return address + o.value
        return None


class SvcNumCf(CfABC):
    """SvcNum Cf class."""

    def __init__(self) -> None:
        """Initialise SvcNumCf."""
        self.svc: int | None = None
        """SVC number."""
        self.svc_label: str | None = None
        """SVC name."""
        self._next_pc: int | None = None
        """Next PC."""

    @property
    @override
    def length(self) -> int:
        """Get length of classification.

        :return: length in bytes of classification
        :rtype: int
        """
        return 1

    @override
    def emit(self, address: int, d: DisRefABC) -> list[str]:
        """Get string lines for classification.

        :param address: address
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: list of lines of classification
        :rtype: list[str]
        """
        out: list[str] = []
        b: bytes = d.get_bytes(address, self.length)
        assert self.svc is not None
        svc: str = str(self.svc)
        if self.svc_label:
            svc = self.svc_label
        line: str = emit("DCB", svc)
        out.extend(d.format_line(address, line, b, cf=self))
        return out

    @override
    def update_references(self, address: int, d: DisRefABC) -> None:
        """Update references for classification.

        :param address: address of classification
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        """
        super().update_references(address, d)
        svc: int = d.get_byte(address)
        label: str = d.make_constant(svc, name=PANDORA_SVC.get(svc, f"SVC_{svc}"))
        self.svc = svc
        self.svc_label = label
        self._next_pc = d.sub_callback(label, address + self.length)

    def next_pc(self, address: int, d: DisRefABC) -> list[int | None]:
        """Get list of possible next pc addresses.

        :param address: instruction address
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: list of next pc addresses
        :rtype: list[int|None]
        """
        _ = address
        _ = d
        return [self._next_pc]
