"""N32 disassembler."""

from typing import override

from n32dis.util import sign_extend4, sign_extend7, sign_extend14, sign_extend30

_INT_STR: list[str] = ["B", "W", "u", "D"]
_FLT_STR: list[str] = ["L", "F"]
_COND_STR: list[str] = [
    "EQ",
    "NE",
    "CS",
    "CC",
    "H",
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
_INDEXSCALE_STR: list[str] = ["B", "W", "D", "Q"]


def _short_off(value: int) -> str:
    if value:
        return f"{value}"
    return ""


def _short_off_sign(value: int) -> str:
    if value:
        return f"{value:+}"
    return ""


class Error(Exception):
    """Base class for DisN32 exceptions."""


class DisError(Error):
    """General exeception."""


class UndError(DisError):
    """Undefined instruction exception."""

    def __init__(self, op8: int, pc: int) -> None:
        """Initialise UndError passing details of invalid opcode.

        :param op8: initial 8 bits of opcode
        :type op8: int
        :param pc: address of opcode
        :type pc: int
        """
        super().__init__()
        self.op8: int = op8
        self.pc: int = pc

    @override
    def __str__(self) -> str:
        return f"opcode:0x{self.op8:02X} pc:{self.pc}"


class MemError(DisError):
    """Invalid memory read exception."""


class GenError(DisError):
    """Invalid gen operand exception."""


class DisN32:
    """N32 disassembler class."""

    def __init__(self, memory: bytes) -> None:
        """Initialise DisN32, providing memory dump.

        :param memory: memory dump
        :type memory: bytes
        """
        self.memory: bytes = memory
        self.cfg_F: bool = True
        self.cfg_M: bool = False
        self.pc: int = 0
        self.offset: int = 0

    def disassemble(self, pc: int) -> "Opcode":
        """Disassemble single instuction at given address.

        :param pc: address to disassemble
        :param pc: int
        """
        self.pc = pc
        self.offset = 0
        op8: int = self._byte()
        print(f"op8:0x{op8:02X}")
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
        raise UndError(op8, self.pc)

    def _byte(self) -> int:
        val: int = self.memory[self.pc + self.offset]
        self.offset += 1
        return val

    def _disp(self) -> int:
        byte0: int = self._byte()
        if byte0 & 0b1000_0000:
            if byte0 & 0b0100_0000:
                return sign_extend30(byte0 << 24 | self._byte() << 16 | self._byte() << 8 | self._byte())
            return sign_extend14(byte0 << 8 | self._byte())
        return sign_extend7(byte0)

    def _gen(self, gen: list[int]) -> "list[GenOperand]":
        assert 0 < len(gen) <= 2
        msg: str
        op: list[GenOperand] = [GenOperand(v) for v in gen]
        indexed: dict[int, tuple[int, int]] = {}
        disp1: int
        disp2: int
        for i, v in enumerate(gen):
            if v > 0x1B:
                index8: int = self._byte()
                indexed[i] = (index8 & 0b111, v & 0b11)
                if v >> 3 in {19, 20, 28, 29, 30, 31}:
                    msg = "Invalid basemode"
                    raise GenError(msg)
                gen[i] = v >> 3
        for i, v in enumerate(gen):
            assert 0 <= v <= 31
            if 0 <= v <= 7:
                op[i] = RegGenOperand(v & 0b111)
            elif 8 <= v <= 15:
                disp1 = self._disp()
                op[i] = RegRelGenOperand(v & 0b111, disp1)
            elif 16 <= v <= 18:
                disp1 = self._disp()
                disp2 = self._disp()
                op[i] = MemRelGenOperand(v & 0b11, disp1, disp2)
            elif v == 19:
                msg = "reserved mode"
                raise GenError(msg)
            elif v == 20:
                # immediate
                op[i] = ImmGenOperand(0)
            elif v == 21:
                disp1 = self._disp()
                op[i] = AbsGenOperand(disp1)
            elif v == 22:
                disp1 = self._disp()
                disp2 = self._disp()
                op[i] = ExtGenOperand(disp1, disp2)
            elif v == 23:
                op[i] = TOSGenOperand()
            elif 24 <= v <= 27:
                disp1 = self._disp()
                op[i] = MemGenOperand(v & 0b11, disp1)
            if i in indexed:
                op[i] = IndexGenOperand(indexed[i][0], indexed[i][1], op[i])
        return op

    def _decode0(self, op8: int) -> "Opcode":
        op_cond: int = op8 >> 4 & 0b1111
        op_imp1: int = self._disp()
        print(f"format0 cond:{op_cond:04b} imp1:{op_imp1}")
        inst: str = f"B{_COND_STR[op_cond]}"
        operands: list[Operand] = [PCDispOperand(op_imp1, self.pc)]
        return Opcode(inst, operands, self.offset)

    def _decode1(self, op8: int) -> "Opcode":
        opcode: int = op8 >> 4 & 0b1111
        op_imp1: int | None = None
        op_imp2: int | None = None
        match opcode:
            case 0x0 | 0x1 | 0x2 | 0x3 | 0x4:
                op_imp1 = self._disp()
            case 0x6 | 0x7 | 0x9:
                op_imp1 = self._byte()
            case 0x8:
                op_imp1 = self._byte()
                op_imp2 = self._disp()
            case _:
                pass
        print(f"format1 opcode:{opcode:04b} imp1:{op_imp1} imp2:{op_imp2}")
        inst: str = ""
        operands: list[Operand] = []
        match opcode:
            case 0x0:
                assert op_imp1 is not None
                inst = "BSR"
                operands = [PCDispOperand(op_imp1, self.pc)]
            case 0x1:
                assert op_imp1 is not None
                inst = "RET"
                operands = [Operand(op_imp1)]
            case 0x2:
                assert op_imp1 is not None
                inst = "CXP"
                operands = [Operand(op_imp1)]
            case 0x3:
                assert op_imp1 is not None
                inst = "RXP"
                operands = [Operand(op_imp1)]
            case 0x4:
                assert op_imp1 is not None
                inst = "RETT"
                operands = [Operand(op_imp1)]
            case 0x5:
                inst = "RETI"
            case 0x6:
                assert op_imp1 is not None
                inst = "SAVE"
                operands = [RegListOperand(op_imp1)]
            case 0x7:
                assert op_imp1 is not None
                inst = "RESTORE"
                operands = [RegListROperand(op_imp1)]
            case 0x8:
                assert op_imp1 is not None
                assert op_imp2 is not None
                inst = "ENTER"
                operands = [RegListOperand(op_imp1), Operand(op_imp2)]
            case 0x9:
                assert op_imp1 is not None
                inst = "EXIT"
                operands = [RegListROperand(op_imp1)]
            case 0xA:
                inst = "NOP"
            case 0xB:
                inst = "WAIT"
            case 0xC:
                inst = "DIA"
            case 0xD:
                inst = "FLAG"
            case 0xE:
                inst = "SVC"
            case 0xF:
                inst = "BPT"
            case _:
                pass
        return Opcode(inst, operands, self.offset)

    def _decode2(self, op8: int) -> "Opcode":
        op16: int = op8 | self._byte() << 8
        op_int: int = op16 >> 0 & 0b11
        opcode: int = op16 >> 4 & 0b111
        op_short: int = op16 >> 7 & 0b1111
        op_gen1: int = op16 >> 11 & 0b11111
        op_imp1: int | None = None
        if opcode == 4:
            op_imp1 = self._disp()
        print(f"format2 opcode:{opcode:03b} int:{op_int:02b} short:{op_short} gen1:{op_gen1:05b} imp1:{op_imp1}")
        if opcode in {2, 6} and op_short not in _PROCREG_STR:
            raise UndError(op8, self.pc)
        inst: str = ""
        operands: list[Operand] = []
        match opcode:
            case 0:
                inst = f"ADDQ{_INT_STR[op_int]}"
                operands = [QuickOperand(op_short), GenOperand(op_gen1)]
            case 1:
                inst = f"CMPQ{_INT_STR[op_int]}"
                operands = [QuickOperand(op_short), GenOperand(op_gen1)]
            case 2:
                inst = f"SPR{_INT_STR[op_int]}"
                operands = [ProcRegOperand(op_short), GenOperand(op_gen1)]
            case 3:
                inst = f"S{_COND_STR[op_short]}{_INT_STR[op_int]}"
                operands = [GenOperand(op_gen1)]
            case 4:
                assert op_imp1 is not None
                inst = f"ACB{_INT_STR[op_int]}"
                operands = [QuickOperand(op_short), GenOperand(op_gen1), PCDispOperand(op_imp1, self.pc)]
            case 5:
                inst = f"MOVQ{_INT_STR[op_int]}"
                operands = [QuickOperand(op_short), GenOperand(op_gen1)]
            case 6:
                inst = f"LPR{_INT_STR[op_int]}"
                operands = [ProcRegOperand(op_short), GenOperand(op_gen1)]
            case _:
                pass
        return Opcode(inst, operands, self.offset)

    def _decode3(self, op8: int) -> "Opcode":
        op16: int = op8 | self._byte() << 8
        op_int: int = op16 & 0b11
        opcode: int = op16 >> 7 & 0b1111
        op_gen1: int = op16 >> 11 & 0b11111
        print(f"format3 opcode:{opcode:04b} int:{op_int:02b} gen1:{op_gen1:05b}")
        if opcode in {0x1, 0x3, 0x5, 0x7, 0x8, 0x9, 0xB, 0xD, 0xF}:
            raise UndError(op8, self.pc)
        if opcode in {0x0, 0x4, 0xC} and op_int != 0b11:
            raise UndError(op8, self.pc)
        inst: str = ""
        operands: list[Operand] = [GenOperand(op_gen1)]
        match opcode:
            case 0x0:
                inst = "CXPD"
            case 0x2:
                inst = f"BICPSR{_INT_STR[op_int]}"
            case 0x4:
                inst = "JUMP"
            case 0x6:
                inst = f"BISPSR{_INT_STR[op_int]}"
            case 0xA:
                inst = f"ADJSP{_INT_STR[op_int]}"
            case 0xC:
                inst = "JSR"
            case 0xA:
                inst = f"CASE{_INT_STR[op_int]}"
            case _:
                pass
        return Opcode(inst, operands, self.offset)

    def _decode4(self, op8: int) -> "Opcode":
        op16: int = op8 | self._byte() << 8
        op_int: int = op16 & 0b11
        opcode: int = op16 >> 2 & 0b1111
        op_gen2: int = op16 >> 6 & 0b11111
        op_gen1: int = op16 >> 11 & 0b11111
        print(f"format4 opcode:{opcode:04b} int:{op_int:02b} gen1:{op_gen1:05b} gen2:{op_gen2:05b}")
        if opcode == 0x9 and op_int != 0b11:
            raise UndError(op8, self.pc)
        inst: str = ""
        operands: list[Operand] = [GenOperand(op_gen1), GenOperand(op_gen2)]
        match opcode:
            case 0x0:
                inst = f"ADD{_INT_STR[op_int]}"
            case 0x1:
                inst = f"CMP{_INT_STR[op_int]}"
            case 0x2:
                inst = f"BIC{_INT_STR[op_int]}"
            case 0x4:
                inst = f"ADDC{_INT_STR[op_int]}"
            case 0x5:
                inst = f"MOV{_INT_STR[op_int]}"
            case 0x6:
                inst = f"OR{_INT_STR[op_int]}"
            case 0x8:
                inst = f"SUB{_INT_STR[op_int]}"
            case 0x9:
                inst = "ADDR"
            case 0xA:
                inst = f"AND{_INT_STR[op_int]}"
            case 0xC:
                inst = f"SUBC{_INT_STR[op_int]}"
            case 0xD:
                inst = f"TBIT{_INT_STR[op_int]}"
            case 0xE:
                inst = f"XOR{_INT_STR[op_int]}"
            case _:
                pass
        return Opcode(inst, operands, self.offset)

    def _decode5(self, op8: int) -> "Opcode":
        op24: int = op8 | self._byte() << 8 | self._byte() << 16
        op_int: int = op24 >> 8 & 0b11
        opcode: int = op24 >> 10 & 0b1111
        op_short: int = op24 >> 15 & 0b1111
        print(f"format5 opcode:{opcode:04b} int:{op_int:02b} short:{op_short:04b}")
        if op24 & 0b1111_1000_0100_0000_0000_0000:
            raise UndError(op8, self.pc)
        return Opcode("", [], self.offset)

    def _decode6(self, op8: int) -> "Opcode":
        op24: int = op8 | self._byte() << 8 | self._byte() << 16
        op_int: int = op24 >> 8 & 0b11
        opcode: int = op24 >> 10 & 0b1111
        op_gen1: int = op24 >> 19 & 0b11111
        op_gen2: int = op24 >> 15 & 0b11111
        print(f"format6 opcode:{opcode:04b} int:{op_int:02b} gen1:{op_gen1:05b} gen2:{op_gen2:05b}")
        inst: str = ""
        operands: list[Operand] = []
        return Opcode(inst, operands, self.offset)

    def _decode7(self, op8: int) -> "Opcode":
        op24: int = op8 | self._byte() << 8 | self._byte() << 16
        op_int: int = op24 >> 8 & 0b11
        opcode: int = op24 >> 10 & 0b1111
        op_gen1: int = op24 >> 19 & 0b11111
        op_gen2: int = op24 >> 15 & 0b11111
        print(f"format7 opcode:{opcode:04b} int:{op_int:02b} gen1:{op_gen1:05b} gen2:{op_gen2:05b}")
        inst: str = ""
        operands: list[Operand] = []
        return Opcode(inst, operands, self.offset)

    def _decode8(self, op8: int) -> "Opcode":
        op24: int = op8 | self._byte() << 8 | self._byte() << 16
        opcode: int = op24 >> 8 & 0b100 | op24 >> 6 & 0b011
        op_int: int = op24 >> 8 & 0b11
        op_gen1: int = op24 >> 19 & 0b11111
        op_gen2: int = op24 >> 14 & 0b11111
        op_reg: int = op24 >> 11 & 0b111
        print(f"format8 opcode:{opcode:03b} int:{op_int:02b} gen1:{op_gen1:05b} gen2:{op_gen2:05b} reg:{op_reg:03b}")
        inst: str = ""
        operands: list[Operand] = []
        return Opcode(inst, operands, self.offset)

    def _decode9(self, op8: int) -> "Opcode":
        op24: int = op8 | self._byte() << 8 | self._byte() << 16
        op_int: int = op24 >> 8 & 0b11
        op_flt: int = op24 >> 10 & 0b1
        opcode: int = op24 >> 11 & 0b111
        op_gen1: int = op24 >> 19 & 0b11111
        op_gen2: int = op24 >> 15 & 0b11111
        print(f"format9 opcode:{opcode:03b} int:{op_int:02b} flt:{op_flt:01b} gen1:{op_gen1:05b} gen2:{op_gen2:05b}")
        if not self.cfg_F:
            raise UndError(op8, self.pc)
        inst: str = ""
        operands: list[Operand] = []
        return Opcode(inst, operands, self.offset)

    def _decode10(self, op8: int) -> "Opcode":
        print("format10")
        raise UndError(op8, self.pc)

    def _decode11(self, op8: int) -> "Opcode":
        op24: int = op8 | self._byte() << 8 | self._byte() << 16
        op_flt: int = op24 >> 8 & 0b1
        opcode: int = op24 >> 10 & 0b1111
        op_gen1: int = op24 >> 19 & 0b11111
        op_gen2: int = op24 >> 15 & 0b11111
        print(f"format11 opcode:{opcode:04b} flt:{op_flt:02b} gen1:{op_gen1:05b} gen2:{op_gen2:05b}")
        if op24 & 0b0000_0000_0000_0010_0000_0000:
            raise UndError(op8, self.pc)
        if not self.cfg_F:
            raise UndError(op8, self.pc)
        inst: str = ""
        operands: list[Operand] = []
        return Opcode(inst, operands, self.offset)

    def _decode12(self, op8: int) -> "Opcode":
        print("format12")
        raise UndError(op8, self.pc)

    def _decode13(self, op8: int) -> "Opcode":
        print("format13")
        raise UndError(op8, self.pc)

    def _decode14(self, op8: int) -> "Opcode":
        op24: int = op8 | self._byte() << 8 | self._byte() << 16
        op_int: int = op24 >> 8 & 0b11
        opcode: int = op24 >> 10 & 0b1111
        op_gen: int = op24 >> 19 & 0xB11111
        op_short: int = op24 >> 15 & 0b1111
        print(f"format14 opcode:{opcode:04b} int:{op_int:02b} short:{op_short:04b} gen:{op_gen:05b}")
        if not self.cfg_M:
            raise UndError(op8, self.pc)
        inst: str = ""
        operands: list[Operand] = []
        return Opcode(inst, operands, self.offset)

    def _decode15(self, op8: int) -> "Opcode":
        op_form: int = op8 >> 5 & 0b111
        print(f"format15 op_form:{op_form:03b}")
        raise UndError(op8, self.pc)

    def _decode16(self, op8: int) -> "Opcode":
        print("format16")
        raise UndError(op8, self.pc)

    def _decode17(self, op8: int) -> "Opcode":
        print("format17")
        raise UndError(op8, self.pc)

    def _decode18(self, op8: int) -> "Opcode":
        print("format18")
        raise UndError(op8, self.pc)

    def _decode19(self, op8: int) -> "Opcode":
        op_ignored: int = op8 >> 5 & 0b111
        print(f"format19 op_ignored:{op_ignored:03b}")
        raise UndError(op8, self.pc)


class Opcode:
    """N32 Opcode class."""

    def __init__(self, inst: str, operands: "list[Operand]", size: int) -> None:
        """Initialise Opcode.

        :param inst: instruction
        :param inst: str
        :param operands: operands
        :param operands: list[BaseOperand]
        """
        self.inst: str = inst
        self.operands: list[Operand] = operands
        self.size: int = size

    @override
    def __str__(self) -> str:
        if self.operands:
            operands: str = ", ".join([str(i) for i in self.operands])
            return f"{self.inst:7} {operands}"
        return self.inst


class Operand:
    """Base Operand class."""

    def __init__(self, value: int) -> None:
        """Initialise Operand class.

        :param value: operand value
        :type value: int
        """
        self.value: int = value

    @override
    def __str__(self) -> str:
        return str(self.value)


class PCDispOperand(Operand):
    """PCDisp Operand class."""

    def __init__(self, value: int, pc: int) -> None:
        """Initialise PCDispOperand class.

        :param value: operand value
        :type value: int
        :param pc: pc at instruction
        :type pc: int
        """
        super().__init__(value)
        self.pc: int = pc

    @override
    def __str__(self) -> str:
        return f"*{_short_off_sign(self.value)}"


class RegListOperand(Operand):
    """RegList Operand class."""

    def __init__(self, value: int) -> None:
        """Initialise RegListOperand class.

        :param value: register list
        :type value: int
        """
        assert 0 <= value <= 255
        super().__init__(value)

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


class QuickOperand(Operand):
    """Quick Operand class."""

    def __init__(self, value: int) -> None:
        """Initialise QuickOperand class.

        :param value: 4 bit operand value
        :type value: int
        """
        assert 0 <= value <= 15
        super().__init__(sign_extend4(value))


class ProcRegOperand(Operand):
    """ProcReg Operand class."""

    @override
    def __str__(self) -> str:
        return _PROCREG_STR[self.value]


class GenOperand(Operand):
    """Gen Operand class."""

    @override
    def __str__(self) -> str:
        return f"gen({self.value:05b})"


class RegGenOperand(GenOperand):
    """Register Gen Operand class."""

    def __init__(self, value: int) -> None:
        """Initialise RegGenOperand.

        :param value: register
        :type value: int
        """
        assert 0 <= value <= 7
        super().__init__(value)

    @override
    def __str__(self) -> str:
        return f"R{self.value}"


class RegFGenOperand(RegGenOperand):
    """Float Register Gen Operand class."""

    @override
    def __str__(self) -> str:
        return f"F{self.value}"


class RegRelGenOperand(RegGenOperand):
    """Register Relative Gen Operand class."""

    def __init__(self, value: int, offset: int) -> None:
        """Initialise RegRelGenOperand.

        :param value: register
        :type value: int
        :param offset: relative offset
        :type offset: int
        """
        super().__init__(value)
        self.offset: int = offset

    @override
    def __str__(self) -> str:
        return f"{self.offset}(R{self.value})"


class MemRelGenOperand(GenOperand):
    """Memory Relative Gen Operand class."""

    def __init__(self, value: int, offset1: int, offset2: int) -> None:
        """Initialise MemRelGenOperand.

        :param value: proc reg
        :type value: int
        :param offset1: offset 1
        :type offset1: int
        :param offset2: offset 2
        :type offset2: int
        """
        assert 0 <= value <= 2
        super().__init__(value)
        self.offset1: int = offset1
        self.offset2: int = offset2

    @override
    def __str__(self) -> str:
        return f"{_short_off(self.offset2)}({_short_off(self.offset1)}({_GENPR_STR[self.value]}))"


class ImmGenOperand(GenOperand):
    """Immediate Gen Operand class."""

    @override
    def __str__(self) -> str:
        return str(self.value)


class AbsGenOperand(GenOperand):
    """Absolute Gen Operand class."""

    @override
    def __str__(self) -> str:
        return f"@{self.value}"


class ExtGenOperand(GenOperand):
    """External Gen Operand class."""

    def __init__(self, value: int, offset: int) -> None:
        """Initialise ExtGenOperand.

        :param value: link entry
        :type value: int
        :param offset: offset from link entry
        :type offset: int
        """
        super().__init__(value)
        self.offset: int = offset

    @override
    def __str__(self) -> str:
        if self.offset:
            return f"EXT({self.value}){self.offset:+}"
        return f"EXT({self.value})"


class TOSGenOperand(GenOperand):
    """TOS Gen Operand class."""

    def __init__(self) -> None:
        """Initialise TOSGenOperand."""
        super().__init__(0)

    @override
    def __str__(self) -> str:
        return "TOS"


class MemGenOperand(GenOperand):
    """Memory Gen Operand class."""

    def __init__(self, value: int, offset: int) -> None:
        """Initialise MemGenOperand.

        :param value: proc reg
        :type value: int
        :param offset: offset
        :type offset: int
        """
        assert 0 <= value <= 3
        super().__init__(value)
        self.offset: int = offset

    @override
    def __str__(self) -> str:
        if self.value == 3:
            return f"*{_short_off_sign(self.offset)}"
        return f"{_short_off(self.offset)}({_GENPR_STR[self.value]})"


class IndexGenOperand(GenOperand):
    """Indexed Gen Operand class."""

    def __init__(self, value: int, scale: int, operand: GenOperand) -> None:
        """Initialise IndexGenOperand.

        :param value: index register
        :type value: int
        :param scale: index scale
        :type scale: int
        :param operand: base operand
        :type operand: GenOperand
        """
        assert 0 <= value <= 7
        assert 0 <= scale <= 3
        super().__init__(value)
        self.scale: int = scale
        self.operand: GenOperand = operand

    @override
    def __str__(self) -> str:
        return f"{self.operand!s}[R{self.value}:{_INDEXSCALE_STR[self.scale]}]"
