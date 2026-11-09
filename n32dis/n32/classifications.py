"""N32 Classification classes."""

from typing import TYPE_CHECKING, override

from n32dis.base import CfABC, DataDir, DisError, RefType
from n32dis.classification import CfError
from n32dis.classifications import ByteCf, DataCf, JsrOpcode, JumpOpcode, Opcode, Operand, OperandType, StopOpcode
from n32dis.commands import make_byte, make_double, make_dword, make_float, make_word
from n32dis.n32.base import GENPR_STR, INDEXSCALE_STR, MMUREG_STR, PROCREG_STR, REG_SIZE, N32DisRefABC
from n32dis.util import chunk_bytes, cn, emit, int_to_float, offset_sign, offset_sign_pc, to_unsigned32

if TYPE_CHECKING:
    from n32dis.base import DisRefABC, InsideCf
    from n32dis.n32.base import IndexData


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
        assert isinstance(d, N32DisRefABC)
        return d.get_ext_address(self.value, address)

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
        assert isinstance(d, N32DisRefABC)
        label: str | None
        if label := d.get_ext_label(self.value, address):
            return label
        return str(self)


class PCDispOperand(Operand):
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
        label: str | None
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
        assert v in PROCREG_STR
        super().__init__(v, t=t)

    @override
    def __str__(self) -> str:
        return PROCREG_STR[self.value]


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
        assert v in MMUREG_STR
        super().__init__(v, t=t)

    @override
    def __str__(self) -> str:
        return MMUREG_STR[self.value]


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
        assert s in REG_SIZE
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
        assert isinstance(d, N32DisRefABC)
        target: int | None = self.target(address, d)
        if target is not None and d.data_valid(target):
            if self.type == OperandType.DATA:
                try:
                    _ = make_gen_data(d, self.size, target)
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
    def target_indirect(self, address: int, d: DisRefABC) -> int | None:
        """Return indirect target address of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: indirect target address
        :rtype: int|None
        """
        assert isinstance(d, N32DisRefABC)
        return d.get_sb_address(self.offset1, address)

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
        assert isinstance(d, N32DisRefABC)
        label: str | None
        target: int | None = self.target_indirect(address, d)
        if target is not None:
            if label := d.get_label(target):
                return f"{self.offset2}({label})"
        if label := d.get_sb_label(address):
            return f"{self.offset2}({label}{offset_sign(self.offset1)})"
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
        v: float = int_to_float(self.value, REG_SIZE[self.size])
        return f"={v}"


class AbsGenOperand(GenOperand):
    """Absolute Gen Operand class."""

    @override
    def __str__(self) -> str:
        v: int = to_unsigned32(self.value)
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
        v: int = to_unsigned32(self.value)
        return v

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
        assert isinstance(d, N32DisRefABC)
        target: int | None = self.target(address, d)
        assert target is not None
        label: str | None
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
    def target(self, address: int, d: DisRefABC) -> int | None:
        """Return target address of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: target address
        :rtype: int|None
        """
        assert isinstance(d, N32DisRefABC)
        return d.get_ext_address(self.value, address, self.offset)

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
        assert isinstance(d, N32DisRefABC)
        label: str | None
        target: int | None = self.target(address, d)
        if target is not None:
            if label := d.get_label(target):
                return label
        if label := d.get_ext_label(self.value, address):
            return f"{label}{offset_sign(self.offset)}"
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
        super().__init__(s, v=0, t=t)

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
        """Initialise PCGenOperand.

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
    def target(self, address: int, d: DisRefABC) -> int | None:
        """Return target address of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: target address
        :rtype: int|None
        """
        assert isinstance(d, N32DisRefABC)
        return d.get_sb_address(self.offset, address)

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
        assert isinstance(d, N32DisRefABC)
        label: str | None
        target: int | None = self.target(address, d)
        if target is not None:
            if label := d.get_label(target):
                return label
        if label := d.get_sb_label(address):
            return f"{label}{offset_sign(self.offset)}"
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
        super().__init__(s, v=3, o=o, t=t)

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(s={self.size!r},o={self.offset},t={self.type})"

    @override
    def __str__(self) -> str:
        return f"${offset_sign_pc(self.offset)}"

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
        label: str | None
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
        assert sc in INDEXSCALE_STR
        super().__init__(s, v, t=t)
        self.scale: str = sc
        """Index scale."""
        self.operand: GenOperand = op
        """Base Operand."""
        self._target: int | None = None
        """Target address for operand."""
        self._index_data: IndexData | None = None
        """Index data for operand."""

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
    def target_indirect(self, address: int, d: DisRefABC) -> int | None:
        """Return indirect target address of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: indirect target address
        :rtype: int|None
        """
        if self._target is not None:
            return self._target
        return self.operand.target(address, d)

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
        assert isinstance(d, N32DisRefABC)
        base_operand: str = self.operand.emit(address, d)
        if self._target is not None and self._index_data is not None and d.get_indextarget(address) is None:
            label: str | None
            if label := d.get_label(self._target):
                base_operand = f"{label}{offset_sign(-self._index_data.offset)}"
        return f"{base_operand}[R{self.value}:{self.scale}]"

    @override
    def update_references(self, address: int, d: DisRefABC) -> None:
        """Update references for operands.

        :param address: address of classification
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        """
        assert isinstance(d, N32DisRefABC)
        base: int | None
        base = d.get_indextarget(address)
        if base is None:
            base = self.operand.target(address, d)
        if base is not None:
            self._index_data = d.get_indexdata(base)
            if self._index_data is not None:
                self._target = base + self._index_data.offset
                assert self._target is not None
                d.add_note(self._target, f"IndexGen ref: 0x{address:04X}")
                try:
                    if self.is_jump_target and self.type == OperandType.OTHER:
                        _ = make_case_data(d, self.size, self._target, address, self._index_data.size)
                    elif self.type == OperandType.DATA:
                        _ = make_gen_data(d, self.size, self._target, self._index_data.size)
                except CfError as exc:
                    d.add_note(address, str(exc))
            else:
                d.add_note(base, f"IndexGen without index_data ref: 0x{address:04X} {self!r}")
        super().update_references(address, d)
        # super call done after self._target update


class CxpOpcode(JsrOpcode):
    """CXP jump Opcode class."""

    @override
    def update_references(self, address: int, d: DisRefABC) -> None:
        """Update references for classification.

        :param address: address of classification
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        """
        super().update_references(address, d)
        assert isinstance(d, N32DisRefABC)
        assert self.target_operand is not None
        o: Operand = self.operands[self.target_operand]
        assert isinstance(o, ExternalOperand)
        sub: int | str | None = d.get_ext_address(o.value, address)
        if sub is None:
            sub = d.get_ext_label(o.value, address)
        self._next_pc: int | None = d.sub_callback(sub, address + self.length)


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


class SvcOpcode(JumpOpcode):
    """SVC Opcode class."""

    def __init__(self, l: int, i: str, op: list[Operand]) -> None:
        """Initialise SvcOpcode.

        :param l: length of instruction in bytes
        :type l: int
        :param i: instruction
        :type i: str
        :param op: operands
        :type op: list[Operand]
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
        cf: CfABC | InsideCf | None = d.get_cf(address + self.length)
        assert isinstance(cf, SvcNumCf)
        return cf.next_pc(address, d)


class CaseOpcode(JumpOpcode):
    """CASE jump Opcode class."""

    @override
    def update_references(self, address: int, d: DisRefABC) -> None:
        """Update references for classification.

        :param address: address of classification
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        """
        super().update_references(address, d)
        d.add_reference(address, RefType.JUMP)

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
        if self.target_operand is not None:
            o: Operand = self.operands[self.target_operand]
            if isinstance(o, IndexGenOperand):
                target: int | None = o.target_indirect(address, d)
                if target is not None:
                    cf: CfABC | InsideCf | None = d.get_cf(target)
                    if isinstance(cf, CaseDataCf):
                        return cf.next_pc(address, d)
        return super().next_pc(address, d)


class CheckOpcode(Opcode):
    """CHECK Opcode class."""

    @override
    def update_references(self, address: int, d: DisRefABC) -> None:
        """Update references for classification.

        :param address: address of classification
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        """
        super().update_references(address, d)
        o: Operand = self.operands[1]
        assert isinstance(o, GenOperand)
        target: int | None = o.target(address, d)
        if target is not None and d.data_valid(target):
            try:
                _ = make_gen_data(d, o.size, target, 2)
            except CfError as exc:
                d.add_note(address, str(exc))


class SvcNumCf(ByteCf):
    """SvcNum Cf class."""

    def __init__(self) -> None:
        """Initialise SvcNumCf."""
        super().__init__(l=1)
        self.svc: int | None = None
        """SVC number."""
        self.svc_label: str | None = None
        """SVC name."""
        self._next_pc: int | None = None
        """Next PC."""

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
        directive: str | None = d.get_data_directive(DataDir.DATA, self.width)
        if directive is None:
            msg = "Invalid data directive"
            raise DisError(msg)
        b: bytes = d.get_bytes(address, self.length)
        assert self.svc is not None
        svc: str = str(self.svc)
        if self.svc_label:
            svc = self.svc_label
        line: str = emit(directive, svc)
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
        assert isinstance(d, N32DisRefABC)
        svc: int = d.get_byte(address)
        label: str = d.make_constant(svc, name=d.get_svc(svc))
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


class CaseDataCf(DataCf):
    """CaseData Cf class."""

    def __init__(self, l: int, w: int, a: int) -> None:
        """Initialise CaseDataCf.

        :param l: length of data in bytes
        :type l: int
        :param w: width of data element in bytes
        :type w: int
        :param a: address of CASE opcode
        :type a: int
        """
        super().__init__(l, w)
        self.case_address: int = a
        """Address of CASE Opcode."""
        self.targets: list[int] = []
        """Target addresses."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self.length},w={self.width})"

    @override
    def __eq__(self, value: object, /) -> bool:
        if type(self) is not type(value):
            return NotImplemented
        if not isinstance(value, CaseDataCf):
            return NotImplemented
        return (self.width, self.length) == (value.width, value.length)

    @override
    def __hash__(self) -> int:
        return hash((type(self), self.width, self.length))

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
        msg: str
        out: list[str] = []
        directive: str | None = d.get_data_directive(DataDir.DATA, self.width)
        if directive is None:
            msg = "Invalid data directive"
            raise DisError(msg)
        case_label: str | None = d.get_label(self.case_address)
        assert case_label is not None
        i: int
        b: bytes
        for i, b in enumerate(chunk_bytes(d.get_bytes(address, self.length), self.width)):
            label: str | None = d.get_label(self.targets[i])
            assert label is not None
            line: str = emit(directive, f"{label}-{case_label}")
            if i == 0:
                out.extend(d.format_line(address + i * self.width, line, b, cf=self))
            else:
                out.extend(d.format_line(address + i * self.width, line, b))
        return out

    @override
    def update_references(self, address: int, d: DisRefABC) -> None:
        """Update references for classification.

        :param address: address of classification
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        """
        _ = address
        _ = d
        assert self.case_address is not None
        b: bytes
        for b in chunk_bytes(d.get_bytes(address, self.length), self.width):
            val: int = int.from_bytes(b, byteorder="little", signed=True)
            target: int = val + self.case_address
            self.targets.append(target)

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
        out: list[int | None] = [None]
        out.extend(self.targets)
        return out
