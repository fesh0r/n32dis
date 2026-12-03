"""CPU base classes."""

import enum
from abc import ABC
from typing import TYPE_CHECKING, override

from n32dis.base import CpuABC, DisError, Fmt, OpcodeABC, RefType
from n32dis.classification import CfError
from n32dis.classifications import CfBase
from n32dis.util import cn, emit

if TYPE_CHECKING:
    from n32dis.base import AsmABC, DisRefABC, MemorySpaceABC


class UndError(DisError):
    """Undefined instruction exception."""

    def __init__(self, op8: int, pc: int, msg: str | None = None) -> None:
        """Initialise UndError passing details of invalid opcode.

        :param op8: initial 8 bits of opcode
        :type op8: int
        :param pc: address of opcode
        :type pc: int
        :param msg: exception description
        :type msg: str
        """
        super().__init__()
        self.op8: int = op8
        """"Initial 8 bits of opcode."""
        self.pc: int = pc
        """Address of opcode."""
        self.msg: str | None = msg
        """Exception description."""

    @override
    def __str__(self) -> str:
        if self.msg:
            return f"opcode:0x{self.op8:02X},pc:0x{self.pc:X},{self.msg}"
        return f"opcode:0x{self.op8:02X},pc:0x{self.pc:X}"


class CpuBase(CpuABC, ABC):
    """CPU base class."""

    def __init__(self, *, mem: MemorySpaceABC) -> None:
        """Initialise CPUBase.

        :param mem: instance of MemorySpaceABC
        :type mem: MemorySpaceABC
        """
        msg: str
        if mem.address_bits > self.address_bits:
            msg = f"Invalid address space: {mem.address_bits} > {self.address_bits} bits"
            raise DisError(msg)
        self._mem: MemorySpaceABC = mem
        """Memory space instance."""
        self.pc: int = 0
        """Current program counter."""
        self.offset: int = 0
        """Current offset from program counter."""

    def fetch_byte(self) -> int:
        """Fetch single byte of data and increment current offset from pc.

        :return: data at pc
        :rtype: int
        """
        val: int = self._mem.get_byte(self.pc + self.offset)
        self.offset += 1
        return val

    def fetch_bytes(self, count: int) -> bytes:
        """Fetch range of bytes of data and increment current offset from pc.

        :param count: count of bytes to read
        :type count: int
        :return: data at pc
        :rtype: bytes
        """
        val: bytes = self._mem.get_bytes(self.pc + self.offset, count)
        self.offset += count
        return val


class OperandType(enum.Enum):
    """Operand type enum."""

    OTHER = enum.auto()
    ADDRESS = enum.auto()
    DATA = enum.auto()


class OperandBase:
    """Base Operand class."""

    def __init__(self, v: int, *, t: OperandType = OperandType.OTHER) -> None:
        """Initialise Operand class.

        :param v: operand value
        :type v: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        self.value: int = v
        """Operand value."""
        self._address: int | None = None
        """Address of parent opcode."""
        self._index: int | None = None
        """Index of operand."""
        self._opcode: str | None = None
        """Parent opcode name."""
        self.type: OperandType = t
        """Operand data type."""
        self.is_jump_target: bool = False
        """Is this operand a jump target."""
        self._finalised: bool = False
        """Has operand been finalised?"""
        self._target: int | None = None
        """Finalised target for operand."""
        self._label: str | None = None
        """Finalised label for operand."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(v={self.value},t={self.type})"

    @override
    def __str__(self) -> str:
        return f"{self.value}"

    @override
    def __eq__(self, value: object, /) -> bool:
        if type(self) is not type(value):
            return NotImplemented
        if not isinstance(value, OperandBase):
            return NotImplemented
        return self.value == value.value

    @override
    def __hash__(self) -> int:
        return hash((type(self), self.value))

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
        self._address = address
        self._index = index
        self._opcode = opcode

    def set_jump_target(self, *, is_jump_target: bool = True) -> None:
        """Set if this operand is a jump target.

        :param is_jump_target: is this a jump target
        :type is_jump_target: bool
        """
        self.is_jump_target = is_jump_target

    def set_type(self, t: OperandType) -> None:
        """Set operand data type.

        :param t: operand data type
        :type t: OperandType
        """
        self.type = t

    def target(self, d: DisRefABC) -> int | None:
        """Return target address of operand.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: target address
        :rtype: int|None
        """
        assert self._address is not None
        _ = d
        return None

    def target_indirect(self, d: DisRefABC) -> int | None:
        """Return indirect target address of operand.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: indirect target address
        :rtype: int|None
        """
        assert self._address is not None
        _ = d
        return None

    def update_references(self, d: DisRefABC) -> None:
        """Update references for operands.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        assert self._address is not None
        target: int | None = self.target(d)
        target_indirect: int | None = self.target_indirect(d)
        assert target is None or target_indirect is None
        if target is not None and d.label_valid(target):
            ref_type: RefType
            if self.is_jump_target and self.type == OperandType.ADDRESS:
                ref_type = RefType.JUMP
            else:
                ref_type = RefType.DATA
            d.add_reference(target, ref_type, self._address)
        if target_indirect is not None and d.label_valid(target_indirect):
            d.add_reference(target_indirect, RefType.DATA, self._address)

    def finalise(self, d: DisRefABC) -> None:
        """Finalise target and label.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        assert self._address is not None
        target: int | None = self.target(d)
        target_indirect: int | None = self.target_indirect(d)
        assert target is None or target_indirect is None
        if target is not None and d.label_valid(target):
            self._target = target
        if target_indirect is not None and d.label_valid(target_indirect):
            self._target = target_indirect
        if self._target is not None:
            self._label = d.get_label(self._target)
        self._finalised = True

    @property
    def default_fmt(self) -> Fmt | None:
        """Get default data formatter for Cf.

        :return: formatter
        :rtype: Fmt|None
        """
        return None

    def fmt(self, b: bytes, d: AsmABC, *, padded: bool = False) -> str:
        """Call formatter for data.

        :param b: value bytes
        :type b: bytes
        :param d: assembler instance
        :type d: AsmABC
        :param padded: pad output
        :type padded: bool, optional
        :return: formatted data
        :rtype: str
        """
        assert self._address is not None
        assert self._index is not None
        fmt: Fmt = d.get_fmt(self._address, self._index, default=self.default_fmt)
        return fmt(b, d, padded=padded)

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
        _ = d
        return str(self)


class Opcode(CfBase, OpcodeABC):
    """Base Opcode class."""

    def __init__(self, l: int, i: str, op: list[OperandBase]) -> None:
        """Initialise Opcode.

        :param l: length of instruction in bytes
        :type l: int
        :param i: instruction
        :type i: str
        :param op: operands
        :type op: list[OperandBase]
        """
        super().__init__(l)
        self.inst: str = i
        """String of instruction."""
        self.operands: list[OperandBase] = op
        """List of instruction operands."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self.length},i={self.inst!r},op={self.operands!r})"

    @override
    def __str__(self) -> str:
        operands: str = ", ".join(str(i) for i in self.operands)
        return f"{self.inst} {operands}".strip()

    @override
    def __eq__(self, value: object, /) -> bool:
        if type(self) is not type(value):
            return NotImplemented
        if not isinstance(value, Opcode):
            return NotImplemented
        return (self.inst, tuple(self.operands), self.length) == (value.inst, tuple(value.operands), value.length)

    @override
    def __hash__(self) -> int:
        return hash((type(self), self.inst, tuple(self.operands), self.length))

    @property
    @override
    def is_code(self) -> bool:
        """Is this classification code.

        :return: is this code
        :rtype: bool
        """
        return True

    @property
    def end_of_block(self) -> bool:
        """Is this opcode the end of a block.

        :return: end of block
        :rtype: bool
        """
        return False

    @override
    def set_address(self, address: int) -> None:
        """Set address of classification.

        :param address: address of classification
        :type address: int
        """
        super().set_address(address)
        i: int
        o: OperandBase
        for i, o in enumerate(self.operands):
            o.set(address, i, self.inst)

    @override
    def update_references(self, d: DisRefABC) -> None:
        """Update references for classification.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        assert self._address is not None
        super().update_references(d)
        o: OperandBase
        for o in self.operands:
            o.update_references(d)

    @override
    def next_pc(self, d: DisRefABC) -> list[int | None]:
        """Get list of possible next pc addresses.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: list of next pc addresses
        :rtype: list[int|None]
        """
        assert self._address is not None
        _ = d
        return [self._address + self.length]

    @override
    def finalise(self, d: DisRefABC) -> None:
        """Finalise target and label.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        assert self._address is not None
        super().finalise(d)
        o: OperandBase
        for o in self.operands:
            o.finalise(d)

    @override
    def emit(self, d: AsmABC) -> list[str]:
        """Get string lines for classification.

        :param d: assembler instance
        :type d: AsmABC
        :return: list of lines of classification
        :rtype: list[str]
        """
        assert self._address is not None
        assert self._finalised
        out: list[str] = []
        b: bytes = d.get_bytes(self._address, self.length)
        operands: str = ", ".join(i.emit(d) for i in self.operands)
        line: str = emit(self.inst, operands)
        out.extend(d.format_line(self._address, line, b, cf=self))
        if self.end_of_block:
            out.append("")
        return out


class JumpOpcode(Opcode):
    """Jump Opcode class."""

    def __init__(self, l: int, i: str, op: list[OperandBase], t: int | None) -> None:
        """Initialise JumpOpcode.

        :param l: length of instruction in bytes
        :type l: int
        :param i: instruction
        :type i: str
        :param op: operands
        :type op: list[OperandBase]
        :param t: operand index of jump target
        :type t: int|None
        """
        msg: str
        if t is not None and (t < 0 or t >= len(op)):
            msg = f"Invalid target_operand: {t}"
            raise CfError(msg)
        super().__init__(l, i, op)
        self.target_operand: int | None = t
        """Index of jump target operand."""
        if t is not None:
            self.operands[t].set_jump_target()
        self._next_pc: int | None = None
        """Next PC."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self.length},i={self.inst!r},op={self.operands!r},t={self.target_operand!r})"

    @override
    def __eq__(self, value: object, /) -> bool:
        if type(self) is not type(value):
            return NotImplemented
        if not isinstance(value, JumpOpcode):
            return NotImplemented
        return (
            self.inst,
            tuple(self.operands),
            self.target_operand,
            self.length,
        ) == (
            value.inst,
            tuple(value.operands),
            value.target_operand,
            value.length,
        )

    @override
    def __hash__(self) -> int:
        return hash((type(self), self.inst, tuple(self.operands), self.target_operand, self.length))

    @property
    @override
    def end_of_block(self) -> bool:
        """Is this opcode the end of a block.

        :return: end of block
        :rtype: bool
        """
        return True

    def jump_target(self, d: DisRefABC) -> int | None:
        """Return jump target address.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: jump address
        :rtype: int|None
        """
        assert self._address is not None
        if self.target_operand is None:
            return None
        o: OperandBase = self.operands[self.target_operand]
        return o.target(d)

    @override
    def next_pc(self, d: DisRefABC) -> list[int | None]:
        """Get list of possible next pc addresses.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: list of next pc addresses
        :rtype: list[int|None]
        """
        assert self._address is not None
        return [self._next_pc, self.jump_target(d)]


class CondJumpOpcode(JumpOpcode):
    """Conditional Jump Opcode class."""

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
        self._next_pc: int | None = self._address + self.length


class JsrOpcode(JumpOpcode):
    """Subroutine Jump Opcode class."""

    @property
    @override
    def end_of_block(self) -> bool:
        """Is this opcode the end of a block.

        :return: end of block
        :rtype: bool
        """
        return self._next_pc is None

    @override
    def update_references(self, d: DisRefABC) -> None:
        """Update references for classification.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        assert self._address is not None
        super().update_references(d)
        target: int | None = self.jump_target(d)
        if target is not None:
            d.add_reference(target, RefType.JSR, self._address)
        self._next_pc: int | None = d.sub_callback(target, self._address + self.length)


class StopOpcode(Opcode):
    """Stop Opcode class."""

    @property
    @override
    def end_of_block(self) -> bool:
        """Is this opcode the end of a block.

        :return: end of block
        :rtype: bool
        """
        return True

    @override
    def next_pc(self, d: DisRefABC) -> list[int | None]:
        """Get list of possible next pc addresses.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: list of next pc addresses
        :rtype: list[int|None]
        """
        assert self._address is not None
        return [None]
