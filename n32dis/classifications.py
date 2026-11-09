"""Classification classes."""

import enum
from typing import TYPE_CHECKING, override

from n32dis.base import CfABC, DataDir, DisError, OpcodeABC, RefType
from n32dis.classification import CfError
from n32dis.util import chunk_bytes, cn, emit, float_from_bytes

if TYPE_CHECKING:
    from n32dis.base import DisRefABC, RelocABC


class OperandType(enum.Enum):
    """Operand type enum."""

    OTHER = enum.auto()
    ADDRESS = enum.auto()
    DATA = enum.auto()


class Operand:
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
        self.type: OperandType = t
        """Operand data type."""
        self.is_jump_target: bool = False
        """Is this operand a jump target."""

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
        if not isinstance(value, Operand):
            return NotImplemented
        return self.value == value.value

    @override
    def __hash__(self) -> int:
        return hash((type(self), self.value))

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
        return None

    def target_indirect(self, address: int, d: DisRefABC) -> int | None:
        """Return indirect target address of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: indirect target address
        :rtype: int|None
        """
        _ = address
        _ = d
        return None

    def emit(self, address: int, d: DisRefABC) -> str:
        """Emit string representation of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: string representation of operand
        :rtype: str
        """
        _ = address
        _ = d
        return str(self)

    def update_references(self, address: int, d: DisRefABC) -> None:
        """Update references for operands.

        :param address: address of classification
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        """
        target: int | None
        target = self.target(address, d)
        if target is not None and d.label_valid(target):
            ref_type: RefType
            if self.is_jump_target and self.type == OperandType.ADDRESS:
                ref_type = RefType.JUMP
            else:
                ref_type = RefType.DATA
            d.add_reference(target, ref_type, address)
        target = self.target_indirect(address, d)
        if target is not None and d.label_valid(target):
            d.add_reference(target, RefType.DATA, address)


class Opcode(OpcodeABC):
    """Base Opcode class."""

    def __init__(self, l: int, i: str, op: list[Operand]) -> None:
        """Initialise Opcode.

        :param l: length of instruction in bytes
        :type l: int
        :param i: instruction
        :type i: str
        :param op: operands
        :type op: list[Operand]
        """
        self.inst: str = i
        """String of instruction."""
        self.operands: list[Operand] = op
        """List of instruction operands."""
        self._length: int = l
        """Length of classification."""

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
    def length(self) -> int:
        """Get length of classification.

        :return: length in bytes of classification
        :rtype: int
        """
        return self._length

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
        operands: str = ", ".join(i.emit(address, d) for i in self.operands)
        line: str = emit(self.inst, operands)
        out.extend(d.format_line(address, line, b, cf=self))
        if self.end_of_block:
            out.append("")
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
        o: Operand
        for o in self.operands:
            o.update_references(address, d)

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
        _ = d
        return [address + self.length]


class JumpOpcode(Opcode):
    """Jump Opcode class."""

    def __init__(self, l: int, i: str, op: list[Operand], t: int | None) -> None:
        """Initialise JumpOpcode.

        :param l: length of instruction in bytes
        :type l: int
        :param i: instruction
        :type i: str
        :param op: operands
        :type op: list[Operand]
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

    def jump_target(self, address: int, d: DisRefABC) -> int | None:
        """Return jump target address.

        :param address: opcode address
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: jump address
        :rtype: int|None
        """
        if self.target_operand is None:
            return None
        o: Operand = self.operands[self.target_operand]
        return o.target(address, d)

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
        return [self._next_pc, self.jump_target(address, d)]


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
    def update_references(self, address: int, d: DisRefABC) -> None:
        """Update references for classification.

        :param address: address of classification
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        """
        super().update_references(address, d)
        self._next_pc: int | None = address + self.length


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
    def update_references(self, address: int, d: DisRefABC) -> None:
        """Update references for classification.

        :param address: address of classification
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        """
        super().update_references(address, d)
        target: int | None = self.jump_target(address, d)
        if target is not None:
            d.add_reference(target, RefType.JSR, address)
        self._next_pc: int | None = d.sub_callback(target, address + self.length)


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
    def next_pc(self, address: int, d: DisRefABC) -> list[int | None]:
        """Get list of possible next pc addresses.

        :param address: instruction address
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: list of next pc addresses
        :rtype: list[int|None]
        """
        return [None]


class DataCf(CfABC):
    """Data Cf base class."""

    def __init__(self, l: int, w: int) -> None:
        """Initialise DataCf.

        :param l: length of data in bytes
        :type l: int
        :param w: width of data element in bytes
        :type w: int
        """
        msg: str
        if w not in {1, 2, 4, 8}:
            msg = f"Invalid data width: {w}"
            raise CfError(msg)
        if l <= 0:
            msg = f"Invalid data length: {l}"
            raise CfError(msg)
        if l % w != 0:
            msg = f"Data length not multiple of width: {l}"
            raise CfError(msg)
        self.width: int = w
        """Width of classification element in bytes."""
        self._length: int = l
        """Length of classification in bytes."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self.length},w={self.width})"

    @override
    def __eq__(self, value: object, /) -> bool:
        if type(self) is not type(value):
            return NotImplemented
        if not isinstance(value, DataCf):
            return NotImplemented
        return (self.width, self.length) == (value.width, value.length)

    @override
    def __hash__(self) -> int:
        return hash((type(self), self.width, self.length))

    @property
    @override
    def length(self) -> int:
        """Get length of classification.

        :return: length in bytes of classification
        :rtype: int
        """
        return self._length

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
        directive: str | None
        b: bytes
        line: str
        out: list[str] = []
        cnt: int = self.length // self.width
        t: int | None = d.repeat_data_threshold
        if t is not None and cnt >= t:
            b = d.get_bytes(address, self.length)
            if directive := d.get_data_directive(DataDir.REPEATD, self.width):
                v: bytes = b[: self.width]
                if b.count(b[: self.width]) == cnt:
                    line = emit(directive, f"{cnt}, {int.from_bytes(v)}")
                    out.extend(d.format_line(address, line, b, cf=self))
                    return out
            if directive := d.get_data_directive(DataDir.REPEAT, self.width):
                if b.count(0) == self.length:
                    line = emit(directive, f"{cnt}")
                    out.extend(d.format_line(address, line, b, cf=self))
                    return out
        directive = d.get_data_directive(DataDir.DATA, self.width)
        if directive is None:
            msg = "Invalid data directive"
            raise DisError(msg)
        i: int
        for i, b in enumerate(chunk_bytes(d.get_bytes(address, self.length), 8)):
            vals: list[int] = [int.from_bytes(v, byteorder="little") for v in chunk_bytes(b, self.width)]
            line = emit(directive, ", ".join(f"{v:3}" for v in vals))
            if i == 0:
                out.extend(d.format_line(address + i * 8, line, b, cf=self))
            else:
                out.extend(d.format_line(address + i * 8, line, b))
        return out


class ByteCf(DataCf):
    """Byte Cf class."""

    def __init__(self, l: int) -> None:
        """Initialise ByteCf.

        :param l: length of data in bytes
        :type l: int
        """
        super().__init__(l, w=1)

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self.length})"


class WordCf(DataCf):
    """Word Cf class."""

    def __init__(self, l: int) -> None:
        """Initialise WordCf.

        :param l: length of data in bytes
        :type l: int
        """
        super().__init__(l, w=2)

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self.length})"


class DWordCf(DataCf):
    """DWord Cf class."""

    def __init__(self, l: int) -> None:
        """Initialise DWordCf.

        :param l: length of data in bytes
        :type l: int
        """
        super().__init__(l, w=4)

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self.length})"


class BaseFloatCf(DataCf):
    """Base of Float Cf classes."""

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
        directive: str | None = d.get_data_directive(DataDir.FLOAT, self.width)
        if directive is None:
            msg = "Invalid data directive"
            raise DisError(msg)
        i: int
        b: bytes
        for i, b in enumerate(chunk_bytes(d.get_bytes(address, self.length), 8)):
            vals: list[float] = [float_from_bytes(v) for v in chunk_bytes(b, self.width)]
            line: str = emit(directive, ", ".join(f"{v:3}" for v in vals))
            if i == 0:
                out.extend(d.format_line(address + i * 8, line, b, cf=self))
            else:
                out.extend(d.format_line(address + i * 8, line, b))
        return out


class FloatCf(BaseFloatCf):
    """Float Cf class."""

    def __init__(self, l: int) -> None:
        """Initialise FloatCf.

        :param l: length of data in bytes
        :type l: int
        """
        super().__init__(l, w=4)

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self.length})"


class DoubleCf(BaseFloatCf):
    """Double Cf class."""

    def __init__(self, l: int) -> None:
        """Initialise DoubleCf.

        :param l: length of data in bytes
        :type l: int
        """
        super().__init__(l, w=8)

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self.length})"


class StringCf(CfABC):
    """String Cf class."""

    def __init__(self, l: int) -> None:
        """Initialise StringCf.

        :param l: length of string in bytes
        :type l: int
        """
        msg: str
        if l == 0:
            msg = "String empty"
            raise CfError(msg)
        self._length: int = l
        """Length of classification in bytes."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self.length})"

    @override
    def __eq__(self, value: object, /) -> bool:
        if type(self) is not type(value):
            return NotImplemented
        if not isinstance(value, StringCf):
            return NotImplemented
        return self.length == value.length

    @override
    def __hash__(self) -> int:
        return hash((type(self), self.length))

    @property
    @override
    def length(self) -> int:
        """Get length of classification.

        :return: length in bytes of classification
        :rtype: int
        """
        return self._length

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
        b: bytes = d.get_bytes(address, self.length)
        directive: str | None = d.get_data_directive(DataDir.STRING)
        if directive is None:
            msg = "Invalid data directive"
            raise DisError(msg)
        line: str = emit(directive, d.format_string(b))
        out.extend(d.format_line(address, line, b, cf=self))
        return out


class PStringCf(StringCf):
    """PStringCf Cf class."""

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
        b: bytes = d.get_bytes(address, self.length)
        directive: str | None = d.get_data_directive(DataDir.STRING)
        if directive is None:
            msg = "Invalid data directive"
            raise DisError(msg)
        line: str = emit(directive, d.format_string(b, is_pstring=True))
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
        msg: str
        super().update_references(address, d)
        length: int = d.get_byte(address)
        if length != self.length - 1:
            msg = f"Invalid PString length: {length} != {self.length - 1}"
            raise DisError(msg)


class UninitCf(DataCf):
    """Base Uninit Cf class."""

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
        b: bytes = d.get_bytes(address, self.length)
        directive: str | None = d.get_data_directive(DataDir.UNINIT, self.width)
        if directive is None:
            msg = "Invalid data directive"
            raise DisError(msg)
        line: str = emit(directive, str(self.length // self.width))
        out.extend(d.format_line(address, line, b, cf=self))
        return out


class ByteUninitCf(UninitCf):
    """Byte Uninit Cf class."""

    def __init__(self, l: int) -> None:
        """Initialise ByteUninitCf.

        :param l: length of uninited data in bytes
        :type l: int
        """
        super().__init__(l, w=1)

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self.length})"


class WordUninitCf(UninitCf):
    """Word Uninit Cf class."""

    def __init__(self, l: int) -> None:
        """Initialise WordUninitCf.

        :param l: length of uninited data in bytes
        :type l: int
        """
        super().__init__(l, w=2)

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self.length})"


class DWordUninitCf(UninitCf):
    """DWord Uninit Cf class."""

    def __init__(self, l: int) -> None:
        """Initialise DWordUninitCf.

        :param l: length of uninited data in bytes
        :type l: int
        """
        super().__init__(l, w=4)

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self.length})"


class FloatUninitCf(DWordUninitCf):
    """Float Uninit Cf class."""

    def __init__(self, l: int) -> None:
        """Initialise FloatUninitCf.

        :param l: length of uninited data in bytes
        :type l: int
        """
        super().__init__(l)

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self.length})"


class DoubleUninitCf(DWordUninitCf):
    """Double Uninit Cf class."""

    def __init__(self, l: int) -> None:
        """Initialise DoubleUninitCf.

        :param l: length of uninited data in bytes
        :type l: int
        """
        super().__init__(l)

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self.length})"


class SkipCf(CfABC):
    """Skip Cf class."""

    def __init__(self, l: int) -> None:
        """Initialise SkipCf.

        :param l: length of classification in bytes
        :type l: int
        """
        self._length: int = l
        """Length of classification in bytes."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self.length})"

    @property
    @override
    def length(self) -> int:
        """Get length of classification.

        :return: length in bytes of classification
        :rtype: int
        """
        return self._length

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
        return []


class AlignCf(CfABC):
    """Align Cf class."""

    def __init__(self, l: int, w: int) -> None:
        """Initialise AlignCf.

        :param l: length of classification in bytes
        :type l: int
        :param w: alignment width
        :type w: int
        """
        msg: str
        if w < 2 or (w & (w - 1)) != 0:
            msg = f"Invalid align width: {w}"
            raise CfError(msg)
        if l >= w:
            msg = f"Align too long: {l} >= {w}"
            raise CfError(msg)
        self._length: int = l
        """Length of classification in bytes."""
        self.width: int = w
        """Alignment width."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self.length},w={self.width})"

    @override
    def __eq__(self, value: object, /) -> bool:
        if type(self) is not type(value):
            return NotImplemented
        if not isinstance(value, AlignCf):
            return NotImplemented
        return (self.width, self.length) == (value.width, value.length)

    @override
    def __hash__(self) -> int:
        return hash((type(self), self.width, self.length))

    @property
    @override
    def length(self) -> int:
        """Get length of classification.

        :return: length in bytes of classification
        :rtype: int
        """
        return self._length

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
        b: bytes = d.get_bytes(address, self.length)
        directive: str | None = d.get_data_directive(DataDir.ALIGN)
        if directive is None:
            msg = "Invalid data directive"
            raise DisError(msg)
        line: str = emit(directive, d.get_align_string(self.width))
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
        msg: str
        super().update_references(address, d)
        end_address: int = address + self.length
        if end_address % self.width != 0:
            msg = f"Invalid alignment end: 0x{end_address:04X} % {self.width}"
            raise DisError(msg)


class RelocCf(CfABC):
    """Reloc Cf class."""

    def __init__(self, w: int, r: RelocABC) -> None:
        """Initialise RelocCf.

        :param w: width of reloc in bytes
        :type w: int
        :param r: Reloc instance
        :type r: RelocABC
        """
        self.width: int = w
        """Reloc width in bytes."""
        self.reloc: RelocABC = r
        """Reloc instance."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(w={self.width},r={self.reloc!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} {self.reloc}"

    @override
    def __eq__(self, value: object, /) -> bool:
        if type(self) is not type(value):
            return NotImplemented
        if not isinstance(value, RelocCf):
            return NotImplemented
        return (self.width, self.reloc) == (value.width, value.reloc)

    @override
    def __hash__(self) -> int:
        return hash((type(self), self.width, self.reloc))

    @property
    @override
    def length(self) -> int:
        """Get length of classification.

        :return: length in bytes of classification
        :rtype: int
        """
        return self.width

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
        line: str = self.reloc.emit(address, d)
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
        self.reloc.update_references(address, d)


class DWordRelocCf(RelocCf):
    """Reloc Cf class."""

    def __init__(self, r: RelocABC) -> None:
        """Initialise RelocCf.

        :param r: Reloc instance
        :type r: RelocABC
        """
        super().__init__(w=4, r=r)

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(r={self.reloc!r})"


class OffsetDataCf(DataCf):
    """OffsetData Cf class."""

    def __init__(self, l: int, w: int, a: int) -> None:
        """Initialise OffsetDataCf.

        :param l: length of data in bytes
        :type l: int
        :param w: width of data element in bytes
        :type w: int
        :param a: base address
        :type a: int
        """
        super().__init__(l, w)
        self.base: int = a
        """Base address."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self.length},w={self.width})"

    @override
    def __eq__(self, value: object, /) -> bool:
        if type(self) is not type(value):
            return NotImplemented
        if not isinstance(value, OffsetDataCf):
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
        base_label: str | None = d.get_label(self.base)
        assert base_label is not None
        i: int
        b: bytes
        for i, b in enumerate(chunk_bytes(d.get_bytes(address, self.length), self.width)):
            val: int = int.from_bytes(b, byteorder="little", signed=True)
            target: int = val + self.base
            label: str | None = d.get_label(target)
            assert label is not None
            line: str = emit(directive, f"{label}-{base_label}")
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
        assert self.base is not None
        d.add_reference(self.base, RefType.DATA, address)
        b: bytes
        for b in chunk_bytes(d.get_bytes(address, self.length), self.width):
            val: int = int.from_bytes(b, byteorder="little", signed=True)
            target: int = val + self.base
            d.add_reference(target, RefType.DATA, address)


class AddressCf(DataCf):
    """Address Cf class."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self.length},w={self.width})"

    @override
    def __eq__(self, value: object, /) -> bool:
        if type(self) is not type(value):
            return NotImplemented
        if not isinstance(value, AddressCf):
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
        i: int
        b: bytes
        for i, b in enumerate(chunk_bytes(d.get_bytes(address, self.length), self.width)):
            target: int = int.from_bytes(b, byteorder="little", signed=True)
            label: str | None = d.get_label(target)
            assert label is not None
            line: str = emit(directive, label)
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
        b: bytes
        for b in chunk_bytes(d.get_bytes(address, self.length), self.width):
            target: int = int.from_bytes(b, byteorder="little", signed=True)
            d.add_reference(target, RefType.DATA, address)
