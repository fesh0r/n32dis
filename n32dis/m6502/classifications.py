"""M6502 Classification classes."""

from typing import TYPE_CHECKING, override

from n32dis.classifications import Operand, OperandType
from n32dis.util import cn, offset_sign_pc

if TYPE_CHECKING:
    from n32dis.base import DisRefABC


class AccOperand(Operand):
    """Accumulator operand."""

    def __init__(self) -> None:
        """Initialise AccOperand."""
        super().__init__(v=0)

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(t={self.type})"

    @override
    def __str__(self) -> str:
        return "A"


class ImmOperand(Operand):
    """Immediate operand."""

    def __init__(self, v: int, *, t: OperandType = OperandType.DATA) -> None:
        """Initialise ZpOperand.

        :param v: value
        :type v: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        assert 0 <= v <= 0xFF
        super().__init__(v, t=t)

    @override
    def __str__(self) -> str:
        return f"#&{self.value:02X}"


class RelOperand(Operand):
    """Relative Operand class."""

    def __init__(self, v: int, *, t: OperandType = OperandType.ADDRESS, opcode_size: int = 2) -> None:
        """Initialise RelOperand.

        :param v: value
        :type v: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        assert -128 <= v <= 127
        super().__init__(v, t=t)
        self.opcode_size: int = opcode_size
        """Size of opcode, for PC offset."""

    @override
    def __str__(self) -> str:
        return f"*{offset_sign_pc(self.value)}"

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
        return address + self.opcode_size + self.value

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
        return f"&{target:04X}"


class ZpOperand(Operand):
    """Zero page Operand class."""

    def __init__(self, v: int, *, t: OperandType = OperandType.ADDRESS) -> None:
        """Initialise ZpOperand.

        :param v: value
        :type v: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        assert 0 <= v <= 0xFF
        super().__init__(v, t=t)

    @override
    def __str__(self) -> str:
        return f"&{self.value:02X}"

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
        target: int | None = self.target(address, d)
        assert target is not None
        label: str | None
        if label := d.get_label(target):
            return label
        return f"&{target:02X}"


class ZpXOperand(Operand):
    """Zero page X Operand class."""

    def __init__(self, v: int, *, t: OperandType = OperandType.ADDRESS) -> None:
        """Initialise ZpXOperand.

        :param v: value
        :type v: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        assert 0 <= v <= 0xFF
        super().__init__(v, t=t)

    @override
    def __str__(self) -> str:
        return f"&{self.value:02X},X"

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
        target: int | None = self.target_indirect(address, d)
        assert target is not None
        label: str | None
        if label := d.get_label(target):
            return f"{label},X"
        return f"&{target:02X},X"


class ZpYOperand(Operand):
    """Zero page Y Operand class."""

    def __init__(self, v: int, *, t: OperandType = OperandType.ADDRESS) -> None:
        """Initialise ZpYOperand.

        :param v: value
        :type v: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        assert 0 <= v <= 0xFF
        super().__init__(v, t=t)

    @override
    def __str__(self) -> str:
        return f"&{self.value:02X},Y"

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
        target: int | None = self.target_indirect(address, d)
        assert target is not None
        label: str | None
        if label := d.get_label(target):
            return f"{label},Y"
        return f"&{target:02X},Y"


class AbsOperand(Operand):
    """Absolute Operand class."""

    def __init__(self, v: int, *, t: OperandType = OperandType.ADDRESS) -> None:
        """Initialise AbsOperand.

        :param v: value
        :type v: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        assert 0 <= v <= 0xFFFF
        super().__init__(v, t=t)

    @override
    def __str__(self) -> str:
        return f"&{self.value:04X}"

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
        target: int | None = self.target(address, d)
        assert target is not None
        label: str | None
        if label := d.get_label(target):
            return label
        return f"&{target:04X}"


class AbsXOperand(Operand):
    """Absolute X Operand class."""

    def __init__(self, v: int, *, t: OperandType = OperandType.ADDRESS) -> None:
        """Initialise AbsXOperand.

        :param v: value
        :type v: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        assert 0 <= v <= 0xFFFF
        super().__init__(v, t=t)

    @override
    def __str__(self) -> str:
        return f"&{self.value:04X},X"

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
        target: int | None = self.target_indirect(address, d)
        assert target is not None
        label: str | None
        if label := d.get_label(target):
            return f"{label},X"
        return f"&{target:04X},X"


class AbsYOperand(Operand):
    """Absolute Y Operand class."""

    def __init__(self, v: int, *, t: OperandType = OperandType.ADDRESS) -> None:
        """Initialise AbsYOperand.

        :param v: value
        :type v: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        assert 0 <= v <= 0xFFFF
        super().__init__(v, t=t)

    @override
    def __str__(self) -> str:
        return f"&{self.value:04X},Y"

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
        target: int | None = self.target_indirect(address, d)
        assert target is not None
        label: str | None
        if label := d.get_label(target):
            return f"{label},Y"
        return f"&{target:04X},Y"


class IndXOperand(Operand):
    """Indirect zero page X Operand class."""

    def __init__(self, v: int, *, t: OperandType = OperandType.ADDRESS) -> None:
        """Initialise IndXOperand.

        :param v: value
        :type v: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        assert 0 <= v <= 0xFF
        super().__init__(v, t=t)

    @override
    def __str__(self) -> str:
        return f"(&{self.value:02X},X)"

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
        target: int | None = self.target_indirect(address, d)
        assert target is not None
        label: str | None
        if label := d.get_label(target):
            return f"({label},X)"
        return f"(&{target:02X},X)"


class IndYOperand(Operand):
    """Indirect zero page Y Operand class."""

    def __init__(self, v: int, *, t: OperandType = OperandType.ADDRESS) -> None:
        """Initialise IndYOperand.

        :param v: value
        :type v: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        assert 0 <= v <= 0xFF
        super().__init__(v, t=t)

    @override
    def __str__(self) -> str:
        return f"(&{self.value:02X}),Y"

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
        target: int | None = self.target_indirect(address, d)
        assert target is not None
        label: str | None
        if label := d.get_label(target):
            return f"({label}),Y"
        return f"(&{target:02X}),Y"


class IndAbsOperand(Operand):
    """Indirect absolute Operand class."""

    def __init__(self, v: int, *, t: OperandType = OperandType.ADDRESS) -> None:
        """Initialise IndAbsOperand.

        :param v: value
        :type v: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        assert 0 <= v <= 0xFFFF
        super().__init__(v, t=t)

    @override
    def __str__(self) -> str:
        return f"&{self.value:04X}"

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
        target: int | None = self.target_indirect(address, d)
        assert target is not None
        label: str | None
        if label := d.get_label(target):
            return f"({label})"
        return f"(&{target:04X})"


class IndOperand(Operand):
    """Indirect zero page Operand class."""

    def __init__(self, v: int, *, t: OperandType = OperandType.ADDRESS) -> None:
        """Initialise IndOperand.

        :param v: value
        :type v: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        assert 0 <= v <= 0xFF
        super().__init__(v, t=t)

    @override
    def __str__(self) -> str:
        return f"(&{self.value:02X})"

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
        target: int | None = self.target_indirect(address, d)
        assert target is not None
        label: str | None
        if label := d.get_label(target):
            return f"({label})"
        return f"(&{target:02X})"


class IndAbsXOperand(Operand):
    """Indirect absolute X Operand class."""

    def __init__(self, v: int, *, t: OperandType = OperandType.ADDRESS) -> None:
        """Initialise IndAbsXOperand.

        :param v: value
        :type v: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        assert 0 <= v <= 0xFFFF
        super().__init__(v, t=t)

    @override
    def __str__(self) -> str:
        return f"(&{self.value:04X},X)"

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
        target: int | None = self.target_indirect(address, d)
        assert target is not None
        label: str | None
        if label := d.get_label(target):
            return f"({label},X)"
        return f"(&{target:04X},X)"
