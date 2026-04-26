"""Disassembler base classes."""

from typing import Final, override


class Error(Exception):
    """Base class for DisN32 exceptions."""


class DisError(Error):
    """General exeception."""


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
        self.pc: int = pc
        self.msg: str | None = msg

    @override
    def __str__(self) -> str:
        if self.msg:
            return f"opcode:0x{self.op8:02X},pc:0x{self.pc:X},{self.msg}"
        return f"opcode:0x{self.op8:02X},pc:0x{self.pc:X}"


class MemError(DisError):
    """Invalid memory read exception."""


class Dis:
    """Disassembler base class."""

    def __init__(self, memory: bytes, base: int = 0) -> None:
        """Initialise DisN32, providing memory dump.

        :param memory: memory dump
        :type memory: bytes
        :param base: base address of memory dump
        :type base: int
        """
        self.memory: bytes = memory
        self.base: int = base
        self.pc: int = 0
        self.offset: int = 0
        self.pc_rel: bool = False
        self.debug: bool = False

    def _byte(self) -> int:
        msg: str
        if self.pc < self.base or self.pc - self.base >= len(self.memory) - 1:
            msg = f"PC outside memory:{self.pc:#X}"
            raise MemError(msg)
        val: int = self.memory[self.pc - self.base + self.offset]
        self.offset += 1
        return val


class Opcode:
    """Base Opcode class."""

    def __init__(self, dis: Dis, inst: str, operands: "list[Operand]") -> None:
        """Initialise Opcode.

        :param dis: parent disassembler
        :type dis: Dis
        :param inst: instruction
        :param inst: str
        :param operands: operands
        :param operands: list[BaseOperand]
        """
        self.inst: str = inst
        self.operands: list[Operand] = operands
        self.dis: Dis = dis
        self.pc: int = self.dis.pc
        self.size: int = self.dis.offset

    @override
    def __str__(self) -> str:
        if self.operands:
            operands: str = ", ".join([str(i) for i in self.operands])
            return f"{self.inst:7} {operands}".replace("0X", "0x")
        return self.inst


class Operand:
    """Base Operand class."""

    def __init__(self, dis: Dis, value: int) -> None:
        """Initialise Operand class.

        :param dis: parent disassembler
        :type dis: Dis
        :param value: operand value
        :type value: int
        """
        self.dis: Dis = dis
        self.value: int = value

    @override
    def __str__(self) -> str:
        return f"{self.value}"
