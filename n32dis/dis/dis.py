"""Disassembler base classes."""

from abc import ABC, abstractmethod
from typing import override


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


class DisDataABC(ABC):
    """DisData abstract base class."""

    @abstractmethod
    def fetch_byte(self, addr: int) -> int:
        """Fetch single byte of data.

        :param addr: addr to read
        :type addr: int
        :return: data at address
        :rtype: int
        """
        ...

    @abstractmethod
    def fetch_bytes(self, addr: int, count: int) -> bytes:
        """Fetch range of bytes of data.

        :param addr: addr to start read
        :type addr: int
        :param count: count of bytes to read
        :type count: int
        :return: data at address
        :rtype: bytes
        """
        ...


class Dis:
    """Disassembler base class."""

    def __init__(self, dc: DisDataABC) -> None:
        """Initialise DisN32, providing memory dump.

        :param dc: instance of DisDataABC providing data
        :type dc: DisDataABC
        """
        self.dc: DisDataABC = dc
        self.pc: int = 0
        self.offset: int = 0
        self.pc_rel: bool = False
        self.debug: bool = False

    def fetch_byte(self) -> int:
        """Fetch single byte of data and increment current offset from pc.

        :return: data at pc
        :rtype: int
        """
        msg: str
        try:
            val: int = self.dc.fetch_byte(self.pc + self.offset)
        except IndexError as exc:
            msg = f"PC outside memory:{self.pc + self.offset:#X}"
            raise MemError(msg) from exc
        self.offset += 1
        return val

    def fetch_bytes(self, count: int) -> bytes:
        """Fetch range of bytes of data and increment current offset from pc.

        :param count: count of bytes to read
        :type count: int
        :return: data for opcode
        :rtype: bytes
        """
        msg: str
        try:
            val: bytes = self.dc.fetch_bytes(self.pc + self.offset, count)
        except IndexError as exc:
            msg = f"PC outside memory:{self.pc + self.offset:#X}:{self.pc + self.offset + count:#X}"
            raise MemError(msg) from exc
        if len(val) < count:
            msg = f"PC outside memory:{self.pc + self.offset:#X}:{self.pc + self.offset + count:#X}"
            raise MemError(msg)
        self.offset += count
        return val

    def opcode_bytes(self) -> bytes:
        """Fetch bytes of current opcode.

        :return: data for opcode
        :rtype: bytes
        """
        msg: str
        try:
            val: bytes = self.dc.fetch_bytes(self.pc, self.offset)
        except IndexError as exc:
            msg = f"PC outside memory:{self.pc:#X}:{self.pc + self.offset:#X}"
            raise MemError(msg) from exc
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
        self.data: bytes = self.dis.opcode_bytes()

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
