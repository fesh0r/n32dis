"""CPU base classes."""

from abc import ABC
from typing import TYPE_CHECKING, override

from n32dis.base import CpuABC, DisError

if TYPE_CHECKING:
    from n32dis.base import MemorySpaceABC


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
