"""Disassembler base classes."""

from abc import ABC, abstractmethod
from typing import override

INSIDE_A_CLASSIFICATION: int = 0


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


class CfError(DisError):
    """Classification exception."""


class MemError(DisError):
    """Invalid memory read exception."""


class DisDataABC(ABC):
    """DisData abstract base class."""

    @abstractmethod
    def get_base(self) -> int:
        """Get base address of data.

        :return: base address
        :rtype: int
        """
        ...

    @abstractmethod
    def get_length(self) -> int:
        """Get length of data.

        :return: data length
        :rtype: int
        """
        ...

    @abstractmethod
    def get_entry_points(self) -> list[int]:
        """Get list of entry points.

        :return: list of entry points
        :rtype: list[int]
        """
        ...

    @abstractmethod
    def get_labels(self) -> dict[int, list[str]]:
        """Get dict of labels.

        :return: dict of labels
        :rtpe: dict[int, list[str]]
        """
        ...

    @abstractmethod
    def get_byte(self, addr: int) -> int:
        """Get single byte of data.

        :param addr: addr to read
        :type addr: int
        :return: data at address
        :rtype: int
        """
        ...

    @abstractmethod
    def get_bytes(self, addr: int, count: int) -> bytes:
        """Get range of bytes of data.

        :param addr: addr to start read
        :type addr: int
        :param count: count of bytes to read
        :type count: int
        :return: data at address
        :rtype: bytes
        """
        ...


class CfABC(ABC):
    """Cf abstract base class."""

    @abstractmethod
    def get_length(self) -> int:
        """Get length of classification.

        :return: length in bytes of classification
        :rtype: int
        """
        ...

    def _cls(self) -> str:
        """Return class name.

        :return: class name
        :rtype: str
        """
        return self.__class__.__name__


class Dis:
    """Disassembler base class."""

    def __init__(self, dc: DisDataABC) -> None:
        """Initialise DisN32, providing memory dump.

        :param dc: instance of DisDataABC providing data
        :type dc: DisDataABC
        """
        self.dc: DisDataABC = dc
        self.cf: list[CfABC | int | None] = [None] * dc.get_length()
        self.pc: int = 0
        self.offset: int = 0
        self.debug: bool = False

    def get_byte(self, address: int) -> int:
        """Get single byte at given address.

        :param address: data address
        :type address: int
        :return: data for opcode
        :rtype: int
        """
        msg: str
        try:
            val: int = self.dc.get_byte(address)
        except IndexError as exc:
            msg = f"PC outside memory:{address:#X}"
            raise MemError(msg) from exc
        return val

    def get_bytes(self, address: int, count: int) -> bytes:
        """Get bytes at given address.

        :param address: data address
        :type address: int
        :param count: count of bytes
        :type count: int
        :return: data at address
        :rtype: bytes
        """
        msg: str
        try:
            val: bytes = self.dc.get_bytes(address, count)
        except IndexError as exc:
            msg = f"PC outside memory:{address:#X}:{address + count:#X}"
            raise MemError(msg) from exc
        if len(val) < count:
            msg = f"PC outside memory:{address:#X}:{address + count:#X}"
            raise MemError(msg)
        return val

    def fetch_byte(self) -> int:
        """Fetch single byte of data and increment current offset from pc.

        :return: data at pc
        :rtype: int
        """
        val: int = self.get_byte(self.pc + self.offset)
        self.offset += 1
        return val

    def fetch_bytes(self, count: int) -> bytes:
        """Fetch range of bytes of data and increment current offset from pc.

        :param count: count of bytes to read
        :type count: int
        :return: data at pc
        :rtype: bytes
        """
        val: bytes = self.get_bytes(self.pc + self.offset, count)
        self.offset += count
        return val

    def add_classification(self, address: int, c: CfABC) -> None:
        """Add classification to given address.

        :param address: address of classification
        :type address: int
        :param c: classification
        :type c: CfABC
        """
        msg: str
        if self.is_classified(address, c.get_length()):
            msg = f"Already classified:{address:#X}-{address + c.get_length():#X}"
            raise CfError(msg)
        self.set_classification(address, c)
        for i in range(1, c.get_length()):
            self.set_classification(address + i, INSIDE_A_CLASSIFICATION)

    def get_classification(self, address: int) -> CfABC | int | None:
        """Get classification of given address.

        :param address: address of classification
        :type address: int
        :return: classification
        :type: CfABC|int|None
        """
        msg: str
        try:
            val: CfABC | int | None = self.cf[address - self.dc.get_base()]
        except IndexError as exc:
            msg = f"PC outside memory:{address:#X}"
            raise MemError(msg) from exc
        return val

    def set_classification(self, address: int, c: CfABC | int) -> None:
        """Set classification of given address.

        :param address: address of classification
        :type address: int
        :param c: classification
        :type c: CfABC|int
        """
        msg: str
        if isinstance(c, int) and c != INSIDE_A_CLASSIFICATION:
            msg = "Invalid classification"
            raise CfError(msg)
        try:
            self.cf[address - self.dc.get_base()] = c
        except IndexError as exc:
            msg = f"PC outside memory:{address:#X}"
            raise MemError(msg) from exc

    def is_classified(self, address: int, count: int = 1) -> bool:
        """Check if any addresses in range are classified.

        :param address: start address
        :type address: int
        :param count: count of addresses to check
        :type count: int,optional
        :return: status of range of addresses
        :rtype: bool
        """
        start: int = address - self.dc.get_base()
        return any(x is not None for x in self.cf[start : start + count])


class Opcode(CfABC):
    """Base Opcode class."""

    def __init__(self, length: int, inst: str, operands: "list[Operand]") -> None:
        """Initialise Opcode.

        :param length: length of instruction in bytes
        :type length: int
        :param inst: instruction
        :type inst: str
        :param operands: operands
        :type operands: list[BaseOperand]
        """
        self.inst: str = inst
        self.operands: list[Operand] = operands
        self._length: int = length

    @override
    def get_length(self) -> int:
        """Get length of classification.

        :return: length in bytes of classification
        :rtype: int
        """
        return self._length

    @override
    def __repr__(self) -> str:
        return f"{self._cls()}(length={self._length},inst={self.inst!r},operands={self.operands!r}"

    @override
    def __str__(self) -> str:
        if self.operands:
            operands: str = ", ".join([str(i) for i in self.operands])
            return f"{self.inst:7} {operands}".replace("0X", "0x")
        return self.inst

    def next_pc(self, address: int) -> list[int | None]:
        """Get list of possible next pc addresses.

        :param address: instruction address
        :type address: int
        :return: list of next pc addresses
        :rtype: list[int|None]
        """
        return [address + self.get_length()]


class JumpOpcode(Opcode):
    """Jump Opcode class."""

    def __init__(self, length: int, inst: str, operands: "list[Operand]", jump_target: int) -> None:
        """Initialise Opcode.

        :param length: length of instruction in bytes
        :type length: int
        :param inst: instruction
        :type inst: str
        :param operands: operands
        :type operands: list[BaseOperand]
        :param jump_target: operand index of jump target
        :type jump_target: int
        """
        msg: str
        if jump_target < 0 or jump_target >= len(operands):
            msg = f"Invalid jump_target:{jump_target}"
            raise CfError(msg)
        super().__init__(length, inst, operands)
        self.jump_target: int = jump_target

    @override
    def __repr__(self) -> str:
        return (
            f"{self._cls()}(length={self._length},inst={self.inst!r},operands={self.operands!r},"
            f"jump_target={self.jump_target!r})"
        )

    @override
    def next_pc(self, address: int) -> list[int | None]:
        """Get list of possible next pc addresses.

        :param address: instruction address
        :type address: int
        :return: list of next pc addresses
        :rtype: list[int|None]
        """
        return [None]


class StopOpcode(Opcode):
    """Stop Opcode class."""

    @override
    def next_pc(self, address: int) -> list[int | None]:
        """Get list of possible next pc addresses.

        :param address: instruction address
        :type address: int
        :return: list of next pc addresses
        :rtype: list[int|None]
        """
        return [None]


class Operand:
    """Base Operand class."""

    def __init__(self, value: int) -> None:
        """Initialise Operand class.

        :param value: operand value
        :type value: int
        """
        self.value: int = value

    @override
    def __repr__(self) -> str:
        return f"{self._cls()}(value={self.value})"

    @override
    def __str__(self) -> str:
        return f"{self.value}"

    def _cls(self) -> str:
        """Return class name.

        :return: class name
        :rtype: str
        """
        return self.__class__.__name__


class DataCf(CfABC):
    """Data Cf base class."""

    def __init__(self, length: int, width: int) -> None:
        """Initialise DataCf.

        :param length: length of data in bytes
        :type length: int
        :param width: width of data element in bytes
        :type width: int
        """
        msg: str
        if width not in {1, 2, 4, 8}:
            msg = f"Invalid data width:{width}"
            raise CfError(msg)
        if length <= 0:
            msg = f"Invalid data length:{length}"
            raise CfError(msg)
        if length % width != 0:
            msg = f"Data length not multiple of width:{length}"
            raise CfError(msg)
        self.width: int = width
        self._length: int = length

    @override
    def get_length(self) -> int:
        """Get length of classification.

        :return: length in bytes of classification
        :rtype: int
        """
        return self._length

    @override
    def __repr__(self) -> str:
        return f"{self._cls()}(length={self._length},width={self.width})"


class ByteCf(DataCf):
    """Byte Cf class."""

    def __init__(self, length: int) -> None:
        """Initialise ByteCf.

        :param length: length of data in bytes
        :type length: int
        """
        super().__init__(length, 1)

    @override
    def __repr__(self) -> str:
        return f"{self._cls()}(length={self._length})"


class WordCf(DataCf):
    """Word Cf class."""

    def __init__(self, length: int) -> None:
        """Initialise WordCf.

        :param length: length of data in bytes
        :type length: int
        """
        super().__init__(length, 2)

    @override
    def __repr__(self) -> str:
        return f"{self._cls()}(length={self._length})"


class DWordCf(DataCf):
    """DWord Cf class."""

    def __init__(self, length: int) -> None:
        """Initialise DWordCf.

        :param length: length of data in bytes
        :type length: int
        """
        super().__init__(length, 4)

    @override
    def __repr__(self) -> str:
        return f"{self._cls()}(length={self._length})"


class FloatCf(DataCf):
    """Float Cf class."""

    def __init__(self, length: int) -> None:
        """Initialise FloatCf.

        :param length: length of data in bytes
        :type length: int
        """
        super().__init__(length, 4)

    @override
    def __repr__(self) -> str:
        return f"{self._cls()}(length={self._length})"


class DoubleCf(DataCf):
    """Double Cf class."""

    def __init__(self, length: int) -> None:
        """Initialise DoubleCf.

        :param length: length of data in bytes
        :type length: int
        """
        super().__init__(length, 8)

    @override
    def __repr__(self) -> str:
        return f"{self._cls()}(length={self._length})"


class StringCf(CfABC):
    """String Cf class."""

    def __init__(self, length: int) -> None:
        """Initialise StringCf.

        :param length: length of string in bytes
        :type length: int
        """
        self._length: int = length

    @override
    def get_length(self) -> int:
        """Get length of classification.

        :return: length in bytes of classification
        :rtype: int
        """
        return self._length

    @override
    def __repr__(self) -> str:
        return f"{self._cls()}(length={self._length})"


class UninitCf(DataCf):
    """Base Uninit Cf class."""


class ByteUninitCf(UninitCf):
    """Byte Uninit Cf class."""

    def __init__(self, length: int) -> None:
        """Initialise ByteUninitCf.

        :param length: length of uninited data in bytes
        :type length: int
        """
        super().__init__(length, 1)

    @override
    def __repr__(self) -> str:
        return f"{self._cls()}(length={self._length})"


class WordUninitCf(UninitCf):
    """Word Uninit Cf class."""

    def __init__(self, length: int) -> None:
        """Initialise WordUninitCf.

        :param length: length of uninited data in bytes
        :type length: int
        """
        super().__init__(length, 2)

    @override
    def __repr__(self) -> str:
        return f"{self._cls()}(length={self._length})"


class DWordUninitCf(UninitCf):
    """DWord Uninit Cf class."""

    def __init__(self, length: int) -> None:
        """Initialise DWordUninitCf.

        :param length: length of uninited data in bytes
        :type length: int
        """
        super().__init__(length, 4)

    @override
    def __repr__(self) -> str:
        return f"{self._cls()}(length={self._length})"
