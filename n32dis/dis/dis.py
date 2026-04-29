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

    @abstractmethod
    def get_bytes(self) -> bytes:
        """Get bytes for classification.

        :return: data bytes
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


class Opcode(CfABC):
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
        self.dis: Dis = dis
        self.inst: str = inst
        self.operands: list[Operand] = operands
        self.address: int = self.dis.pc
        self._length: int = self.dis.offset

    @override
    def get_length(self) -> int:
        """Get length of classification.

        :return: length in bytes of classification
        :rtype: int
        """
        return self._length

    @override
    def get_bytes(self) -> bytes:
        """Get bytes for classification.

        :return: data bytes
        :rtype: bytes
        """
        return self.dis.get_bytes(self.address, self._length)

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


class DataCf(CfABC):
    """Data Cf base class."""

    def __init__(self, dis: Dis, address: int, length: int, *, width: int, has_data: bool = True) -> None:
        """Initialise DataCf.

        :param dis: parent disassembler
        :type dis: Dis
        :param address: address of data
        :type address: int
        :param length: length of data in bytes
        :type length: int
        :param width: width of data element in bytes
        :type width: int
        :param has_data: data present in output
        :type has_data: bool, optional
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
        self.dis: Dis = dis
        self.width: int = width
        self.address: int = address
        self._length: int = length
        self.has_data: bool = has_data

    @override
    def get_length(self) -> int:
        """Get length of classification.

        :return: length in bytes of classification
        :rtype: int
        """
        return self._length

    @override
    def get_bytes(self) -> bytes:
        """Get bytes for classification.

        :return: data bytes
        :rtype: bytes
        """
        return self.dis.get_bytes(self.address, self._length)


class ByteCf(DataCf):
    """Byte Cf class."""

    def __init__(self, dis: Dis, address: int, length: int) -> None:
        """Initialise ByteCf.

        :param dis: parent disassembler
        :type dis: Dis
        :param address: address of data
        :type address: int
        :param length: length of data in bytes
        :type length: int
        """
        super().__init__(dis, address, length, width=1)


class WordCf(DataCf):
    """Word Cf class."""

    def __init__(self, dis: Dis, address: int, length: int) -> None:
        """Initialise WordCf.

        :param dis: parent disassembler
        :type dis: Dis
        :param address: address of data
        :type address: int
        :param length: length of data in bytes
        :type length: int
        """
        super().__init__(dis, address, length, width=2)


class DWordCf(DataCf):
    """DWord Cf class."""

    def __init__(self, dis: Dis, address: int, length: int) -> None:
        """Initialise DWordCf.

        :param dis: parent disassembler
        :type dis: Dis
        :param address: address of data
        :type address: int
        :param length: length of data in bytes
        :type length: int
        """
        super().__init__(dis, address, length, width=4)


class FloatCf(DataCf):
    """Float Cf class."""

    def __init__(self, dis: Dis, address: int, length: int) -> None:
        """Initialise FloatCf.

        :param dis: parent disassembler
        :type dis: Dis
        :param address: address of data
        :type address: int
        :param length: length of data in bytes
        :type length: int
        """
        super().__init__(dis, address, length, width=4)


class DoubleCf(DataCf):
    """Double Cf class."""

    def __init__(self, dis: Dis, address: int, length: int) -> None:
        """Initialise DoubleCf.

        :param dis: parent disassembler
        :type dis: Dis
        :param address: address of data
        :type address: int
        :param length: length of data in bytes
        :type length: int
        """
        super().__init__(dis, address, length, width=8)


class StringCf(CfABC):
    """String Cf class."""

    def __init__(self, dis: Dis, address: int, length: int) -> None:
        """Initialise StringCf.

        :param dis: parent disassembler
        :type dis: Dis
        :param address: address of string
        :type address: int
        :param length: length of string in bytes
        :type length: int
        """
        self.dis: Dis = dis
        self.address: int = address
        self._length: int = length

    @override
    def get_length(self) -> int:
        """Get length of classification.

        :return: length in bytes of classification
        :rtype: int
        """
        return self._length

    @override
    def get_bytes(self) -> bytes:
        """Get bytes for classification.

        :return: data bytes
        :rtype: bytes
        """
        return self.dis.get_bytes(self.address, self._length)


class ByteUninitCf(DataCf):
    """Byte Uninit Cf class."""

    def __init__(self, dis: Dis, address: int, length: int) -> None:
        """Initialise ByteUninitCf.

        :param dis: parent disassembler
        :type dis: Dis
        :param address: address of uninited data
        :type address: int
        :param length: length of uninited data in bytes
        :type length: int
        """
        super().__init__(dis, address, length, width=1, has_data=False)


class WordUninitCf(DataCf):
    """Word Uninit Cf class."""

    def __init__(self, dis: Dis, address: int, length: int) -> None:
        """Initialise WordUninitCf.

        :param dis: parent disassembler
        :type dis: Dis
        :param address: address of uninited data
        :type address: int
        :param length: length of uninited data in bytes
        :type length: int
        """
        super().__init__(dis, address, length, width=2, has_data=False)


class DWordUninitCf(DataCf):
    """DWord Uninit Cf class."""

    def __init__(self, dis: Dis, address: int, length: int) -> None:
        """Initialise DWordUninitCf.

        :param dis: parent disassembler
        :type dis: Dis
        :param address: address of uninited data
        :type address: int
        :param length: length of uninited data in bytes
        :type length: int
        """
        super().__init__(dis, address, length, width=4, has_data=False)
