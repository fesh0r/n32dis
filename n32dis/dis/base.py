"""Disassembler base classes."""

import enum
from abc import ABC, abstractmethod
from typing import Protocol, override

from n32dis.util import cn


class DisError(Exception):
    """General exception."""


class DisDataError(Exception):
    """DisData error exception."""


class CfABC(ABC):
    """Cf abstract base class."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self.length})"

    @property
    def is_code(self) -> bool:
        """Is this classification code.

        :return: is this code
        :rtype: bool
        """
        return False

    @property
    @abstractmethod
    def length(self) -> int:
        """Get length of classification.

        :return: length in bytes of classification
        :rtype: int
        """
        ...

    @abstractmethod
    def emit(self, address: int, d: "DisRefABC") -> list[str]:
        """Get string lines for classification.

        :param address: address
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: list of lines of classification
        :rtype: list[str]
        """
        ...

    def update_references(self, address: int, d: "DisRefABC") -> None:
        """Update references for classification.

        :param address: address of classification
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        """
        _ = address
        _ = d


class RelocABC(ABC):
    """Reloc abstract base class."""

    @override
    def __repr__(self) -> str:
        return "RelocABC()"

    @override
    def __str__(self) -> str:
        return "RelocABC"

    @property
    @abstractmethod
    def width(self) -> int:
        """Get Reloc width in bytes.

        :return: reloc width
        :rtype: int
        """
        ...

    @abstractmethod
    def get_address(self) -> int | None:
        """Get target address of reloc.

        :return: address of reloc
        :rtype: int|None
        """
        ...

    @abstractmethod
    def emit(self, address: int, d: "DisRefABC") -> str:
        """Emit string for reloc.

        :param address: address
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: reloc string
        :rtype: str
        """
        ...

    def update_references(self, address: int, d: "DisRefABC") -> None:
        """Update references for reloc.

        :param address: address of classification
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        """
        _ = address
        _ = d


class DisRefABC(ABC):
    """Disasembler reference interface class."""

    @abstractmethod
    def get_data_directive(self, data_type: str, width: int) -> str | None:
        """Get the assembler directive for given data type and size.

        :param data_type: data type
        :type data_type: str
        :param width: data width in bytes
        :type width: int
        :return: assembler directive
        :rtype: str|None
        """
        ...

    @abstractmethod
    def get_align_string(self, width: int) -> str:
        """Convert alignment to string.

        :param width: alignment width
        :type width: int
        :return: alignment string
        :rtype: str
        """
        ...

    @abstractmethod
    def format_string(self, b: bytes, *, is_pstring: bool = False) -> str:
        """Format string for assembler.

        :param b: string
        :type b: bytes
        :param is_pstring: is this a pstring
        :type is_pstring: bool, optional
        return: formatted string
        :rtype: str
        """
        ...

    @abstractmethod
    def format_line(self, address: int, line: str, b: bytes, cf: CfABC | None = None) -> list[str]:
        """Format output line including hexdump if required.

        :param address: address
        :type address: int
        :param line: output
        :type line: str
        :param b: line bytes
        :type b: bytes
        :param cf: classification for line
        :type cf: CfABC, optional
        :return: list of lines
        :rtype: list[str]
        """
        ...

    @abstractmethod
    def add_note(self, address: int, note: str) -> None:
        """Add note to address.

        :param address: address
        :type address: int
        :param note: note
        :type note: str
        """
        ...

    @abstractmethod
    def address_valid(self, address: int) -> bool:
        """Check if address is valid.

        :param address: address to check
        :type address: int
        :return: address is valid
        :rtype: bool
        """
        ...

    @abstractmethod
    def get_byte(self, address: int) -> int:
        """Get single byte at given address.

        :param address: data address
        :type address: int
        :return: data for opcode
        :rtype: int
        """
        ...

    @abstractmethod
    def get_bytes(self, address: int, count: int) -> bytes:
        """Get bytes at given address.

        :param address: data address
        :type address: int
        :param count: count of bytes
        :type count: int
        :return: data at address
        :rtype: bytes
        """
        ...

    @abstractmethod
    def add_cf(self, address: int, c: CfABC) -> None:
        """Add classification to given address.

        :param address: address of classification
        :type address: int
        :param c: classification
        :type c: CfABC
        """
        ...

    @abstractmethod
    def get_cf(self, address: int) -> CfABC | int | None:
        """Get classification of given address.

        :param address: address of classification
        :type address: int
        :return: classification
        :type: CfABC|int|None
        """
        ...

    @abstractmethod
    def add_entry(self, address: int, name: str | None = None) -> None:
        """Add entry point.

        :param address: entry address
        :type address: int
        :param name: entry name
        :type name: str, optional
        """
        ...

    @abstractmethod
    def add_nonentry(self, address: int) -> None:
        """Add nonentry point.

        :param address: nonentry address
        :type address: int
        """
        ...

    @abstractmethod
    def make_byte(self, address: int, count: int = 1, name: str | None = None) -> int:
        """Make a byte classification.

        :param address: address
        :type address: int
        :param count: count
        :type count: int, optional
        :param name: label name
        :type name: str, optional
        :return: length of classification
        :rtype: int
        """
        ...

    @abstractmethod
    def make_word(self, address: int, count: int = 1, name: str | None = None) -> int:
        """Make a word classification.

        :param address: address
        :type address: int
        :param count: count
        :type count: int, optional
        :param name: label name
        :type name: str, optional
        :return: length of classification
        :rtype: int
        """
        ...

    @abstractmethod
    def make_dword(self, address: int, count: int = 1, name: str | None = None) -> int:
        """Make a dword classification.

        :param address: address
        :type address: int
        :param count: count
        :type count: int, optional
        :param name: label name
        :type name: str, optional
        :return: length of classification
        :rtype: int
        """
        ...

    @abstractmethod
    def make_float(self, address: int, count: int = 1, name: str | None = None) -> int:
        """Make a float classification.

        :param address: address
        :type address: int
        :param count: count
        :type count: int, optional
        :param name: label name
        :type name: str, optional
        :return: length of classification
        :rtype: int
        """
        ...

    @abstractmethod
    def make_double(self, address: int, count: int = 1, name: str | None = None) -> int:
        """Make a double classification.

        :param address: address
        :type address: int
        :param count: count
        :type count: int, optional
        :param name: label name
        :type name: str, optional
        :return: length of classification
        :rtype: int
        """
        ...

    @abstractmethod
    def make_string(self, address: int, length: int, name: str | None = None) -> int:
        """Make a string classification.

        :param address: address
        :type address: int
        :param length: length
        :type length: int
        :param name: label name
        :type name: str, optional
        :return: length of classification
        :rtype: int
        """
        ...

    @abstractmethod
    def make_pstring(self, address: int, name: str | None = None) -> int:
        """Make a pascal string classification.

        :param address: address
        :type address: int
        :param name: label name
        :type name: str, optional
        :return: length of classification
        :rtype: int
        """
        ...

    @abstractmethod
    def make_cstring(self, address: int, name: str | None = None) -> int:
        """Make a c string classification.

        :param address: address
        :type address: int
        :param name: label name
        :type name: str, optional
        :return: length of classification
        :rtype: int
        """
        ...

    @abstractmethod
    def make_align(self, address: int, width: int = 4, name: str | None = None) -> int:
        """Make an alignment classification.

        :param address: address
        :type address: int
        :param width: alignment width
        :type width: int, optional
        :param name: label name
        :type name: str, optional
        :return: length of classification
        :rtype: int
        """
        ...

    @abstractmethod
    def make_reloc(self, address: int, reloc: RelocABC) -> int:
        """Make a DwordReloc classification.

        :param address: address
        :type address: int
        :param reloc: relocation instance
        :type reloc: RelocABC
        :return: length of classification
        :rtype: int
        """
        ...

    @abstractmethod
    def sub_callback(self, name: str | None, address: int) -> int | None:
        """Call callback for given subroutine name if present.

        :param name: subroutine name
        :type name: str|None
        :param address: current pc
        :type address: int
        :return: next address
        :rtype: int|None
        """
        ...

    @abstractmethod
    def get_label(self, address: int) -> str | None:
        """Get first label for address.

        :param address: label address
        :type address: int
        :return: first label at address
        :rtype: str|None
        """
        ...

    @abstractmethod
    def make_label(self, address: int, *, name: str | None = None, code_label: bool = False) -> str:
        """Get or create label for address.

        :param address: label address
        :type address: int
        :param name: label name or None to generate name
        :type name: str, optional
        :param code_label: is this a code label
        :type code_label: bool, optional
        :return: new label
        :rtype: str
        """
        ...

    @abstractmethod
    def make_constant(self, value: int, *, name: str | None = None) -> str:
        """Make a constant with given value.

        :param value: constant value
        :type value: int
        :param name: constant name or None to generate name
        :type name: str, optional
        :return: new constant
        :rtype: str
        """
        ...


class SubCB(Protocol):
    """Subroutine callback protocol."""

    def __call__(self, address: int, d: DisRefABC) -> int | None:
        """Subroutine callback.

        :param address: current pc
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: next pc
        :rtype: int|None
        """
        ...


class ProcessorType(enum.Enum):
    """Processor type enum."""

    UNKNOWN = enum.auto()
    N32 = enum.auto()


class MemTypeFlag(enum.IntFlag, boundary=enum.STRICT):
    """Bitfield of memory classifications."""

    INIT = enum.auto()
    CODE = enum.auto()
    RELOC = enum.auto()
    ALIGN = enum.auto()


class DisDataABC(ABC):
    """DisData abstract base class."""

    @property
    @abstractmethod
    def processor(self) -> ProcessorType:
        """Get processor type for data.

        :return: processor
        :rtype: ProcessorType
        """
        ...

    @property
    @abstractmethod
    def base(self) -> int:
        """Get base address of data.

        :return: base address
        :rtype: int
        """
        ...

    @property
    @abstractmethod
    def length(self) -> int:
        """Get length of data.

        :return: data length
        :rtype: int
        """
        ...

    @abstractmethod
    def update_references(self, d: DisRefABC) -> None:
        """Update references.

        :param d: disaseembler instance
        :type d: DisRefABC
        """
        ...

    @abstractmethod
    def label_name(self, address: int, *, code_label: bool = False) -> str:
        """Generate label name for address.

        :param address: label address
        :type address: int
        :param code_label: is this a code label
        :type code_label: bool, optional
        :return: label name
        :rtype: str
        """
        ...

    @abstractmethod
    def make_constant(self, value: int, *, name: str | None = None) -> str:
        """Make a constant with given value.

        :param value: constant value
        :type value: int
        :param name: constant name or None to generate name
        :type name: str, optional
        :return: new constant
        :rtype: str
        """
        ...

    @abstractmethod
    def data_offset(self, address: int) -> int:
        """Return offset of address in data.

        :param address: absolute address
        :type address: int
        :return: data offset
        :rtype: int
        """
        ...

    @abstractmethod
    def address_valid(self, address: int) -> bool:
        """Check if address is valid.

        :param address: address to check
        :type address: int
        :return: address is valid
        :rtype: bool
        """
        ...

    @abstractmethod
    def get_byte(self, address: int) -> int:
        """Get single byte of data.

        :param address: address to read
        :type address: int
        :return: data at address
        :rtype: int
        """
        ...

    @abstractmethod
    def get_bytes(self, address: int, count: int) -> bytes:
        """Get range of bytes of data.

        :param address: address to start read
        :type address: int
        :param count: count of bytes to read
        :type count: int
        :return: data at address
        :rtype: bytes
        """
        ...

    @abstractmethod
    def get_memtype(self, address: int) -> MemTypeFlag:
        """Get memory type for address.

        :param address: address
        :type address: int
        :return: memory type
        :rtype: MemTypeFlag
        """
        ...

    @abstractmethod
    def header_lines(self, *, debug: bool = False) -> list[str]:
        """Get header lines.

        :param debug: include debug info
        :type debug: bool, optional
        :return: list of header lines
        :rtype: list[str]
        """
        ...

    @abstractmethod
    def footer_lines(self, *, debug: bool = False) -> list[str]:
        """Get footer lines.

        :param debug: include debug info
        :type debug: bool, optional
        :return list of footer lines
        :rtype: list[str]
        """
        ...

    @abstractmethod
    def pre_lines(self, address: int, *, debug: bool = False) -> list[str]:
        """Get before label lines for given address.

        :param address: address
        :type address: int
        :param debug: include debug info
        :type debug: bool, optional
        :return: list of before label lines
        :rtype: list[str]
        """
        ...

    @abstractmethod
    def mid_lines(self, address: int, *, debug: bool = False) -> list[str]:
        """Get after label lines for given address.

        :param address: address
        :type address: int
        :param debug: include debug info
        :type debug: bool, optional
        :return: list of after label lines
        :rtype: list[str]
        """
        ...

    @abstractmethod
    def post_lines(self, address: int, *, debug: bool = False) -> list[str]:
        """Get postfix lines for given address.

        :param address: address
        :type address: int
        :param debug: include debug info
        :type debug: bool, optional
        :return: list of postfix lines
        :rtype: list[str]
        """
        ...
