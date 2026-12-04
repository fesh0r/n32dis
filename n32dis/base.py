"""Disassembler base classes."""

import enum
from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, Protocol, override

from n32dis.util import Sentinel, cn

if TYPE_CHECKING:
    from pathlib import Path

    from n32dis.config import Config

    type CfType = CfABC | InsideCf | None


class DisError(Exception):
    """General exception."""


class LoaderError(Exception):
    """Loader error exception."""


class InsideCf(Sentinel):
    """Sentinel for flagging we are inside a Cf."""


class CfABC(ABC):
    """Cf abstract base class."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self.length})"

    @property
    @abstractmethod
    def length(self) -> int:
        """Get length of classification.

        :return: length in bytes of classification
        :rtype: int
        """
        ...

    @property
    def is_code(self) -> bool:
        """Is this classification code.

        :return: is this code
        :rtype: bool
        """
        return False

    @abstractmethod
    def set_address(self, address: int) -> None:
        """Set address of classification.

        :param address: address of classification
        :type address: int
        """
        ...

    @abstractmethod
    def update_references(self, d: DisRefABC) -> None:
        """Update references for classification.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        ...

    @abstractmethod
    def finalise(self, d: DisRefABC) -> None:
        """Finalise target and label.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        ...

    @abstractmethod
    def emit(self, d: AsmABC) -> list[str]:
        """Get string lines for classification.

        :param d: assembler instance
        :type d: AsmABC
        :return: list of lines of classification
        :rtype: list[str]
        """
        ...


class OpcodeABC(CfABC, ABC):
    """Opcode abstract base class."""

    @abstractmethod
    def next_pc(self, d: DisRefABC) -> list[int | None]:
        """Get list of possible next pc addresses.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: list of next pc addresses
        :rtype: list[int|None]
        """
        ...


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

    @property
    @abstractmethod
    def target(self) -> int | None:
        """Get target address of reloc.

        :return: address of reloc
        :rtype: int|None
        """
        ...

    @property
    @abstractmethod
    def ref_type(self) -> RefType | None:
        """Get reference type of reloc.

        :return: reference type
        :rtype: RefType|None
        """
        ...

    @abstractmethod
    def finalise(self, d: DisRefABC) -> None:
        """Finalise value for reloc.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        ...

    @abstractmethod
    def emit(self, d: AsmABC) -> str:
        """Emit string for reloc.

        :param d: assembler instance
        :type d: AsmABC
        :return: reloc string
        :rtype: str
        """
        ...


class RefType(enum.Enum):
    """Reference type enum."""

    DATA = enum.auto()
    JUMP = enum.auto()
    JSR = enum.auto()
    UNNAMED = enum.auto()


class DataDir(enum.Enum):
    """Data directive enum."""

    DATA = enum.auto()
    FLOAT = enum.auto()
    UNINIT = enum.auto()
    STRING = enum.auto()
    ALIGN = enum.auto()
    REPEAT = enum.auto()
    REPEATD = enum.auto()


class DisRefABC(ABC):
    """Disassembler reference interface class."""

    @property
    @abstractmethod
    def config(self) -> Config:
        """Get disassembler config.

        :return: config instance
        :rtype: Config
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
        """Check if address is valid for processor.

        :param address: address to check
        :type address: int
        :return: address is valid
        :rtype: bool
        """
        ...

    @abstractmethod
    def data_valid(self, address: int) -> bool:
        """Check if address is valid for data.

        :param address: address to check
        :type address: int
        :return: address is valid
        :rtype: bool
        """
        ...

    @abstractmethod
    def label_valid(self, address: int) -> bool:
        """Check if address is valid for label.

        :param address: address to check
        :type address: int
        :return: address is valid
        :rtype: bool
        """
        ...

    @abstractmethod
    def add_label_region(self, address: int, count: int, *, force: bool = False) -> None:
        """Add valid label region.

        :param address: start address
        :type address: int
        :param count: length of region
        :type count: int
        :param force: ignore address space limit
        :type force: bool, optional
        """
        ...

    @abstractmethod
    def add_data(
        self,
        address: int,
        *,
        data: bytes | None = None,
        file_path: Path | str | None = None,
        has_code: bool = True,
        data_type: bytes | None = None,
    ) -> tuple[int, int]:
        """Add a data file to memory.

        Either data or file_path should be provided, not both.

        :param address: load offset of data
        :type address: int
        :param data: bytes to use as data
        :type data: bytes, optional
        :param file_path: filename to read data from
        :type file_path: Path|str, optional
        :param has_code: data file contains code
        :type has_code: bool, optional
        :param data_type: bytes array of memory type
        :type data_type: bytes, optional
        :return: tuple of address range loaded
        :rtype: tuple[int,int]
        """
        ...

    @abstractmethod
    def add_uninit_data(self, address: int, count: int) -> tuple[int, int]:
        """Add uninit data range to memory.

        Will zero existing data in range, and set to UNINIT.

        :param address: load offset of data
        :type address: int
        :param count: size of uninit data
        :return: tuple of address range loaded
        :rtype: tuple[int,int]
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
    def is_all_init(self, address: int, count: int) -> bool:
        """Check if all addresses in range are init or uninit.

        Will raise CfError if mixed.
        :param address: start address
        :type address: int
        :param count: count of addresses to check
        :type count: int, optional
        :return: range of addresses all are init
        :rtype: bool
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
    def get_cf(self, address: int) -> CfType:
        """Get classification of given address.

        :param address: address of classification
        :type address: int
        :return: classification
        :rtype: CfType
        """
        ...

    @abstractmethod
    def add_entry(self, address: int) -> None:
        """Add entry point.

        :param address: entry address
        :type address: int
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
    def add_fmt(self, a: int, f: Fmt, o: int | None = None) -> None:
        """Add data format hint.

        :param a: address
        :type a: int
        :param f: formatter
        :type f: Fmt
        :param o: operand index
        :type o: int, optional
        """
        ...

    @abstractmethod
    def sub_callback(self, sub: str | int | None, address: int) -> int | None:
        """Call callback for given subroutine name if present.

        :param sub: subroutine name or address
        :type sub: str|int|None
        :param address: current pc
        :type address: int
        :return: next address
        :rtype: int|None
        """
        ...

    @abstractmethod
    def add_sub_callback(self, sub: str | int, func: SubCB) -> None:
        """Add a subroutine callback.

        :param sub: subroutine name or address
        :type sub: str|int
        :param func: callback function
        :type func: SubCB
        """
        ...

    @abstractmethod
    def add_name(self, name: str) -> None:
        """Add a used name.

        :param name: name to add
        :type name: str
        """
        ...

    @abstractmethod
    def add_label(self, address: int, name: str, *, auto: bool = False) -> None:
        """Add label name to address.

        :param address: label address
        :type address: int
        :param name: label name
        :type name: str
        :param auto: label is auto-generated
        :type auto: bool, optional
        """
        ...

    @abstractmethod
    def add_reference(self, address: int, ref_type: RefType, ref_address: int | None = None) -> None:
        """Add reference to address.

        :param address: reference address
        :type address: int
        :param ref_type: reference type
        :type ref_type: RefType
        :param ref_address: source address
        :type ref_address: int, optional
        """
        ...

    @abstractmethod
    def add_offset_label(self, address: int, base: int, name: str | None = None, *, auto: bool = False) -> None:
        """Add offset label to address.

        :param address: label address
        :type address: int
        :param base: base address
        :type base: int
        :param name: label name
        :type name: str, optional
        :param auto: label is auto-generated
        :type auto: bool, optional
        """
        ...

    @abstractmethod
    def generate_label(self, address: int, ref_type: RefType) -> str | None:
        """Generate name for label.

        :param address: address for label
        :type address: int
        :param ref_type: type of label
        :type ref_type: RefType
        :return: label name
        :rtype: str|None
        """
        ...

    @abstractmethod
    def has_label(self, address: int) -> bool:
        """Check if label exists for address.

        :param address: label address
        :type address: int
        :return: label exists
        :rtype: bool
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
    def add_constant(self, constant: ConstantABC) -> None:
        """Add existing constant.

        :param constant: constant instance to add
        :type constant: ConstantABC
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
    M6502 = enum.auto()


class MemTypeFlag(enum.IntFlag, boundary=enum.STRICT):
    """Bitfield of memory classifications."""

    INIT = enum.auto()
    CODE = enum.auto()
    RELOC = enum.auto()
    SKIP = enum.auto()


class LoaderABC(ABC):
    """Loader abstract base class."""

    @property
    @abstractmethod
    def processors(self) -> list[ProcessorType]:
        """Get supported processors for data.

        :return: list of processors
        :rtype: list[ProcessorType]
        """
        ...

    @property
    def mem(self) -> MemorySpaceABC | None:
        """Get memory space for data.

        :return: memory space instance if used
        :rtype: MemorySpaceABC|None
        """
        return None

    def update_references(self, d: DisRefABC) -> None:
        """Update references.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        _ = d

    def finalise(self, d: DisRefABC) -> None:
        """Finalise loader.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        _ = d

    def generate_label(self, address: int, ref_type: RefType) -> str | None:
        """Generate name for label.

        :param address: address for label
        :type address: int
        :param ref_type: type of label
        :type ref_type: RefType
        :return: label name
        :rtype: str|None
        """
        _ = address
        _ = ref_type
        return None

    def header_lines(self, d: AsmABC) -> list[str]:
        """Get header lines.

        :param d: assembler instance
        :type d: AsmABC
        :return: list of header lines
        :rtype: list[str]
        """
        _ = d
        return []

    def footer_lines(self, d: AsmABC) -> list[str]:
        """Get footer lines.

        :param d: assembler instance
        :type d: AsmABC
        :return list of footer lines
        :rtype: list[str]
        """
        _ = d
        return []

    def pre_lines(self, address: int, d: AsmABC) -> list[str]:
        """Get before label lines for given address.

        :param address: address
        :type address: int
        :param d: assembler instance
        :type d: AsmABC
        :return: list of before label lines
        :rtype: list[str]
        """
        _ = address
        _ = d
        return []

    def mid_lines(self, address: int, d: AsmABC) -> list[str]:
        """Get after label lines for given address.

        :param address: address
        :type address: int
        :param d: assembler instance
        :type d: AsmABC
        :return: list of after label lines
        :rtype: list[str]
        """
        _ = address
        _ = d
        return []

    def post_lines(self, address: int, d: AsmABC) -> list[str]:
        """Get postfix lines for given address.

        :param address: address
        :type address: int
        :param d: assembler instance
        :type d: AsmABC
        :return: list of postfix lines
        :rtype: list[str]
        """
        _ = address
        _ = d
        return []


class ConstantABC(ABC):
    """Constant abstract base class."""

    @property
    @abstractmethod
    def label(self) -> str:
        """Get label for Constant.

        :return: label
        :rtype: str
        """
        ...

    @abstractmethod
    def emit(self, d: AsmABC) -> str:
        """Emit string for constant.

        :param d: assembler instance
        :type d: AsmABC
        :return: constant line
        :rtype: str
        """
        ...


class MemorySpaceABC(ABC):
    """Memory space abstract base class."""

    @property
    @abstractmethod
    def address_bits(self) -> int:
        """Get size of address space in bits.

        :return: address space bits
        :rtype: int
        """
        ...

    @property
    @abstractmethod
    def address_space(self) -> int:
        """Get full address space for memory space.

        :return: address space
        :rtype: int
        """
        ...

    @abstractmethod
    def set_read_only(self) -> None:
        """Set read-only flag for memory space, disallowing further add_data calls."""
        ...

    @abstractmethod
    def mask_address(self, address: int) -> int:
        """Mask address to address space size.

        :param address: address
        :type address: int
        :return: masked address
        :rtype: int
        """
        ...

    @abstractmethod
    def address_valid(self, address: int, *, force: bool = False) -> bool:
        """Check if address is valid for memory space.

        :param address: address to check
        :type address: int
        :param force: ignore address space limit
        :type force: bool, optional
        :return: address is valid
        :rtype: bool
        """
        ...

    @abstractmethod
    def data_valid(self, address: int) -> bool:
        """Check if address is valid for data.

        :param address: address to check
        :type address: int
        :return: address is valid
        :rtype: bool
        """
        ...

    @abstractmethod
    def label_valid(self, address: int) -> bool:
        """Check if address is valid for label.

        :param address: address to check
        :type address: int
        :return: address is valid
        :rtype: bool
        """
        ...

    @abstractmethod
    def check_address_valid(self, address: int, *, force: bool = False) -> None:
        """Throw MemError if address is invalid.

        :param address: start address
        :type address: int
        :param force: ignore address space limit
        :type force: bool, optional
        """
        ...

    @abstractmethod
    def check_data_valid(self, address: int) -> None:
        """Throw MemError if address is invalid for data.

        :param address: start address
        :type address: int
        """
        ...

    @abstractmethod
    def check_range_valid(self, address: int, count: int, *, force: bool = False) -> int:
        """Throw MemError if address range is invalid.

        :param address: start address
        :type address: int
        :param count: length of range
        :type count: int
        :param force: ignore address space limit
        :type force: bool, optional
        :return: end address of range
        :rtype: int
        """
        ...

    @abstractmethod
    def check_data_range_valid(self, address: int, count: int) -> int:
        """Throw MemError if address range is invalid for data.

        :param address: start address
        :type address: int
        :param count: length of range
        :type count:
        :return: end address of range
        :rtype: int
        """
        ...

    @abstractmethod
    def get_regions(self) -> list[tuple[int, int]]:
        """Get non-overlapping list of regions to disassemble.

        :return: list of regions
        :rtype: list[tuple[int,int]]
        """
        ...

    @abstractmethod
    def add_label_region(self, address: int, count: int, *, force: bool = False) -> None:
        """Add valid label region.

        :param address: start address
        :type address: int
        :param count: length of region
        :type count: int
        :param force: ignore address space limit
        :type force: bool, optional
        """
        ...

    @abstractmethod
    def add_data(
        self,
        address: int,
        *,
        data: bytes | None = None,
        file_path: Path | str | None = None,
        has_code: bool = True,
        data_type: bytes | None = None,
    ) -> tuple[int, int]:
        """Add a data file to memory.

        Either data or file_path should be provided, not both.

        :param address: load offset of data
        :type address: int
        :param data: bytes to use as data
        :type data: bytes, optional
        :param file_path: filename to read data from
        :type file_path: Path|str, optional
        :param has_code: data file contains code
        :type has_code: bool, optional
        :param data_type: bytes array of memory type
        :type data_type: bytes, optional
        :return: tuple of address range loaded
        :rtype: tuple[int,int]
        """
        ...

    @abstractmethod
    def add_uninit_data(self, address: int, count: int) -> tuple[int, int]:
        """Add uninit data range to memory.

        Will zero existing data in range, and set to UNINIT.

        :param address: load offset of data
        :type address: int
        :param count: size of uninit data
        :return: tuple of address range loaded
        :rtype: tuple[int,int]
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


class CpuABC(ABC):
    """CPU abstract base class."""

    @property
    @abstractmethod
    def address_bits(self) -> int:
        """Get size of CPU address space in bits.

        :return: address space bits
        :rtype: int
        """
        ...

    @abstractmethod
    def disassemble_single(self, address: int) -> OpcodeABC:
        """Disassemble single instruction at given address.

        :param address: address to disassemble
        :type address: int
        """
        ...


class AsmABC(ABC):
    """Assembler abstract base class."""

    @property
    @abstractmethod
    def processors(self) -> list[ProcessorType]:
        """Get supported processors for assembler.

        :return: list of processors
        :rtype: list[ProcessorType]
        """
        ...

    @abstractmethod
    def set(self, *, mem: MemorySpaceABC, config: Config, fmt: FmtStoreABC) -> None:
        """Set class instances.

        :param mem: Memory space instance
        :type mem: MemorySpaceABC
        :param config: Disassembler config instance
        :type config: Config
        :param fmt: Format store instance
        :type fmt: FmtStoreABC
        """
        ...

    @property
    @abstractmethod
    def config(self) -> Config:
        """Get disassembler config.

        :return: config instance
        :rtype: Config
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

    @property
    @abstractmethod
    def default_fmt(self) -> Fmt:
        """Get default data formatter.

        :return: formatter
        :rtype: Fmt
        """
        ...

    @abstractmethod
    def get_fmt(self, a: int, o: int | None = None, *, default: Fmt | None = None) -> Fmt:
        """Get formatter for address and operand.

        Falls back to address without operand.

        :param a:address
        :type a: int
        :param o: operand index
        :type o: int, optional
        :param default: default formatter
        :type default: Fmt, optional
        :return: formatter
        :rtype: Fmt
        """
        ...

    @abstractmethod
    def hex2(self, value: int) -> str:
        """Format two digit hex value.

        :param value: value
        :type: value: int
        :return: formatted value
        :rtype: str
        """
        ...

    @abstractmethod
    def hex4(self, value: int) -> str:
        """Format four digit hex value.

        :param value: value
        :type: value: int
        :return: formatted value
        :rtype: str
        """
        ...

    @abstractmethod
    def hex8(self, value: int) -> str:
        """Format eight digit hex value.

        :param value: value
        :type: value: int
        :return: formatted value
        :rtype: str
        """
        ...

    @abstractmethod
    def hex(self, value: int) -> str:
        """Format hex value.

        :param value: value
        :type: value: int
        :return: formatted value
        :rtype: str
        """
        ...

    @abstractmethod
    def get_data_directive(self, data_type: DataDir, width: int = 1) -> str | None:
        """Get the assembler directive for given data type and size.

        :param data_type: data type
        :type data_type: DataDir
        :param width: data width in bytes
        :type width: int, optional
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
    def format_label(self, name: str) -> str:
        """Format inline label.

        :param name: label name
        :type name: str
        :return: label string
        :rtype: str
        """
        ...

    @abstractmethod
    def format_char(self, b: bytes, *, quote: str = "'") -> str:
        """Format char literal for assembler.

        :param b: string
        :type b: bytes
        :param quote: quote character
        :type quote: str
        :return: formatted char literal
        :rtype: str
        """
        ...

    @abstractmethod
    def format_string(self, b: bytes, *, is_pstring: bool = False, skip_cstring: bool = False, quote: str = "'") -> str:
        """Format string for assembler.

        :param b: string
        :type b: bytes
        :param is_pstring: is this a pstring
        :type is_pstring: bool, optional
        :param skip_cstring: don't detect cstring
        :type skip_cstring: bool, optional
        :param quote: quote character
        :type quote: str
        :return: formatted string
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
    def format_header(self, line: str, d: object | None = None) -> str:
        """Format output heading line.

        :param line: output
        :type line: str
        :param d: object for line
        :type d: object, optional
        :return: line
        :rtype: str
        """
        ...

    @abstractmethod
    def emit_constant(self, name: str, value: str, *, directive: str | None = None) -> str:
        """Emit constant.

        :param name: constant name
        :type name: str
        :param value: constant value
        :type value: str
        :param directive: directive for constant
        :type directive: str, optional
        :return: constant string
        :rtype: str
        """
        ...

    @abstractmethod
    def emit_explicit_label(self, name: str, value: int | str) -> str:
        """Emit explicit label.

        :param name: explicit label name
        :type name: str
        :param value: explicit label value
        :type value: int|str
        :return: explicit label string
        :rtype: str
        """
        ...


class FmtStoreABC(ABC):
    """Formatter store abstract base class."""

    @abstractmethod
    def add_fmt(self, a: int, f: Fmt, o: int | None = None) -> None:
        """Add data format hint.

        :param a: address
        :type a: int
        :param f: formatter
        :type f: Fmt
        :param o: operand index
        :type o: int, optional
        """
        ...

    @abstractmethod
    def get_fmt(self, a: int, o: int | None = None, *, default: Fmt) -> Fmt:
        """Get formatter for address and operand.

        Falls back to address without operand.

        :param a:address
        :type a: int
        :param o: operand index
        :type o: int, optional
        :param default: default formatter
        :type default: Fmt
        :return: formatter
        :rtype: Fmt
        """
        ...


class Fmt(Protocol):
    """Data formatter protocol."""

    def __call__(self, b: bytes, d: AsmABC, *, padded: bool = False) -> str:
        """Format data.

        :param b: value bytes
        :type b: bytes
        :param d: assembler instance
        :type d: AsmABC
        :param padded: pad output
        :type padded: bool, optional
        :return: formatted data
        :rtype: str
        """
        ...
