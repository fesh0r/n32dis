"""Disassembler base classes."""

import enum
from abc import ABC, abstractmethod
from collections import defaultdict
from typing import Protocol, override

from n32dis.util import chunk_bytes, cn, emit, float_from_bytes, hexdump, is_printable, round_up

INSIDE_CF: int = 0


class SubCB(Protocol):
    """Subroutine callback protocol."""

    def __call__(self, address: int, d: "Dis") -> int | None:
        """Subroutine callback.

        :param address: current pc
        :type address: int
        :param d: disassembler instance
        :type d: Dis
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


class OperandType(enum.Enum):
    """Operand type enum."""

    OTHER = enum.auto()
    ADDRESS = enum.auto()
    DATA = enum.auto()


class DisError(Exception):
    """General exception."""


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


class CfError(DisError):
    """Classification exception."""


class MemError(DisError):
    """Invalid memory read exception."""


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
    def emit(self) -> str:
        """Emit string for reloc.

        :return: reloc string
        :rtype: str
        """
        ...


class DisDataError(Exception):
    """DisData error exception."""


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
    def get_existing_names(self) -> set[str]:
        """Get set of already defined names.

        :return: set of defined names
        :rtype: set[str]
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
    def get_relocs(self) -> dict[int, RelocABC]:
        """Get relocs.

        :return: dict of relocs
        :rtype: dict[int, RelocABC]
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
    def emit(self, address: int, d: "Dis") -> list[str]:
        """Get string lines for classification.

        :param address: address
        :type address: int
        :param d: disassembler instance
        :type d: Dis
        :return: list of lines of classification
        :rtype: list[str]
        """
        ...

    def update_references(self, address: int, d: "Dis") -> None:
        """Update references for classification.

        :param address: address of classification
        :type address: int
        :param d: disassembler instance
        :type d: Dis
        """
        _ = address
        _ = d


class Dis:
    """Disassembler base class."""

    def __init__(self, dc: DisDataABC) -> None:
        """Initialise Dis, providing memory dump.

        :param dc: instance of DisDataABC providing data
        :type dc: DisDataABC
        """
        self.dc: DisDataABC = dc
        """Data provider instance."""
        self.cf: list[CfABC | int | None] = [None] * dc.length
        """List of classifications."""
        self.pc: int = 0
        """Current program counter."""
        self.offset: int = 0
        """Current offset from program counter."""
        self.debug_dis: bool = False
        """Print disassembler debug output."""
        self.include_hexdump: bool = True
        """Include hexdump of data in output."""
        self.dump_cf: bool = True
        """Include dump of classifications in output."""
        self._traced: bool = False
        """If tracing been done yet."""
        self.labels: dict[int, list[str]] = defaultdict(list)
        """Dict of lists of labels, keyed by offset."""
        self._label_address: dict[str, int] = {}
        """Dict of label addresses keyed by name, used for exact duplicate check and label lookup."""
        self._all_names: set[str] = dc.get_existing_names()
        """Set of all names in use, used for duplicate detection."""
        self.entry_points: list[int] = dc.get_entry_points()
        """List of entry points."""
        self.traced_entry_points: set[int] = set()
        """Set of processed entry points."""
        self._sub_callbacks: dict[str, SubCB] = {}
        """Dict of callbacks for subroutines."""
        self.notes: dict[int, list[str]] = defaultdict(list)
        """Dict of notes per address."""
        self.allow_pstrings: bool = False
        """Allow pstrings."""
        self.fixups()

    def dis(self) -> str:
        """Do full disassembly.

        :return: disassembly
        :rtype: str
        """
        self.trace()
        if self.allow_pstrings:
            self.classify_pstrings()
        self.classify_strings()
        self.classify_uninit()
        self.classify_remaining()

        out: str = self.emit()
        return out

    def trace(self) -> None:
        """Trace code at each entry point."""
        msg: str
        if self._traced:
            msg = "Already traced"
            raise DisError(msg)
        while self.entry_points:
            address: int = self.entry_points.pop()
            if address not in self.traced_entry_points:
                self.traced_entry_points.add(address)
                try:
                    o: Opcode = self.disassemble_single(address)
                    self.add_cf(address, o)
                    new_entry_points: list[int | None] = o.next_pc(address, self)
                    next_pc: int | None = new_entry_points.pop(0)
                    for a in new_entry_points:
                        if a is not None:
                            self.add_entry(a)
                    if next_pc is not None:
                        self.entry_points.append(next_pc)
                except DisError as exc:
                    # stop on bad opcode or already classified
                    self.notes[address].append(f"{cn(exc)}: {exc}")
        self._traced = True

    def fixups(self) -> None:
        """Do fixups.

        Currently handles inter-area alignment, and relocations.
        """
        address: int = self.dc.base
        end_address: int = address + self.dc.length
        while address < end_address:
            c: int = 0
            ca: int = address + c
            while MemTypeFlag.ALIGN in self.dc.get_memtype(ca):
                c += 1
                ca = address + c
            if c:
                self.add_cf(address, SkipCf(c))
                address += c
            else:
                address += 1
        for address, reloc in self.dc.get_relocs().items():
            if reloc.width == 4:
                self.add_cf(address, DWordRelocCf(reloc))

    def classify_pstrings(self, *, allow_cstring: bool = True) -> None:
        """Classify pstrings.

        :param allow_cstring: check for cstring
        :type allow_cstring: bool, optional
        """
        address: int = self.dc.base
        end_address: int = address + self.dc.length
        while address < end_address:
            if not self._cf_check(address):
                # first byte already classified
                address += 1
                continue
            length: int = self.dc.get_byte(address)
            address += 1
            if length < 4 or not self._cf_check(address):
                # string too short, or first byte not accessible
                continue
            c: int = 0
            ca: int = address + c
            cb: int = self.dc.get_byte(ca)
            while c < length and self._cf_check(ca) and (is_printable(cb) or cb in {10, 13}):
                c += 1
                ca = address + c
                if not self._cf_check(ca):
                    # next byte not accessible
                    break
                cb = self.dc.get_byte(ca)
                if self.has_label(ca):
                    break
            if c == length - 1 and allow_cstring and cb == 0 and self._cf_check(ca) and not self.has_label(ca):
                # include final 0 byte
                c += 1
            if c == length:
                address -= 1
                address += self.make_pstring(address)

    def classify_strings(self, *, allow_cstring: bool = True) -> None:
        """Classify strings.

        :param allow_cstring: check for cstring
        :type allow_cstring: bool, optional
        """
        address: int = self.dc.base
        end_address: int = address + self.dc.length
        while address < end_address:
            c: int = 0
            ca: int = address + c
            cb: int = self.dc.get_byte(ca)
            while self._cf_check(ca) and (is_printable(cb) or cb in {10, 13}):
                c += 1
                ca = address + c
                if not self._cf_check(ca):
                    # next byte not accessible
                    break
                cb = self.dc.get_byte(ca)
                if self.has_label(ca):
                    break
            if c < 4:
                # string too short
                address += 1
                continue
            if allow_cstring and cb == 0 and self._cf_check(ca) and not self.has_label(ca):
                # cstring
                address += self.make_cstring(address)
            else:
                address += self.make_string(address, c)

    def classify_uninit(self, *, allow_multibyte: bool = False) -> None:
        """Classify uninited bytes.

        :param allow_multibyte: allow multibyte classifications
        :type allow_multibyte: bool, optional
        """
        address: int = self.dc.base
        end_address: int = address + self.dc.length
        while address < end_address:
            c: int = 0
            ca: int = address + c
            while self._cf_check(ca, is_init=False):
                c += 1
                ca = address + c
                if self.has_label(ca):
                    break
            if c:
                cf: CfABC
                if not allow_multibyte or self.is_code(address):
                    cf = ByteUninitCf(c)
                elif c % 4 == 0:
                    cf = DWordUninitCf(c)
                elif c % 2 == 0:
                    cf = WordUninitCf(c)
                else:
                    cf = ByteUninitCf(c)
                self.add_cf(address, cf)
                address += c
            else:
                address += 1

    def classify_remaining(self, *, allow_multibyte: bool = False) -> None:
        """Classify all remaining bytes.

        :param allow_multibyte: allow multibyte classifications
        :type allow_multibyte: bool, optional
        """
        address: int = self.dc.base
        end_address: int = address + self.dc.length
        while address < end_address:
            c: int = 0
            ca: int = address + c
            while self._cf_check(ca):
                c += 1
                ca = address + c
                if self.has_label(ca):
                    break
            if c:
                cf: CfABC
                if not allow_multibyte or self.is_code(address):
                    cf = ByteCf(c)
                elif c % 4 == 0:
                    cf = DWordCf(c)
                elif c % 2 == 0:
                    cf = WordCf(c)
                else:
                    cf = ByteCf(c)
                self.add_cf(address, cf)
                address += c
            else:
                address += 1

    def _cf_check(self, address: int, *, is_init: bool = True) -> bool:
        return self.dc.address_valid(address) and not self.has_cf(address) and self.is_init(address) == is_init

    def emit(self) -> str:
        """Emit disassembly for all bytes."""
        msg: str
        out: list[str] = []
        address: int = self.dc.base
        end_address: int = address + self.dc.length
        out.extend(self.dc.header_lines(debug=self.dump_cf))
        was_data: bool = False
        while address < end_address:
            c: CfABC | int | None = self.get_cf(address)
            if not isinstance(c, CfABC):
                msg = f"Unclassified address: 0x{address:04X}"
                raise DisError(msg)
            if c.is_code:
                if was_data:
                    out.append("")
                    was_data = False
            else:
                was_data = True
            out.extend(self.dc.pre_lines(address, debug=self.dump_cf))
            out.extend(self.get_all_labels(address))
            out.extend(self.dc.mid_lines(address, debug=self.dump_cf))
            out.extend(c.emit(address, self))
            out.extend(self.dc.post_lines(address, debug=self.dump_cf))
            if address in self.notes:
                out.extend(f"; 0x{address:04X} {n}" for n in self.notes[address])
            if c.length > 1:
                for a in range(address + 1, address + c.length):
                    if a in self.notes:
                        out.extend(f"; 0x{a:04X} {n}" for n in self.notes[a])
                    if self.dc.pre_lines(a, debug=self.dump_cf):
                        msg = f"Got pre_lines for interior address: 0x{a:04X}"
                        raise DisError(msg)
                    if self.dc.mid_lines(a, debug=self.dump_cf):
                        msg = f"Got mid_lines for interior address: 0x{a:04X}"
                        raise DisError(msg)
                    if self.dc.post_lines(a, debug=self.dump_cf):
                        msg = f"Got post_lines for interior address: 0x{a:04X}"
                        raise DisError(msg)
                    out.extend(f"; {x}=0x{a:04X}" for x in self.get_all_labels(a))
            address += c.length
        out.extend(self.dc.footer_lines(debug=self.dump_cf))
        out.append("")
        result: str = "\n".join(out)
        return result

    def get_notes(self) -> str:
        """Get string of all notes.

        :return: all notes
        :rtype: str
        """
        out: list[str] = []
        for a in sorted(self.notes.keys()):
            out.extend(f"; 0x{a:04X} {n}" for n in self.notes[a])
        result: str = "\n".join(out)
        return result

    def update_references(self, address: int) -> None:
        """Generate references for address.

        :param address: address
        :type address: int
        """
        c: CfABC | int | None = self.get_cf(address)
        if not isinstance(c, CfABC):
            return
        c.update_references(address, self)

    def get_data_directive(self, data_type: str, width: int) -> str | None:
        """Get the assembler directive for given data type and size.

        :param data_type: data type
        :type data_type: str
        :param width: data width in bytes
        :type width: int
        :return: assembler directive
        :rtype: str|None
        """
        _ = data_type
        _ = width
        return None

    def get_align_string(self, width: int) -> str:
        """Convert alignment to string.

        :param width: alignment width
        :type width: int
        :return: alignment string
        :rtype: str
        """
        return str(width)

    def format_string(self, b: bytes, *, is_pstring: bool = False) -> str:
        """Format string for assembler.

        :param b: string
        :type b: bytes
        :param is_pstring: is this a pstring
        :type is_pstring: bool, optional
        return: formatted string
        :rtype: str
        """
        quote: str = "'"
        out: list[str] = []
        in_string: bool = False
        cur_string: str = quote
        c: int
        for i, c in enumerate(b):
            if (is_pstring and i == 0) or not is_printable(c):
                if in_string:
                    in_string = False
                    cur_string += quote
                    out.append(cur_string)
                out.append(str(c))
            else:
                if not in_string:
                    in_string = True
                    cur_string = quote
                if chr(c) == quote:
                    cur_string += quote + quote
                else:
                    cur_string += chr(c)
        if in_string:
            cur_string += quote
            out.append(cur_string)
        return ", ".join(out)

    def disassemble_single(self, pc: int) -> "Opcode":
        """Disassemble single instuction at given address.

        :param pc: address to disassemble
        :type pc: int
        """
        _ = pc
        raise NotImplementedError

    def add_entry(self, address: int, name: str | None = None) -> None:
        """Add entry point.

        :param address: entry address
        :type address: int
        :param name: entry name
        :type name: str, optional
        """
        msg: str
        if not self.dc.address_valid(address):
            msg = f"Entry point outside data: 0x{address:04X}"
            raise MemError(msg)
        self.entry_points.append(address)
        _ = self.make_label(address, name=name, code_label=True)

    def add_nonentry(self, address: int) -> None:
        """Add nonentry point.

        :param address: nonentry address
        :type address: int
        """
        msg: str
        if not self.dc.address_valid(address):
            msg = f"Nonentry point outside data: 0x{address:04X}"
            raise MemError(msg)
        self.traced_entry_points.add(address)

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
        if name is not None:
            _ = self.make_label(address, name=name)
        length: int = count
        is_init: bool = self.is_all_init(address, length)
        if is_init:
            self.add_cf(address, ByteCf(length))
        else:
            self.add_cf(address, ByteUninitCf(length))
        return length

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
        if name is not None:
            _ = self.make_label(address, name=name)
        length: int = count * 2
        is_init: bool = self.is_all_init(address, length)
        if is_init:
            self.add_cf(address, WordCf(length))
        else:
            self.add_cf(address, WordUninitCf(length))
        return length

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
        if name is not None:
            _ = self.make_label(address, name=name)
        length: int = count * 4
        is_init: bool = self.is_all_init(address, length)
        if is_init:
            self.add_cf(address, DWordCf(length))
        else:
            self.add_cf(address, DWordUninitCf(length))
        return length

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
        if name is not None:
            _ = self.make_label(address, name=name)
        length: int = count * 4
        is_init: bool = self.is_all_init(address, length)
        if is_init:
            self.add_cf(address, FloatCf(length))
        else:
            self.add_cf(address, FloatUninitCf(length))
        return length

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
        if name is not None:
            _ = self.make_label(address, name=name)
        length: int = count * 8
        is_init: bool = self.is_all_init(address, length)
        if is_init:
            self.add_cf(address, DoubleCf(length))
        else:
            self.add_cf(address, DoubleUninitCf(length))
        return length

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
        msg: str
        if length < 1:
            msg = f"String empty: 0x{address:04X}"
            raise CfError(msg)
        if name is not None:
            _ = self.make_label(address, name=name)
        is_init: bool = self.is_all_init(address, length)
        if is_init:
            self.add_cf(address, StringCf(length))
        else:
            self.add_cf(address, ByteUninitCf(length))
        return length

    def make_pstring(self, address: int, name: str | None = None) -> int:
        """Make a pascal string classification.

        :param address: address
        :type address: int
        :param name: label name
        :type name: str, optional
        :return: length of classification
        :rtype: int
        """
        msg: str
        if not self.allow_pstrings:
            msg = "PString not allowed"
            raise CfError(msg)
        length: int = self.get_byte(address)
        if length < 1:
            msg = f"PString empty: 0x{address:04X}"
            raise CfError(msg)
        is_init: bool = self.is_all_init(address, length + 1)
        if not is_init:
            msg = f"PString has UNINIT: 0x{address:04X}:0x{address + length + 1:04X}"
            raise CfError(msg)
        if name is not None:
            _ = self.make_label(address, name=name)
        self.add_cf(address, PStringCf(length + 1))
        return length + 1

    def make_cstring(self, address: int, name: str | None = None) -> int:
        """Make a c string classification.

        :param address: address
        :type address: int
        :param name: label name
        :type name: str, optional
        :return: length of classification
        :rtype: int
        """
        msg: str
        length: int = 0
        while True:
            cur_char: int = self.get_byte(address + length)
            length += 1
            if cur_char == 0:
                break
        if length < 2:
            msg = f"CString empty: 0x{address:04X}"
            raise CfError(msg)
        is_init: bool = self.is_all_init(address, length)
        if not is_init:
            msg = f"CString has UNINIT: 0x{address:04X}:0x{address + length:04X}"
            raise CfError(msg)
        if name is not None:
            _ = self.make_label(address, name=name)
        self.add_cf(address, StringCf(length))
        return length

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
        msg: str
        if width < 2 or (width & (width - 1)) != 0:
            msg = f"Invalid align width: {width}"
            raise CfError(msg)
        length: int = round_up(address, width) - address
        if length == 0:
            msg = f"Align has no effect: {width}"
            raise CfError(msg)
        if name is not None:
            _ = self.make_label(address, name=name)
        self.add_cf(address, AlignCf(length, width))
        return length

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
            msg = f"Outside memory: 0x{address:04X}"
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
            msg = f"Outside memory: 0x{address:04X}:0x{address + count:04X}"
            raise MemError(msg) from exc
        if len(val) < count:
            msg = f"Outside memory: 0x{address:04X}:{address + count:04X}"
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

    def add_cf(self, address: int, c: CfABC) -> None:
        """Add classification to given address.

        :param address: address of classification
        :type address: int
        :param c: classification
        :type c: CfABC
        """
        msg: str
        if self.has_cf(address, c.length):
            old_c: CfABC | int | None = self.get_cf(address)
            if isinstance(old_c, CfABC):
                if c == old_c:
                    # duplicate classification, ignore
                    return
                if self.change_cf(address, c, old_c):
                    return
            c_list: list[str] = []
            for i in range(c.length):
                old_c = self.get_cf(address + i)
                if old_c is None:
                    c_list.append("")
                elif old_c == INSIDE_CF:
                    c_list.append("I")
                else:
                    c_list.append(str(old_c))
            msg = f"Already classified: 0x{address:04X} {c_list} {c}"
            raise CfError(msg)
        self.set_cf(address, c)
        for i in range(1, c.length):
            self.set_cf(address + i, INSIDE_CF)
        c.update_references(address, self)

    def change_cf(self, address: int, c: CfABC, old_c: CfABC) -> bool:
        """Change Cf if able.

        :param address: address of classification
        :type address: int
        :param c: new Cf
        :type c: CfABC
        :parm old_c: old Cf
        :type old_c: CfABC
        :return: Cf changed succesfully
        :rtype: bool
        """
        _ = address
        _ = c
        _ = old_c
        return False

    def get_cf(self, address: int) -> CfABC | int | None:
        """Get classification of given address.

        :param address: address of classification
        :type address: int
        :return: classification
        :type: CfABC|int|None
        """
        msg: str
        try:
            offset: int = self.dc.data_offset(address)
            val: CfABC | int | None = self.cf[offset]
        except IndexError as exc:
            msg = f"Outside memory: 0x{address:04X}"
            raise MemError(msg) from exc
        return val

    def set_cf(self, address: int, c: CfABC | int) -> None:
        """Set classification of given address.

        :param address: address of classification
        :type address: int
        :param c: classification
        :type c: CfABC|int
        """
        msg: str
        if isinstance(c, int) and c != INSIDE_CF:
            assert isinstance(c, int)
            msg = f"Invalid classification: {c}"
            raise CfError(msg)
        try:
            offset: int = self.dc.data_offset(address)
            self.cf[offset] = c
        except IndexError as exc:
            msg = f"Outside memory: 0x{address:04X}"
            raise MemError(msg) from exc

    def has_cf(self, address: int, count: int = 1) -> bool:
        """Check if any addresses in range are classified.

        :param address: start address
        :type address: int
        :param count: count of addresses to check
        :type count: int,optional
        :return: status of range of addresses
        :rtype: bool
        """
        try:
            offset: int = self.dc.data_offset(address)
        except IndexError as exc:
            msg = f"Outside memory: 0x{address:04X}"
            raise MemError(msg) from exc
        if count <= 0:
            msg = f"Bad count: {count}"
            raise MemError(msg)
        return any(x is not None for x in self.cf[offset : offset + count])

    def is_init(self, address: int) -> bool:
        """Check if address is init or noninit.

        :param address: address
        :type address: int
        :return: is init
        :rtype: bool
        """
        try:
            return MemTypeFlag.INIT in self.dc.get_memtype(address)
        except IndexError as exc:
            msg = f"Outside memory: 0x{address:04X}"
            raise MemError(msg) from exc

    def is_code(self, address: int) -> bool:
        """Check if address is code or data.

        :param address: address
        :type address: int
        :return: is code
        :rtype: bool
        """
        try:
            return MemTypeFlag.CODE in self.dc.get_memtype(address)
        except IndexError as exc:
            msg = f"Outside memory: 0x{address:04X}"
            raise MemError(msg) from exc

    def is_all_init(self, address: int, count: int) -> bool:
        """Check if all addresses in range are init or noninit.

        Will raise CfError if mixed.
        :param address: start address
        :type address: int
        :param count: count of addresses to check
        :type count: int,optional
        :return: range of addresses all are init
        :rtype: bool
        """
        msg: str
        if count <= 0:
            msg = f"Bad count: {count}"
            raise MemError(msg)
        inited: list[bool] = [self.is_init(address + i) for i in range(count)]
        if all(inited):
            return True
        if any(inited):
            msg = f"Mixed INIT: 0x{address:04X}:0x{address + count:04X}"
            raise CfError(msg)
        return False

    def sub_callback(self, name: str | None, address: int) -> int | None:
        """Call callback for given subroutine name if present.

        :param name: subroutine name
        :type name: str|None
        :param address: current pc
        :type address: int
        :return: next address
        :rtype: int|None
        """
        if name is not None:
            name = name.upper()
            if name in self._sub_callbacks:
                return self._sub_callbacks[name](address, self)
        return address

    def add_sub_callback(self, name: str, func: SubCB) -> None:
        """Add a subroutine callback.

        :param name: subroutine name
        :type name: str
        :param func: callback function
        :type func: SubCB
        """
        msg: str
        name = name.upper()
        if name in self._sub_callbacks:
            msg = f"Duplicate callback subroutine: {name!r}"
            raise DisError(msg)
        self._sub_callbacks[name] = func

    def name_exists(self, name: str) -> bool:
        """Check if name exists in module.

        :param name: name to check
        :type name: str
        :return: does name already exist
        :rtype: bool
        """
        return name in self._all_names

    def add_name(self, name: str) -> None:
        """Add name to use list.

        :param name: name to add
        :type name: str
        """
        msg: str
        if name in self._all_names:
            msg = f"Duplicate name: {name!r}"
            raise DisError(msg)
        self._all_names.add(name)

    def has_label(self, address: int) -> bool:
        """Check if label exists for address.

        :param address: label address
        :type address: int
        :return: label exists
        :rtype: bool
        """
        if not self.dc.address_valid(address):
            return False
        return address in self.labels

    def get_label(self, address: int) -> str | None:
        """Get first label for address.

        :param address: label address
        :type address: int
        :return: first label at address
        :rtype: str|None
        """
        if not self.dc.address_valid(address):
            return None
        if address in self.labels:
            return self.labels[address][0]
        return None

    def get_all_labels(self, address: int) -> list[str]:
        """Get all labels for address.

        :param address: label address
        :type address: int
        :return: list of labels at address
        :rtype: list[str]
        """
        if not self.dc.address_valid(address):
            return []
        return self.labels.get(address, [])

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
        msg: str
        if not self.dc.address_valid(address):
            msg = f"Invalid label address: {address:04X}"
            raise IndexError(msg)
        if name is None:
            if address in self.labels:
                return self.labels[address][0]
            name = self.dc.label_name(address, code_label=code_label)
        if name == "":
            msg = "Empty name for label"
            raise DisError(msg)
        old_address: int | None = self._label_address.get(name)
        if old_address is not None and old_address != address:
            msg = f"Duplicate label name: {name!r}"
            raise DisError(msg)
        if name not in self.labels[address]:
            self._label_address[name] = address
            self.add_name(name)
            self.labels[address].append(name)
        return name

    def get_label_address(self, label: str) -> int:
        """Get address for label.

        :param label: label
        :type label: str
        :return: address
        :rtype: int
        """
        msg: str
        if label not in self._label_address:
            msg = f"Invalid label: {label!r}"
            raise DisError(msg)
        return self._label_address[label]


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

    def target(self, address: int, d: Dis) -> int | None:
        """Return target address of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: Dis
        :return: target address
        :rtype: int|None
        """
        _ = address
        _ = d
        return None

    def emit(self, address: int, d: Dis) -> str:
        """Emit string representation of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: Dis
        :return: string representation of operand
        :rtype: str
        """
        _ = address
        _ = d
        return str(self)

    def update_references(self, address: int, d: Dis) -> None:
        """Update references for operands.

        :param address: address of classification
        :type address: int
        :param d: disassembler instance
        :type d: Dis
        """
        target: int | None = self.target(address, d)
        if target is not None and d.dc.address_valid(target):
            _ = d.make_label(target, code_label=self.is_jump_target)


class Opcode(CfABC):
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
        return f"{cn(self)}(l={self._length},i={self.inst!r},op={self.operands!r})"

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
        return (self.inst, tuple(self.operands), self._length) == (value.inst, tuple(value.operands), value._length)

    @override
    def __hash__(self) -> int:
        return hash((type(self), self.inst, tuple(self.operands), self._length))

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
    def emit(self, address: int, d: Dis) -> list[str]:
        """Get string lines for classification.

        :param address: address
        :type address: int
        :param d: disassembler instance
        :type d: Dis
        :return: list of lines of classification
        :rtype: list[str]
        """
        out: list[str] = []
        operands: str = ", ".join(i.emit(address, d) for i in self.operands)
        line: str = emit(self.inst, operands)
        if d.include_hexdump:
            bc: list[bytes] = chunk_bytes(d.get_bytes(address, self.length), 8)
            line = hexdump(address, bc[0]) + " " + line.lstrip()
            if d.dump_cf:
                line = f"{line:80}; {self}"
            out.append(line)
            out.extend(hexdump(address + i * 8, b) for i, b in enumerate(bc[1:], start=1))
        else:
            if d.dump_cf:
                line = f"{line:60}; {self}"
            out.append(line)
        if self.end_of_block:
            out.append("")
        return out

    @override
    def update_references(self, address: int, d: Dis) -> None:
        """Update references for classification.

        :param address: address of classification
        :type address: int
        :param d: disassembler instance
        :type d: Dis
        """
        super().update_references(address, d)
        o: Operand
        for o in self.operands:
            o.update_references(address, d)

    def next_pc(self, address: int, d: Dis) -> list[int | None]:
        """Get list of possible next pc addresses.

        :param address: instruction address
        :type address: int
        :param d: disassembler instance
        :type d: Dis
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
        return f"{cn(self)}(l={self._length},i={self.inst!r},op={self.operands!r},t={self.target_operand!r})"

    @override
    def __eq__(self, value: object, /) -> bool:
        if type(self) is not type(value):
            return NotImplemented
        if not isinstance(value, JumpOpcode):
            return NotImplemented
        return (self.inst, tuple(self.operands), self.target_operand, self._length) == (
            value.inst,
            tuple(value.operands),
            value.target_operand,
            value._length,
        )

    @override
    def __hash__(self) -> int:
        return hash((type(self), self.inst, tuple(self.operands), self.target_operand, self._length))

    @property
    @override
    def end_of_block(self) -> bool:
        """Is this opcode the end of a block.

        :return: end of block
        :rtype: bool
        """
        return True

    def jump_target(self, address: int, d: Dis) -> int | None:
        """Return jump target address.

        :param address: opcode address
        :type address: int
        :param d: disassembler instance
        :type d: Dis
        :return: jump address
        :rtype: int|None
        """
        if self.target_operand is None:
            return None
        return self.operands[self.target_operand].target(address, d)

    @override
    def next_pc(self, address: int, d: Dis) -> list[int | None]:
        """Get list of possible next pc addresses.

        :param address: instruction address
        :type address: int
        :param d: disassembler instance
        :type d: Dis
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
    def update_references(self, address: int, d: Dis) -> None:
        """Update references for classification.

        :param address: address of classification
        :type address: int
        :param d: disassembler instance
        :type d: Dis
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
    def update_references(self, address: int, d: Dis) -> None:
        """Update references for classification.

        :param address: address of classification
        :type address: int
        :param d: disassembler instance
        :type d: Dis
        """
        super().update_references(address, d)
        name: str | None = None
        target_pc: int | None = self.jump_target(address, d)
        if target_pc is not None:
            name = d.get_label(target_pc)
        self._next_pc: int | None = d.sub_callback(name, address + self.length)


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
    def next_pc(self, address: int, d: Dis) -> list[int | None]:
        """Get list of possible next pc addresses.

        :param address: instruction address
        :type address: int
        :param d: disassembler instance
        :type d: Dis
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
        return f"{cn(self)}(l={self._length},w={self.width})"

    @override
    def __eq__(self, value: object, /) -> bool:
        if type(self) is not type(value):
            return NotImplemented
        if not isinstance(value, DataCf):
            return NotImplemented
        return (self.width, self._length) == (value.width, value._length)

    @override
    def __hash__(self) -> int:
        return hash((type(self), self.width, self._length))

    @property
    @override
    def length(self) -> int:
        """Get length of classification.

        :return: length in bytes of classification
        :rtype: int
        """
        return self._length

    @override
    def emit(self, address: int, d: Dis) -> list[str]:
        """Get string lines for classification.

        :param address: address
        :type address: int
        :param d: disassembler instance
        :type d: Dis
        :return: list of lines of classification
        :rtype: list[str]
        """
        msg: str
        out: list[str] = []
        directive: str | None = d.get_data_directive("data", self.width)
        if directive is None:
            msg = "Invalid data directive"
            raise DisError(msg)
        for i, b in enumerate(chunk_bytes(d.get_bytes(address, self.length), 8)):
            vals: list[int] = [int.from_bytes(v, byteorder="little") for v in chunk_bytes(b, self.width)]
            line: str = emit(directive, ", ".join(f"{v:3}" for v in vals))
            if d.include_hexdump:
                line = hexdump(address + i * 8, b) + " " + line.lstrip()
                if i == 0 and d.dump_cf:
                    line = f"{line:80}; {self}"
            elif i == 0 and d.dump_cf:
                line = f"{line:60}; {self}"
            out.append(line)
        return out


class ByteCf(DataCf):
    """Byte Cf class."""

    def __init__(self, l: int) -> None:
        """Initialise ByteCf.

        :param l: length of data in bytes
        :type l: int
        """
        super().__init__(l, 1)

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self._length})"


class WordCf(DataCf):
    """Word Cf class."""

    def __init__(self, l: int) -> None:
        """Initialise WordCf.

        :param l: length of data in bytes
        :type l: int
        """
        super().__init__(l, 2)

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self._length})"


class DWordCf(DataCf):
    """DWord Cf class."""

    def __init__(self, l: int) -> None:
        """Initialise DWordCf.

        :param l: length of data in bytes
        :type l: int
        """
        super().__init__(l, 4)

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self._length})"


class BaseFloatCf(DataCf):
    """Base of Float Cf classes."""

    @override
    def emit(self, address: int, d: Dis) -> list[str]:
        """Get string lines for classification.

        :param address: address
        :type address: int
        :param d: disassembler instance
        :type d: Dis
        :return: list of lines of classification
        :rtype: list[str]
        """
        msg: str
        out: list[str] = []
        directive: str | None = d.get_data_directive("float", self.width)
        if directive is None:
            msg = "Invalid data directive"
            raise DisError(msg)
        for i, b in enumerate(chunk_bytes(d.get_bytes(address, self.length), 8)):
            vals: list[float] = [float_from_bytes(v) for v in chunk_bytes(b, self.width)]
            line: str = emit(directive, ", ".join(f"{v:3}" for v in vals))
            if d.include_hexdump:
                line = hexdump(address + i * 8, b) + " " + line.lstrip()
                if i == 0 and d.dump_cf:
                    line = f"{line:80}; {self}"
            elif i == 0 and d.dump_cf:
                line = f"{line:60}; {self}"
            out.append(line)
        return out


class FloatCf(BaseFloatCf):
    """Float Cf class."""

    def __init__(self, l: int) -> None:
        """Initialise FloatCf.

        :param l: length of data in bytes
        :type l: int
        """
        super().__init__(l, 4)

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self._length})"


class DoubleCf(BaseFloatCf):
    """Double Cf class."""

    def __init__(self, l: int) -> None:
        """Initialise DoubleCf.

        :param l: length of data in bytes
        :type l: int
        """
        super().__init__(l, 8)

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self._length})"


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
        return f"{cn(self)}(l={self._length})"

    @override
    def __eq__(self, value: object, /) -> bool:
        if type(self) is not type(value):
            return NotImplemented
        if not isinstance(value, StringCf):
            return NotImplemented
        return self._length == value._length

    @override
    def __hash__(self) -> int:
        return hash((type(self), self._length))

    @property
    @override
    def length(self) -> int:
        """Get length of classification.

        :return: length in bytes of classification
        :rtype: int
        """
        return self._length

    @override
    def emit(self, address: int, d: Dis) -> list[str]:
        """Get string lines for classification.

        :param address: address
        :type address: int
        :param d: disassembler instance
        :type d: Dis
        :return: list of lines of classification
        :rtype: list[str]
        """
        msg: str
        out: list[str] = []
        b: bytes = d.get_bytes(address, self.length)
        directive: str | None = d.get_data_directive("string", 1)
        if directive is None:
            msg = "Invalid data directive"
            raise DisError(msg)
        line: str = emit(directive, d.format_string(b))
        if d.include_hexdump:
            bc: list[bytes] = chunk_bytes(b, 8)
            line = hexdump(address, bc[0]) + " " + line.lstrip()
            if d.dump_cf:
                line = f"{line:80}; {self}"
            out.append(line)
            out.extend(hexdump(address + i * 8, b) for i, b in enumerate(bc[1:], start=1))
        else:
            if d.dump_cf:
                line = f"{line:60}; {self}"
            out.append(line)
        return out


class PStringCf(StringCf):
    """PStringCf Cf class."""

    @override
    def emit(self, address: int, d: Dis) -> list[str]:
        """Get string lines for classification.

        :param address: address
        :type address: int
        :param d: disassembler instance
        :type d: Dis
        :return: list of lines of classification
        :rtype: list[str]
        """
        msg: str
        out: list[str] = []
        b: bytes = d.get_bytes(address, self.length)
        directive: str | None = d.get_data_directive("string", 1)
        if directive is None:
            msg = "Invalid data directive"
            raise DisError(msg)
        line: str = emit(directive, d.format_string(b, is_pstring=True))
        if d.include_hexdump:
            bc: list[bytes] = chunk_bytes(b, 8)
            line = hexdump(address, bc[0]) + " " + line.lstrip()
            if d.dump_cf:
                line = f"{line:80}; {self}"
            out.append(line)
            out.extend(hexdump(address + i * 8, b) for i, b in enumerate(bc[1:], start=1))
        else:
            if d.dump_cf:
                line = f"{line:60}; {self}"
            out.append(line)
        return out

    @override
    def update_references(self, address: int, d: Dis) -> None:
        """Update references for classification.

        :param address: address of classification
        :type address: int
        :param d: disassembler instance
        :type d: Dis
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
    def emit(self, address: int, d: Dis) -> list[str]:
        """Get string lines for classification.

        :param address: address
        :type address: int
        :param d: disassembler instance
        :type d: Dis
        :return: list of lines of classification
        :rtype: list[str]
        """
        msg: str
        out: list[str] = []
        directive: str | None = d.get_data_directive("uninit", self.width)
        if directive is None:
            msg = "Invalid data directive"
            raise DisError(msg)
        line: str = emit(directive, str(self.length // self.width))
        if d.include_hexdump:
            bc: list[bytes] = chunk_bytes(d.get_bytes(address, self.length), 8)
            line = hexdump(address, bc[0]) + " " + line.lstrip()
            if d.dump_cf:
                line = f"{line:80}; {self}"
            out.append(line)
            out.extend(hexdump(address + i * 8, b) for i, b in enumerate(bc[1:], start=1))
        else:
            if d.dump_cf:
                line = f"{line:60}; {self}"
            out.append(line)
        return out


class ByteUninitCf(UninitCf):
    """Byte Uninit Cf class."""

    def __init__(self, l: int) -> None:
        """Initialise ByteUninitCf.

        :param l: length of uninited data in bytes
        :type l: int
        """
        super().__init__(l, 1)

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self._length})"


class WordUninitCf(UninitCf):
    """Word Uninit Cf class."""

    def __init__(self, l: int) -> None:
        """Initialise WordUninitCf.

        :param l: length of uninited data in bytes
        :type l: int
        """
        super().__init__(l, 2)

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self._length})"


class DWordUninitCf(UninitCf):
    """DWord Uninit Cf class."""

    def __init__(self, l: int) -> None:
        """Initialise DWordUninitCf.

        :param l: length of uninited data in bytes
        :type l: int
        """
        super().__init__(l, 4)

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self._length})"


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
        return f"{cn(self)}(l={self._length})"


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
        return f"{cn(self)}(l={self._length})"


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
        return f"{cn(self)}(l={self._length})"

    @property
    @override
    def length(self) -> int:
        """Get length of classification.

        :return: length in bytes of classification
        :rtype: int
        """
        return self._length

    @override
    def emit(self, address: int, d: Dis) -> list[str]:
        """Get string lines for classification.

        :param address: address
        :type address: int
        :param d: disassembler instance
        :type d: Dis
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
        return f"{cn(self)}(l={self._length},w={self.width})"

    @override
    def __eq__(self, value: object, /) -> bool:
        if type(self) is not type(value):
            return NotImplemented
        if not isinstance(value, AlignCf):
            return NotImplemented
        return (self.width, self._length) == (value.width, value._length)

    @override
    def __hash__(self) -> int:
        return hash((type(self), self.width, self._length))

    @property
    @override
    def length(self) -> int:
        """Get length of classification.

        :return: length in bytes of classification
        :rtype: int
        """
        return self._length

    @override
    def emit(self, address: int, d: Dis) -> list[str]:
        """Get string lines for classification.

        :param address: address
        :type address: int
        :param d: disassembler instance
        :type d: Dis
        :return: list of lines of classification
        :rtype: list[str]
        """
        msg: str
        out: list[str] = []
        directive: str | None = d.get_data_directive("align", 1)
        if directive is None:
            msg = "Invalid data directive"
            raise DisError(msg)
        line: str = emit(directive, d.get_align_string(self.width))
        if d.include_hexdump:
            bc: list[bytes] = chunk_bytes(d.get_bytes(address, self.length), 8)
            line = hexdump(address, bc[0]) + " " + line.lstrip()
            if d.dump_cf:
                line = f"{line:80}; {self}"
            out.append(line)
            out.extend(hexdump(address + i * 8, b) for i, b in enumerate(bc[1:], start=1))
        else:
            if d.dump_cf:
                line = f"{line:60}; {self}"
            out.append(line)
        return out

    @override
    def update_references(self, address: int, d: Dis) -> None:
        """Update references for classification.

        :param address: address of classification
        :type address: int
        :param d: disassembler instance
        :type d: Dis
        """
        msg: str
        super().update_references(address, d)
        end_address: int = address + self._length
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
    def emit(self, address: int, d: Dis) -> list[str]:
        """Get string lines for classification.

        :param address: address
        :type address: int
        :param d: disassembler instance
        :type d: Dis
        :return: list of lines of classification
        :rtype: list[str]
        """
        b: bytes = d.get_bytes(address, self.length)
        line: str = self.reloc.emit()
        if d.include_hexdump:
            line = hexdump(address, b) + " " + line.lstrip()
            if d.dump_cf:
                line = f"{line:80}; {self}"
        elif d.dump_cf:
            line = f"{line:60}; {self}"
        return [line]


class DWordRelocCf(RelocCf):
    """Reloc Cf class."""

    def __init__(self, r: RelocABC) -> None:
        """Initialise RelocCf.

        :param r: Reloc instance
        :type r: RelocABC
        """
        super().__init__(4, r)

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(r={self.reloc!r})"
