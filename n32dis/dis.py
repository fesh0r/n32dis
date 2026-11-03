"""Disassembler base classes."""

import re
from collections import defaultdict
from operator import attrgetter
from typing import TYPE_CHECKING, override

from n32dis.base import CfABC, DataDir, DisError, DisRefABC, MemTypeFlag, RefType
from n32dis.classification import CfError, CfStore
from n32dis.classifications import SkipCf
from n32dis.commands import make_byte, make_cstring, make_dword, make_pstring, make_skip, make_string, make_word
from n32dis.constant import AddressOffsetConstant, Constant
from n32dis.label import Label
from n32dis.memory import MemError
from n32dis.util import chunk_bytes, cn, hexdump, is_printable

if TYPE_CHECKING:
    from pathlib import Path

    from n32dis.base import ConstantABC, DisDataABC, InsideCf, MemorySpaceABC, SubCB
    from n32dis.classifications import Opcode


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


class Dis(DisRefABC):
    """Disassembler base class."""

    def __init__(self, dc: DisDataABC, *, mem: MemorySpaceABC) -> None:
        """Initialise Dis, providing memory dump.

        :param dc: instance of DisDataABC providing data
        :type dc: DisDataABC
        :param mem: instance of MemorySpaceABC
        :type mem: MemorySpaceABC
        """
        self.dc: DisDataABC = dc
        """Data provider instance."""
        self._mem: MemorySpaceABC = mem
        """Memory space instance."""
        self.cf: CfStore = CfStore()
        """Classification store instance."""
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
        self.include_notes: bool = True
        """Include disassembly notes in output."""
        self._repeat_data_threshold: int | None = 16
        """Minimum count to use repeat data directives"""
        self._traced: bool = False
        """If tracing been done yet."""
        self.labels: dict[int, Label] = {}
        """Dict of labels per address."""
        self._label_address: dict[str, int] = {}
        """Dict of label addresses keyed by name, used for exact duplicate check."""
        self.constants: dict[str, ConstantABC] = {}
        """Dict of constants in module, keyed by name."""
        self.offset_constants: dict[int, list[ConstantABC]] = defaultdict(list)
        """Dict of offset constants keyed by address."""
        self._names: set[str] = set()
        """Set of used names."""
        self.entry_points: list[int] = []
        """List of entry points."""
        self.traced_entry_points: set[int] = set()
        """Set of processed entry points."""
        self._sub_callbacks: dict[str | int, SubCB] = {}
        """Dict of callbacks for subroutines."""
        self.notes: dict[int, list[str]] = defaultdict(list)
        """Dict of notes per address."""
        self.allow_pstrings: bool = False
        """Allow pstrings."""
        self.dc.update_references(d=self)

    def dis(self) -> str:
        """Do full disassembly.

        :return: disassembly
        :rtype: str
        """
        self.classify_align()
        self.trace()
        if self.allow_pstrings:
            self.classify_pstrings()
        self.classify_strings()
        self.classify_uninit()
        self.classify_remaining()
        self.add_interior_labels()
        self.finalise_labels()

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
                    a: int | None
                    for a in new_entry_points:
                        if a is not None and self._mem.data_valid(a):
                            self.add_entry(a)
                    if next_pc is not None and self._mem.data_valid(next_pc):
                        self.entry_points.append(next_pc)
                except (UndError, CfError, MemError) as exc:
                    # stop on bad opcode, flow outside data memory, or already classified
                    self.add_note(address, note=f"{cn(exc)}: {exc}")
        self._traced = True

    def classify_align(self) -> None:
        """Classify alignments."""
        start_address: int
        end_address: int
        for start_address, end_address in self._mem.get_regions():
            address: int = start_address
            while address < end_address:
                c: int = 0
                ca: int = address + c
                while MemTypeFlag.ALIGN in self._mem.get_memtype(ca):
                    c += 1
                    ca = address + c
                if c:
                    address += make_skip(self, address, c)
                else:
                    address += 1

    def classify_pstrings(self, *, allow_cstring: bool = True) -> None:
        """Classify pstrings.

        :param allow_cstring: check for cstring
        :type allow_cstring: bool, optional
        """
        start_address: int
        end_address: int
        for start_address, end_address in self._mem.get_regions():
            address: int = start_address
            while address < end_address:
                if not self._cf_check(address):
                    # first byte already classified
                    address += 1
                    continue
                length: int = self.get_byte(address)
                address += 1
                if length < 4 or not self._cf_check(address):
                    # string too short, or first byte not accessible
                    continue
                c: int = 0
                ca: int = address + c
                cb: int = self.get_byte(ca)
                while c < length and self._cf_check(ca) and (is_printable(cb) or cb in {10, 13}):
                    c += 1
                    ca = address + c
                    if not self._cf_check(ca):
                        # next byte not accessible
                        break
                    cb = self.get_byte(ca)
                    if self.has_label(ca):
                        break
                if c == length - 1 and allow_cstring and cb == 0 and self._cf_check(ca) and not self.has_label(ca):
                    # include final 0 byte
                    c += 1
                if c == length:
                    address -= 1
                    address += make_pstring(self, address)

    def classify_strings(self, *, allow_cstring: bool = True) -> None:
        """Classify strings.

        :param allow_cstring: check for cstring
        :type allow_cstring: bool, optional
        """
        start_address: int
        end_address: int
        for start_address, end_address in self._mem.get_regions():
            address: int = start_address
            while address < end_address:
                c: int = 0
                ca: int = address + c
                cb: int = self.get_byte(ca)
                while self._cf_check(ca) and (is_printable(cb) or cb in {10, 13}):
                    c += 1
                    ca = address + c
                    if not self._cf_check(ca):
                        # next byte not accessible
                        break
                    cb = self.get_byte(ca)
                    if self.has_label(ca):
                        break
                if c < 4:
                    # string too short
                    address += 1
                    continue
                if allow_cstring and cb == 0 and self._cf_check(ca) and not self.has_label(ca):
                    # cstring
                    address += make_cstring(self, address)
                else:
                    address += make_string(self, address, c)

    def classify_uninit(self, *, allow_multibyte: bool = False) -> None:
        """Classify uninited bytes.

        :param allow_multibyte: allow multibyte classifications
        :type allow_multibyte: bool, optional
        """
        start_address: int
        end_address: int
        for start_address, end_address in self._mem.get_regions():
            address: int = start_address
            while address < end_address:
                c: int = 0
                ca: int = address + c
                while self._cf_check(ca, is_init=False):
                    c += 1
                    ca = address + c
                    if self.has_label(ca):
                        break
                if c:
                    if not allow_multibyte or self.is_code(address):
                        address += make_byte(self, address, c)
                    elif c % 4 == 0:
                        address += make_dword(self, address, c)
                    elif c % 2 == 0:
                        address += make_word(self, address, c)
                    else:
                        address += make_byte(self, address, c)
                else:
                    address += 1

    def classify_remaining(self, *, allow_multibyte: bool = False) -> None:
        """Classify all remaining bytes.

        :param allow_multibyte: allow multibyte classifications
        :type allow_multibyte: bool, optional
        """
        start_address: int
        end_address: int
        for start_address, end_address in self._mem.get_regions():
            address: int = start_address
            while address < end_address:
                c: int = 0
                ca: int = address + c
                while self._cf_check(ca):
                    c += 1
                    ca = address + c
                    if self.has_label(ca):
                        break
                if c:
                    if not allow_multibyte or self.is_code(address):
                        address += make_byte(self, address, c)
                    elif c % 4 == 0:
                        address += make_dword(self, address, c)
                    elif c % 2 == 0:
                        address += make_word(self, address, c)
                    else:
                        address += make_byte(self, address, c)
                else:
                    address += 1

    def _cf_check(self, address: int, *, is_init: bool = True) -> bool:
        return self._mem.data_valid(address) and not self.has_cf(address) and self.is_init(address) == is_init

    def add_interior_labels(self) -> None:
        """Add inner labels for all labels inside another classification."""
        start_address: int
        end_address: int
        for start_address, end_address in self._mem.get_regions():
            address: int = start_address
            while address < end_address:
                c: CfABC | InsideCf | None = self.get_cf(address)
                if not isinstance(c, CfABC):
                    address += 1
                    continue
                if c.length > 1:
                    base: int = address
                    if isinstance(c, SkipCf):
                        base = address + c.length
                    offset: int
                    for offset in range(1, c.length):
                        target: int = address + offset
                        if self.has_label(target):
                            self.make_offset_constant(base, target - base)
                            if isinstance(c, SkipCf):
                                self.add_note(target, "Inner label inside SkipCf")
                            else:
                                self.add_note(target, "Inner label")
                address += c.length

    def finalise_labels(self) -> None:
        """Finalise all labels."""
        label: Label
        for label in self.labels.values():
            label.finalise_label(self)

    def emit(self) -> str:
        """Emit disassembly for all bytes."""
        msg: str
        address: int
        line: str
        out: list[str] = []
        out.extend(self.dc.header_lines(self))
        if self.constants:
            out.append(";")
            out.extend(constant.emit(self) for constant in self.constants.values())
        has_label_constants: bool = False
        for address in sorted(self.labels):
            label: Label = self.labels[address]
            if label.is_referenced() and not self._mem.data_valid(address):
                name: str
                for name in label.get_all_labels():
                    has_label_constants = True
                    line = self.emit_label_constant(name, address)
                    out.append(self.format_header(line, label))
        if has_label_constants:
            out.append(";")
        start_address: int
        end_address: int
        for start_address, end_address in self._mem.get_regions():
            address = start_address
            was_data: bool = False
            while address < end_address:
                c: CfABC | InsideCf | None = self.get_cf(address)
                if not isinstance(c, CfABC):
                    msg = f"Unclassified address: 0x{address:04X}"
                    raise DisError(msg)
                if c.is_code:
                    if was_data:
                        out.append("")
                        was_data = False
                else:
                    was_data = True
                out.extend(self.dc.pre_lines(address, self))
                out.extend(self.get_all_labels(address))
                out.extend(self.dc.mid_lines(address, self))
                out.extend(c.emit(address, self))
                out.extend(self.dc.post_lines(address, self))
                if address in self.offset_constants:
                    out.extend(
                        constant.emit(self)
                        for constant in sorted(self.offset_constants[address], key=attrgetter("value"))
                    )
                if self.include_notes and address in self.notes:
                    out.extend(f"; 0x{address:04X} {n}" for n in self.notes[address])
                if c.length > 1:
                    a: int
                    for a in range(address + 1, address + c.length):
                        if self.include_notes and a in self.notes:
                            out.extend(f"; 0x{a:04X} {n}" for n in self.notes[a])
                        if self.dc.pre_lines(a, self):
                            msg = f"Got pre_lines for interior address: 0x{a:04X}"
                            raise DisError(msg)
                        if self.dc.mid_lines(a, self):
                            msg = f"Got mid_lines for interior address: 0x{a:04X}"
                            raise DisError(msg)
                        if self.dc.post_lines(a, self):
                            msg = f"Got post_lines for interior address: 0x{a:04X}"
                            raise DisError(msg)
                address += c.length
        out.extend(self.dc.footer_lines(self))
        out.append("")
        result: str = "\n".join(out)
        return result

    @override
    def add_note(self, address: int, note: str) -> None:
        """Add note to address.

        :param address: address
        :type address: int
        :param note: note
        :type note: str
        """
        self.notes[address].append(note)

    def get_notes(self) -> str:
        """Get string of all notes.

        :return: all notes
        :rtype: str
        """
        out: list[str] = []
        address: int
        for address in sorted(self.notes.keys()):
            out.extend(f"; 0x{address:04X} {n}" for n in self.notes[address])
        result: str = "\n".join(out)
        return result

    def update_references(self, address: int) -> None:
        """Generate references for address.

        :param address: address
        :type address: int
        """
        c: CfABC | InsideCf | None = self.get_cf(address)
        if not isinstance(c, CfABC):
            return
        c.update_references(address, self)

    @override
    def get_data_directive(self, data_type: DataDir, width: int = 1) -> str | None:
        """Get the assembler directive for given data type and size.

        :param data_type: data type
        :type data_type: DataDir
        :param width: data width in bytes
        :type width: int, optional
        :return: assembler directive
        :rtype: str|None
        """
        raise NotImplementedError

    @property
    @override
    def repeat_data_threshold(self) -> int | None:
        """Get the threshold value at which to use repeat data directives.

        :return: threshold value
        :rtype: int|None
        """
        return self._repeat_data_threshold

    @repeat_data_threshold.setter
    def repeat_data_threshold(self, value: int | None) -> None:
        """Set the threshold value at which to use repeat data directives.

        :param value: threshold value
        :type value: int|None
        """
        self._repeat_data_threshold = value

    @override
    def get_align_string(self, width: int) -> str:
        """Convert alignment to string.

        :param width: alignment width
        :type width: int
        :return: alignment string
        :rtype: str
        """
        return str(width)

    @override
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
        i: int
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

    @override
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
        out: list[str] = []
        if self.include_hexdump:
            bc: list[bytes] = chunk_bytes(b, 8)
            line = hexdump(address, bc[0]) + " " + line.lstrip()
            if cf is not None and self.dump_cf:
                line = f"{line:80}; {cf}"
            out.append(line)
            out.extend(hexdump(address + i * 8, b) for i, b in enumerate(bc[1:], start=1))
        else:
            if cf is not None and self.dump_cf:
                line = f"{line:60}; {cf}"
            out.append(line)
        return out

    @override
    def format_header(self, line: str, d: object | None = None) -> str:
        """Format output heading line.

        :param line: output
        :type line: str
        :param d: object for line
        :type d: object, optional
        :return: line
        :rtype: str
        """
        if d is not None and self.dump_cf:
            if self.include_hexdump:
                # noinspection PyStringConversionWithoutDunderMethod
                line = f"{line:80}; {d}"
            else:
                # noinspection PyStringConversionWithoutDunderMethod
                line = f"{line:60}; {d}"
        return line

    @override
    def emit_constant(self, name: str, value: str, *, directive: str = "") -> str:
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
        raise NotImplementedError

    @override
    def emit_label_constant(self, name: str, address: int) -> str:
        """Emit constant.

        :param name: constant name
        :type name: str
        :param address: constant value
        :type address: int
        :return: constant string
        :rtype: str
        """
        raise NotImplementedError

    def disassemble_single(self, pc: int) -> Opcode:
        """Disassemble single instruction at given address.

        :param pc: address to disassemble
        :type pc: int
        """
        _ = pc
        raise NotImplementedError

    @override
    def address_valid(self, address: int) -> bool:
        """Check if address is valid for processor.

        :param address: address to check
        :type address: int
        :return: address is valid
        :rtype: bool
        """
        return self._mem.address_valid(address)

    @override
    def data_valid(self, address: int) -> bool:
        """Check if address is valid for data.

        :param address: address to check
        :type address: int
        :return: address is valid
        :rtype: bool
        """
        return self._mem.data_valid(address)

    @override
    def label_valid(self, address: int) -> bool:
        """Check if address is valid for label.

        :param address: address to check
        :type address: int
        :return: address is valid
        :rtype: bool
        """
        return self._mem.label_valid(address)

    @override
    def add_label_region(self, address: int, count: int) -> None:
        """Add valid label region.

        :param address: start address
        :type address: int
        :param count: length of region
        :type count: int
        """
        return self._mem.add_label_region(address, count)

    @override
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
        return self._mem.add_data(address, data=data, file_path=file_path, has_code=has_code, data_type=data_type)

    @override
    def add_uninit_data(self, address: int, count: int) -> tuple[int, int]:
        """Add uninit data range to memory.

        Will zero existing data in range, and set to UNINIT.

        :param address: load offset of data
        :type address: int
        :param count: size of uninit data
        :return: tuple of address range loaded
        :rtype: tuple[int,int]
        """
        return self._mem.add_uninit_data(address, count)

    @override
    def add_entry(self, address: int) -> None:
        """Add entry point.

        :param address: entry address
        :type address: int
        """
        msg: str
        if not self._mem.data_valid(address):
            msg = f"Entry point outside data: 0x{address:04X}"
            raise MemError(msg)
        self.entry_points.append(address)
        self.add_reference(address, RefType.JUMP)

    @override
    def add_nonentry(self, address: int) -> None:
        """Add nonentry point.

        :param address: nonentry address
        :type address: int
        """
        msg: str
        if not self._mem.data_valid(address):
            msg = f"Nonentry point outside data: 0x{address:04X}"
            raise MemError(msg)
        self.traced_entry_points.add(address)

    @override
    def get_byte(self, address: int) -> int:
        """Get single byte at given address.

        :param address: data address
        :type address: int
        :return: data for opcode
        :rtype: int
        """
        return self._mem.get_byte(address)

    @override
    def get_bytes(self, address: int, count: int) -> bytes:
        """Get bytes at given address.

        :param address: data address
        :type address: int
        :param count: count of bytes
        :type count: int
        :return: data at address
        :rtype: bytes
        """
        return self._mem.get_bytes(address, count)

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

    @override
    def add_cf(self, address: int, c: CfABC) -> None:
        """Add classification to given address.

        :param address: address of classification
        :type address: int
        :param c: classification
        :type c: CfABC
        """
        msg: str
        if self.has_cf(address, c.length):
            old_c: CfABC | InsideCf | None = self.get_cf(address)
            if isinstance(old_c, CfABC):
                if c == old_c:
                    # duplicate classification, ignore
                    return
                if self.change_cf(address, c, old_c):
                    return
            c_list: str = self.cf.get_cf_str(address, c.length)
            msg = f"Already classified: 0x{address:04X} {c_list} {c}"
            raise CfError(msg)
        self.cf.add_cf(address, c)
        c.update_references(address, self)

    def remove_cf(self, address: int) -> None:
        """Remove classification at given address.

        :param address: address of classification
        :type address: int
        """
        msg: str
        if not self._mem.data_valid(address):
            msg = f"Outside data: 0x{address:04X}"
            raise MemError(msg)
        self.cf.remove_cf(address)

    @override
    def get_cf(self, address: int) -> CfABC | InsideCf | None:
        """Get classification of given address.

        :param address: address of classification
        :type address: int
        :return: classification
        :rtype: CfABC|InsideCf|None
        """
        msg: str
        if not self._mem.data_valid(address):
            msg = f"Outside data: 0x{address:04X}"
            raise MemError(msg)
        return self.cf.get_cf(address)

    def has_cf(self, address: int, count: int = 1) -> bool:
        """Check if any addresses in range are classified.

        :param address: start address
        :type address: int
        :param count: count of addresses to check
        :type count: int, optional
        :return: status of range of addresses
        :rtype: bool
        """
        msg: str
        if count <= 0:
            msg = f"Bad count: {count}"
            raise MemError(msg)
        return any(self.get_cf(address + i) is not None for i in range(count))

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

    def is_init(self, address: int) -> bool:
        """Check if address is init or noninit.

        :param address: address
        :type address: int
        :return: is init
        :rtype: bool
        """
        return MemTypeFlag.INIT in self._mem.get_memtype(address)

    def is_code(self, address: int) -> bool:
        """Check if address is code or data.

        :param address: address
        :type address: int
        :return: is code
        :rtype: bool
        """
        return MemTypeFlag.CODE in self._mem.get_memtype(address)

    @override
    def is_all_init(self, address: int, count: int) -> bool:
        """Check if all addresses in range are init or noninit.

        Will raise CfError if mixed.
        :param address: start address
        :type address: int
        :param count: count of addresses to check
        :type count: int, optional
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

    @override
    def sub_callback(self, sub: str | int | None, address: int) -> int | None:
        """Call callback for given subroutine name if present.

        :param sub: subroutine name or address
        :type sub: str|int|None
        :param address: current pc
        :type address: int
        :return: next address
        :rtype: int|None
        """
        if sub is not None:
            if isinstance(sub, str):
                sub = sub.upper()
            if sub in self._sub_callbacks:
                return self._sub_callbacks[sub](address, self)
        return address

    @override
    def add_sub_callback(self, sub: str | int, func: SubCB) -> None:
        """Add a subroutine callback.

        :param sub: subroutine name or address
        :type sub: str|int
        :param func: callback function
        :type func: SubCB
        """
        msg: str
        if isinstance(sub, str):
            sub = sub.upper()
        elif not self.label_valid(sub):
            msg = f"Address invalid: 0x{sub:04X}"
            raise DisError(msg)
        if sub in self._sub_callbacks:
            msg = f"Duplicate callback subroutine: {sub!r}"
            raise DisError(msg)
        self._sub_callbacks[sub] = func

    @override
    def add_name(self, name: str) -> None:
        """Add a used name.

        :param name: name to add
        :type name: str
        """
        msg: str
        if name == "":
            msg = "Empty name"
            raise DisError(msg)
        if name in self._names:
            msg = f"Name already in use: {name!r}"
            raise DisError(msg)
        self._names.add(name)

    @override
    def add_label(self, address: int, name: str, *, auto: bool = False) -> None:
        """Add label name to address.

        :param address: label address
        :type address: int
        :param name: label name
        :type name: str
        :param auto: label is auto-generated
        :type auto: bool, optional
        """
        msg: str
        if not self.label_valid(address):
            msg = f"Invalid label address: 0x{address:04X}"
            raise IndexError(msg)
        if name == "":
            msg = "Empty name for label"
            raise DisError(msg)
        old_address: int | None = self._label_address.get(name)
        if old_address is not None and old_address != address:
            msg = f"Duplicate label name: {name!r}"
            raise DisError(msg)
        if re.fullmatch(r"^[jsl]_.+$", name) is not None:
            msg = f"Generated name used for label: {name!r}"
            raise DisError(msg)
        if address not in self.labels:
            self.add_name(name)
            self.labels[address] = Label(address)
        self._label_address[name] = address
        self.labels[address].add_name(name, auto=auto)

    @override
    def add_reference(self, address: int, ref_type: RefType, ref_address: int | None = None) -> None:
        """Add reference to address.

        :param address: reference address
        :type address: int
        :param ref_type: reference type
        :type ref_type: RefType
        :param ref_address: source address
        :type ref_address: int, optional
        """
        msg: str
        if not self.label_valid(address):
            msg = f"Invalid label address: 0x{address:04X}"
            raise IndexError(msg)
        if address not in self.labels:
            self.labels[address] = Label(address)
        self.labels[address].add_reference(ref_type, ref_address)

    @override
    def generate_label(self, address: int, ref_type: RefType) -> str:
        """Generate name for label.

        :param address: address for label
        :type address: int
        :param ref_type: type of label
        :type ref_type: RefType
        :return: label name
        :rtype: str
        """
        return self.dc.generate_label(address, ref_type)

    @override
    def has_label(self, address: int) -> bool:
        """Check if label exists for address.

        :param address: label address
        :type address: int
        :return: label exists
        :rtype: bool
        """
        if not self.label_valid(address):
            return False
        return address in self.labels

    @override
    def get_label(self, address: int) -> str | None:
        """Get first label for address.

        :param address: label address
        :type address: int
        :return: first label at address
        :rtype: str|None
        """
        if not self.label_valid(address):
            return None
        try:
            return self.labels[address].get_label()
        except KeyError:
            return None

    def get_all_labels(self, address: int) -> list[str]:
        """Get all labels for address.

        :param address: label address
        :type address: int
        :return: list of labels at address
        :rtype: list[str]
        """
        if not self.label_valid(address):
            return []
        try:
            return self.labels[address].get_all_labels()
        except KeyError:
            return []

    @override
    def make_constant(self, value: int, *, name: str | None = None) -> str:
        """Make a constant with given value.

        :param value: constant value
        :type value: int
        :param name: constant name or None to generate name
        :type name: str, optional
        :return: new constant
        :rtype: str
        """
        constant: ConstantABC = Constant(value, label=name)
        label: str | None = constant.label
        assert label is not None
        if label not in self.constants:
            self.add_name(label)
            self.constants[label] = constant
        return label

    @override
    def make_offset_constant(self, address: int, offset: int) -> None:
        """Make an offset constant for given address.

        :param address: base address
        :type address: int
        :param offset: offset
        :type offset: int
        """
        msg: str
        if not self._mem.data_valid(address):
            msg = f"Address outside data: 0x{address:04X}"
            raise IndexError(msg)
        target: int = address + offset
        if not self._mem.data_valid(target):
            msg = f"Address outside data: 0x{target:04X}"
            raise IndexError(msg)
        self.add_reference(address, RefType.DATA, target)
        constant: ConstantABC = AddressOffsetConstant(offset, base=address)
        self.offset_constants[address].append(constant)

    @override
    def add_constant(self, constant: ConstantABC) -> None:
        """Add existing constant.

        :param constant: constant instance to add
        :type constant: ConstantABC
        """
        label: str | None = constant.label
        assert label is not None
        self.add_name(label)
        self.constants[label] = constant
