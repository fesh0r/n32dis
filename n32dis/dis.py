"""Disassembler base classes."""

from abc import ABC
from collections import defaultdict
from typing import TYPE_CHECKING, override

from n32dis.base import AsmABC, CfABC, DisError, DisRefABC, MemTypeFlag, RefType
from n32dis.classification import CfError, CfStore
from n32dis.classifications import SkipCf
from n32dis.commands import make_byte, make_cstring, make_dword, make_pstring, make_skip, make_string, make_word
from n32dis.config import Config
from n32dis.constant import Constant
from n32dis.cpu import UndError
from n32dis.label import Label, LabelStore
from n32dis.memory import MemError
from n32dis.util import chunk_bytes, cn, hexdump, is_printable

if TYPE_CHECKING:
    from pathlib import Path

    from n32dis.base import CfType, ConstantABC, CpuABC, LoaderABC, MemorySpaceABC, OpcodeABC, SubCB


class DisBase(DisRefABC, AsmABC, ABC):
    """Disassembler base class."""

    def __init__(self, *, mem: MemorySpaceABC, cpu: CpuABC, loader: LoaderABC | None = None) -> None:
        """Initialise DisBase.

        :param mem: instance of MemorySpaceABC
        :type mem: MemorySpaceABC
        :param cpu: instance of CpuABC
        :type cpu: CpuABC
        :param loader: instance of LoaderABC
        :type loader: LoaderABC, optional
        """
        self._config: Config = Config()
        """Disassembler config instance."""
        self._loader: LoaderABC | None = loader
        """Data provider instance."""
        self._mem: MemorySpaceABC = mem
        """Memory space instance."""
        self._cpu: CpuABC = cpu
        """CPU instance."""
        self._cf: CfStore = CfStore(mem=mem)
        """Classification store instance."""
        self._label: LabelStore = LabelStore(mem=mem)
        """Label store instance."""
        self._traced: bool = False
        """If tracing been done yet."""
        self._finalised: bool = False
        """If labels have been finalised yet."""
        self.constants: dict[str, ConstantABC] = {}
        """Dict of constants in module, keyed by name."""
        self.entry_points: list[int] = []
        """List of entry points."""
        self.traced_entry_points: set[int] = set()
        """Set of processed entry points."""
        self._sub_callbacks: dict[str | int, SubCB] = {}
        """Dict of callbacks for subroutines."""
        self.notes: dict[int, list[str]] = defaultdict(list)
        """Dict of notes per address."""
        if self._loader:
            self._loader.update_references(d=self)

    def dis(self) -> str:
        """Do full disassembly.

        :return: disassembly
        :rtype: str
        """
        self.classify_align()
        self.trace()
        if self.config.auto_string_length:
            if self.config.allow_pstrings:
                self.classify_pstrings()
            self.classify_strings()
        self.classify_uninit()
        self.classify_remaining()
        self.add_interior_labels()
        self.finalise()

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
                    o: OpcodeABC = self._cpu.disassemble_single(address)
                    self.add_cf(address, o)
                    new_entry_points: list[int | None] = o.next_pc(self)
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
        min_length: int = self.config.auto_string_length
        max_length: int = min(self._config.max_auto_string_length, 255)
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
                if length < min_length or length > max_length or not self._cf_check(address):
                    # string too short, or first byte not accessible
                    continue
                c: int = 0
                ca: int = address + c
                cb: int = self.get_byte(ca)
                while self._cf_check(ca) and (is_printable(cb) or cb in {10, 13}) and c < max_length:
                    c += 1
                    ca = address + c
                    if not self._cf_check(ca):
                        # next byte not accessible
                        break
                    cb = self.get_byte(ca)
                    if self._label.has_label(ca):
                        break
                if (
                    c == length - 1
                    and allow_cstring
                    and cb == 0
                    and self._cf_check(ca)
                    and not self._label.has_label(ca)
                ):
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
        min_length: int = self._config.auto_string_length
        max_length: int = min(self._config.max_auto_string_length, 255)
        start_address: int
        end_address: int
        for start_address, end_address in self._mem.get_regions():
            address: int = start_address
            while address < end_address:
                c: int = 0
                ca: int = address + c
                cb: int = self.get_byte(ca)
                while self._cf_check(ca) and (is_printable(cb) or cb in {10, 13}) and c < max_length:
                    c += 1
                    ca = address + c
                    if not self._cf_check(ca):
                        # next byte not accessible
                        break
                    cb = self.get_byte(ca)
                    if self._label.has_label(ca):
                        break
                if c < min_length:
                    # string too short
                    address += 1
                    continue
                if (
                    allow_cstring
                    and cb == 0
                    and self._cf_check(ca)
                    and not self._label.has_label(ca)
                    and c < max_length - 1
                ):
                    # cstring
                    address += make_cstring(self, address)
                else:
                    address += make_string(self, address, c)

    def classify_uninit(self) -> None:
        """Classify uninited bytes."""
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
                    if self._label.has_label(ca):
                        break
                if c:
                    if not self.config.allow_multibyte_uninit or self.is_code(address):
                        address += make_byte(self, address, c)
                    elif c == 4 and self.data_valid(ca):
                        address += make_dword(self, address, c // 4)
                    elif c == 2 and self.data_valid(ca):
                        address += make_word(self, address, c // 2)
                    else:
                        address += make_byte(self, address, c)
                else:
                    address += 1

    def classify_remaining(self) -> None:
        """Classify all remaining bytes."""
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
                    if self._label.has_label(ca):
                        break
                if c:
                    if not self.config.allow_multibyte_remaining or self.is_code(address):
                        address += make_byte(self, address, c)
                    elif c == 4 and self.data_valid(ca):
                        address += make_dword(self, address, c // 4)
                    elif c == 2 and self.data_valid(ca):
                        address += make_word(self, address, c // 2)
                    else:
                        address += make_byte(self, address, c)
                else:
                    address += 1

    def _cf_check(self, address: int, *, is_init: bool = True) -> bool:
        return self._mem.data_valid(address) and not self._cf.has_cf(address) and self.is_init(address) == is_init

    def add_interior_labels(self) -> None:
        """Add inner labels for all labels inside another classification."""
        start_address: int
        end_address: int
        for start_address, end_address in self._mem.get_regions():
            address: int = start_address
            while address < end_address:
                c: CfType = self._cf.get_cf(address)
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
                        if self._label.has_label(target):
                            self._label.add_offset_label(target, base)
                            if isinstance(c, SkipCf):
                                self.add_note(target, "Inner label inside SkipCf")
                            else:
                                self.add_note(target, "Inner label")
                address += c.length

    def finalise(self) -> None:
        """Finalise targets and labels for all classifications."""
        self._finalised = True
        self._label.finalise_labels(self)
        if self._loader:
            self._loader.finalise(self)
        start_address: int
        end_address: int
        for start_address, end_address in self._mem.get_regions():
            address: int = start_address
            while address < end_address:
                c: CfType = self._cf.get_cf(address)
                if not isinstance(c, CfABC):
                    address += 1
                    continue
                c.finalise(self)
                address += c.length

    @property
    @override
    def config(self) -> Config:
        """Get disassembler config.

        :return: config instance
        :rtype: Config
        """
        return self._config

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
    def add_label_region(self, address: int, count: int, *, force: bool = False) -> None:
        """Add valid label region.

        :param address: start address
        :type address: int
        :param count: length of region
        :type count: int
        :param force: ignore address space limit
        :type force: bool, optional
        """
        msg: str
        if self._finalised:
            msg = "Already finalised"
            raise DisError(msg)
        return self._mem.add_label_region(address, count, force=force)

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
        msg: str
        if self._finalised:
            msg = "Already finalised"
            raise DisError(msg)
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
        msg: str
        if self._finalised:
            msg = "Already finalised"
            raise DisError(msg)
        return self._mem.add_uninit_data(address, count)

    @override
    def add_entry(self, address: int) -> None:
        """Add entry point.

        :param address: entry address
        :type address: int
        """
        msg: str
        if self._finalised:
            msg = "Already finalised"
            raise DisError(msg)
        if not self._mem.data_valid(address):
            msg = f"Entry point outside data: 0x{address:04X}"
            raise MemError(msg)
        self.entry_points.append(address)
        self._label.add_reference(address, RefType.JUMP)

    @override
    def add_nonentry(self, address: int) -> None:
        """Add nonentry point.

        :param address: nonentry address
        :type address: int
        """
        msg: str
        if self._finalised:
            msg = "Already finalised"
            raise DisError(msg)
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

    @override
    def add_cf(self, address: int, c: CfABC) -> None:
        """Add classification to given address.

        :param address: address of classification
        :type address: int
        :param c: classification
        :type c: CfABC
        """
        msg: str
        if self._finalised:
            msg = "Already finalised"
            raise DisError(msg)
        if self._cf.has_cf(address, c.length):
            old_c: CfType = self._cf.get_cf(address)
            if isinstance(old_c, CfABC):
                if c == old_c:
                    # duplicate classification, ignore
                    return
                if self._change_cf(address, c, old_c):
                    return
            c_list: str = self._cf.get_cf_str(address, c.length)
            msg = f"Already classified: 0x{address:04X} {c_list} {c}"
            raise CfError(msg)
        self._cf.add_cf(address, c)
        c.update_references(self)

    @override
    def get_cf(self, address: int) -> CfType:
        """Get classification of given address.

        :param address: address of classification
        :type address: int
        :return: classification
        :rtype: CfType
        """
        return self._cf.get_cf(address)

    def _change_cf(self, address: int, c: CfABC, old_c: CfABC) -> bool:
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
        msg: str
        if self._finalised:
            msg = "Already finalised"
            raise DisError(msg)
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
        if self._finalised:
            msg = "Already finalised"
            raise DisError(msg)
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
        if self._finalised:
            msg = "Already finalised"
            raise DisError(msg)
        self._label.add_name(name)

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
        if self._finalised:
            msg = "Already finalised"
            raise DisError(msg)
        self._label.add_label(address, name, auto=auto)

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
        if self._finalised:
            msg = "Already finalised"
            raise DisError(msg)
        self._label.add_reference(address, ref_type, ref_address)

    @override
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
        msg: str
        if self._finalised:
            msg = "Already finalised"
            raise DisError(msg)
        self._label.add_offset_label(address, base, name=name, auto=auto)

    @override
    def generate_label(self, address: int, ref_type: RefType) -> str | None:
        """Generate name for label.

        :param address: address for label
        :type address: int
        :param ref_type: type of label
        :type ref_type: RefType
        :return: label name
        :rtype: str|None
        """
        if self._loader:
            return self._loader.generate_label(address, ref_type)
        return None

    @override
    def has_label(self, address: int) -> bool:
        """Check if label exists for address.

        :param address: label address
        :type address: int
        :return: label exists
        :rtype: bool
        """
        return self._label.has_label(address)

    @override
    def get_label(self, address: int) -> str | None:
        """Get first label for address.

        :param address: label address
        :type address: int
        :return: first label at address
        :rtype: str|None
        """
        return self._label.get_name(address)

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
        msg: str
        if self._finalised:
            msg = "Already finalised"
            raise DisError(msg)
        constant: ConstantABC = Constant(value, label=name)
        label: str | None = constant.label
        assert label is not None
        if label not in self.constants:
            self._label.add_name(label)
            self.constants[label] = constant
        return label

    @override
    def add_constant(self, constant: ConstantABC) -> None:
        """Add existing constant.

        :param constant: constant instance to add
        :type constant: ConstantABC
        """
        msg: str
        if self._finalised:
            msg = "Already finalised"
            raise DisError(msg)
        label: str | None = constant.label
        assert label is not None
        self._label.add_name(label)
        self.constants[label] = constant

    def emit(self) -> str:
        """Emit disassembly for all bytes."""
        msg: str
        address: int
        line: str
        out: list[str] = []
        if not self._finalised:
            msg = "Not finalised"
            raise DisError(msg)
        if self._loader:
            out.extend(self._loader.header_lines(self))
        if self.constants:
            out.append(";")
            out.extend(constant.emit(self) for constant in self.constants.values())
        label: Label
        name: str
        for label in self._label.get_label_constants():
            for name in label.all_names:
                line = self.emit_label_constant(name, label.value)
                out.append(self.format_header(line, label))
        start_address: int
        end_address: int
        for start_address, end_address in self._mem.get_regions():
            address = start_address
            was_data: bool = False
            while address < end_address:
                c: CfType = self._cf.get_cf(address)
                if not isinstance(c, CfABC):
                    msg = f"Unclassified address: 0x{address:04X}"
                    raise DisError(msg)
                if c.is_code:
                    if was_data:
                        out.append("")
                        was_data = False
                else:
                    was_data = True
                if self._loader:
                    out.extend(self._loader.pre_lines(address, self))
                for name in self._label.get_all_names(address):
                    line = self.format_label(name)
                    out.append(line)
                if self._loader:
                    out.extend(self._loader.mid_lines(address, self))
                out.extend(c.emit(self))
                if self._loader:
                    out.extend(self._loader.post_lines(address, self))
                for label in self._label.get_offset_labels(address):
                    for name in label.all_names:
                        line = self.emit_label_constant(name, label.value)
                        out.append(self.format_header(line, label))
                if self.config.notes and address in self.notes:
                    out.extend(f"; 0x{address:04X} {n}" for n in self.notes[address])
                if c.length > 1:
                    a: int
                    for a in range(address + 1, address + c.length):
                        if self.config.notes and a in self.notes:
                            out.extend(f"; 0x{a:04X} {n}" for n in self.notes[a])
                        if self._loader:
                            if self._loader.pre_lines(a, self):
                                msg = f"Got pre_lines for interior address: 0x{a:04X}"
                                raise DisError(msg)
                            if self._loader.mid_lines(a, self):
                                msg = f"Got mid_lines for interior address: 0x{a:04X}"
                                raise DisError(msg)
                            if self._loader.post_lines(a, self):
                                msg = f"Got post_lines for interior address: 0x{a:04X}"
                                raise DisError(msg)
                address += c.length
        if self._loader:
            out.extend(self._loader.footer_lines(self))
        out.append("")
        result: str = "\n".join(out)
        return result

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
        if self.config.hexdump:
            bc: list[bytes] = chunk_bytes(b, self.config.hex_bytes_per_line)
            line = hexdump(address, bc[0]) + " " + line.lstrip()
            if cf is not None and self.config.dump_cf:
                line = f"{line:80}; {cf}"
            out.append(line)
            out.extend(hexdump(address + i * self.config.hex_bytes_per_line, b) for i, b in enumerate(bc[1:], start=1))
        else:
            if cf is not None and self.config.dump_cf:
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
        if d is not None and self.config.dump_cf:
            if self.config.hexdump:
                # noinspection PyStringConversionWithoutDunderMethod
                line = f"{line:80}; {d}"
            else:
                # noinspection PyStringConversionWithoutDunderMethod
                line = f"{line:60}; {d}"
        return line
