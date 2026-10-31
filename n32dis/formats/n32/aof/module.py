"""AOF module."""

import datetime as dt
from collections import defaultdict
from operator import attrgetter
from pathlib import Path
from typing import ClassVar, override

from n32dis.binstream import BinaryStream
from n32dis.dis.base import DisRefABC, MemTypeFlag, ProcessorType, RefType
from n32dis.dis.commands import make_reloc
from n32dis.dis.n32.base import N32DisDataABC
from n32dis.formats.n32.aof.area import (
    AddressOffsetConstant,
    Area,
    BaseConstant,
    CodeArea,
    CommonArea,
    Import,
    ValueConstant,
)
from n32dis.formats.n32.aof.commands import (
    AreaCmd,
    AreaFlag,
    BaseCmd,
    Cmd,
    EntryCmd,
    HandlerCmd,
    HeaderFlag,
    LanguageCode,
    LinkCmd,
    LinkType,
    ModuleHeaderCmd,
    PosCmd,
    RelocCmd,
    RepeatStoreCmd,
    SBCmd,
    SBType,
    StoreCmd,
    SymbolCmd,
    SymbolType,
)
from n32dis.formats.n32.aof.link import (
    AreaEndLink,
    AreaLenLink,
    AreaLink,
    BaseLink,
    ConstLink,
    GlobalCodeLink,
    LocalCodeLink,
    SymbolLink,
)
from n32dis.formats.n32.aof.reloc import (
    AreaEndReloc,
    AreaLenReloc,
    AreaReloc,
    BaseReloc,
    ConstReloc,
    GlobalCodeReloc,
    LocalCodeReloc,
    SymbolReloc,
)
from n32dis.formats.n32.aof.sb import AbsoluteSB, AreaSB, BaseSB, SymbolSB
from n32dis.formats.n32.aof.symbol import AbsoluteSymbol, BaseSymbol, CodeSymbol, DataSymbol
from n32dis.formats.n32.aof.util import AOFError
from n32dis.util import emit, merge_regions, offset_sign, round_up

RELOC_DATA: bytes = b"\xde\xad\xbe\xef"
"""Reloc placeholder bytes."""

_MODULE_BASE: int = 0x1000


class Module(N32DisDataABC):
    """Class implementing single :class:`Module` of aof file."""

    # build mapping of command byte to class
    _cmd_map: ClassVar[dict[Cmd, type[BaseCmd]]] = {c.command: c for c in BaseCmd.__subclasses__()}

    def __init__(self) -> None:
        """Initialise new :class:`Module`."""
        self.commands: list[BaseCmd] = []
        """List of all commands in module."""
        self.areas: dict[int, Area] = {}
        """Dict of areas in module, keyed by area tag."""
        self.code_area: CodeArea | None = None
        """Code area of module."""
        self.common_areas: dict[str, CommonArea] = {}
        """Dict of common areas in module, keyed by area name."""
        self.case_sensitive: bool = False
        """If True symbol names are case-sensitive."""
        self.deferred: bool = False
        """If True symbol resolution will be deferred to rif loader."""
        self.name: str = ""
        """Unique name string for module.

        Can be blank. If not blank then must be unique across modules in a linking operation.
        """
        self.info: str = ""
        """General information string."""
        self.time: dt.datetime = dt.datetime.now()
        """Date of generation of module."""
        self.source: str | None = None
        """Source filename string of module."""
        self.language: LanguageCode | None = None
        """:class:`LanguageCode` field giving source language of module."""
        self.parsed: bool = False
        """When True command list of module has already been parsed."""
        self.symbols: dict[str, BaseSymbol] = {}
        """Dict of symbols in module, keyed by symbol name."""
        self.linktable: dict[int, BaseLink] = {}
        """Dict of linktable entries in module, keyed by external number."""
        self.imports: dict[str, Import] = {}
        """Dict of link and reloc imports in module, keyed by import name."""
        self.sb: BaseSB | None = None
        """SB type for module."""
        self.constants: dict[str, BaseConstant] = {}
        """Dict of constants in module, keyed by name."""
        self.offset_constants: dict[int, list[BaseConstant]] = defaultdict(list)
        """Dict of offset constants keyed by address."""
        self.data: bytearray = bytearray()
        """Module data."""
        self.data_type: bytearray = bytearray()
        """List of type of all module data."""
        self.relocs: dict[int, BaseReloc] = {}
        """Dict of relocs in module, keyed by address."""
        self.area_order: list[int] = []
        """Array of area tags in order of areas in memory."""
        self._base: int = _MODULE_BASE
        """Base of module data."""
        self.regions: list[tuple[int, int]] = []
        """List of data regions."""
        self.label_regions: list[tuple[int, int]] = []
        """List of valid label regions."""

    @override
    def __str__(self) -> str:
        return f"Module name:{self.name!r} commands:{len(self.commands)} areas:{len(self.areas)}"

    @property
    @override
    def processors(self) -> list[ProcessorType]:
        """Get supported processors for data.

        :return: list of processors
        :rtype: list[ProcessorType]
        """
        return [ProcessorType.N32]

    @override
    def has_data(self) -> bool:
        """Return if this file has data present.

        :return: file has data
        :rtype: bool
        """
        return len(self.data) > 0

    @override
    def add_data(self, base: int, *, data: bytes | None = None, file_path: Path | str | None = None) -> None:
        """Add a data file to memory.

        Either data or file_path should be provided, not both.

        :param base: load offset of data
        :type base: int
        :param data: bytes to use as data
        :type data: bytes, optional
        :param file_path: filename to read data from
        :type file_path: Path|str, optional
        """
        msg: str = "add_data not supported for AOF files."
        raise NotImplementedError(msg)

    def write(self, stream: BinaryStream) -> int:
        """Write all commands in module to given stream.

        :param stream: stream to write commands to
        :type stream: BinaryStream
        :return: count of bytes written
        :rtype: int
        """
        msg: str
        if not self.parsed:
            msg = "Not yet parsed"
            raise AOFError(msg)
        bytes_written: int = 0
        c: BaseCmd
        for c in self.commands:
            bytes_written += c.write(stream)
        return bytes_written

    def read(self, stream: BinaryStream) -> bool:
        """Identify commands in stream, add to commands list, and parse commands list.

        Will throw an exception if module already parsed.

        :param stream: stream containing file content
        :type stream: BinaryStream
        :return: True if at end of stream or file end command seen
        :rtype: bool
        """
        msg: str
        if self.parsed:
            msg = "Already parsed"
            raise AOFError(msg)
        c: Cmd | None = None
        while t := stream.peek(1):
            c = Cmd(t[0])
            assert c is not None
            self.commands.append(self._cmd_map[c].read(stream))
            if c in {Cmd.MODULE_END, Cmd.FILE_END}:
                break
        self.parse()
        return stream.eof() or c == Cmd.FILE_END

    def _add_constant(self, constant: BaseConstant | None) -> None:
        """Add constant to module.

        :param constant: constant class to add
        :type constant: BaseConstant
        """
        if constant is None:
            return
        label: str | None = constant.label
        assert label is not None
        if label not in self.constants:
            self.constants[label] = constant

    def _add_import(self, import_: Import | None) -> None:
        """Add import to module.

        :param import_: import class to add
        :type import_: Import
        """
        if import_ is None:
            return
        if import_.label not in self.imports:
            self.imports[import_.label] = import_

    @override
    def get_regions(self) -> list[tuple[int, int]]:
        """Get non-overlapping list of regions to disassemble.

        :return: list of regions
        :rtype: list[tuple[int,int]]
        """
        msg: str
        if not self.parsed:
            msg = "Not yet parsed"
            raise AOFError(msg)
        return self.regions

    def _add_region(self, address: int, count: int) -> None:
        """Add disassembly region.

        :param address: start address
        :type address: int
        :param count: length of region
        :type count: int
        """
        msg: str
        if count <= 0:
            msg = f"Bad count: {count}"
            raise IndexError(msg)
        end: int = address + count
        if not self.address_valid(address):
            msg = f"Address invalid: {address}"
            raise IndexError(msg)
        if not self.address_valid(end - 1):
            msg = f"Address invalid: {end - 1}"
            raise IndexError(msg)
        r: list[tuple[int, int]] = merge_regions([*self.regions, (address, end)])
        if len(r) > 1:
            msg = "Multiple disassembly regions not supported for AOF files"
            raise AOFError(msg)
        self.regions = r
        self.add_label_region(address, count)

    @override
    def add_label_region(self, address: int, count: int) -> None:
        """Add valid label region.

        :param address: start address
        :type address: int
        :param count: length of region
        :type count: int
        """
        msg: str
        if count <= 0:
            msg = f"Bad count: {count}"
            raise IndexError(msg)
        end: int = address + count
        if not self.address_valid(address):
            msg = f"Address invalid: {address}"
            raise IndexError(msg)
        if not self.address_valid(end - 1):
            msg = f"Address invalid: {end - 1}"
            raise IndexError(msg)
        self.label_regions = merge_regions([*self.label_regions, (address, address + count)])

    @override
    def update_references(self, d: DisRefABC) -> None:
        """Update references.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        msg: str
        if not self.parsed:
            msg = "Not yet parsed"
            raise AOFError(msg)
        area: Area
        for area in self.areas.values():
            area.update_references(d)
        symbol: BaseSymbol
        if "F_MAIN" in self.symbols and self.name in self.symbols:
            symbol = self.symbols[self.name]
            if isinstance(symbol, CodeSymbol) and symbol.offset == 0:
                # skip base of area code symbol in main f77 module
                symbol.skip_entry = True
        for symbol in self.symbols.values():
            symbol.update_references(d)
        link: BaseLink
        for link in self.linktable.values():
            link.update_references(d)
        if self.sb is not None:
            self.sb.update_references(d)
        n: str
        for n in self.constants:
            d.add_name(n)
        for n in self.imports:
            d.add_name(n)
        address: int
        reloc: BaseReloc
        for address, reloc in self.relocs.items():
            _ = make_reloc(d, address, reloc)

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
        msg: str
        if not self.parsed:
            msg = "Not yet parsed"
            raise AOFError(msg)
        area: Area
        offset: int
        try:
            area, offset = self.area_address(address)
        except IndexError:
            return f"l_{address:04X}"
        else:
            return area.generate_label(offset, ref_type)

    @override
    def make_constant(self, d: DisRefABC, value: int, *, name: str | None = None) -> str:
        """Make a constant with given value.

        :param d: disassembler instance
        :type d: DisRefABC
        :param value: constant value
        :type value: int
        :param name: constant name or None to generate name
        :type name: str, optional
        :return: new constant
        :rtype: str
        """
        constant: BaseConstant = ValueConstant(value, label=name)
        label: str | None = constant.label
        assert label is not None
        if label not in self.constants:
            d.add_name(label)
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
        if not self.parsed:
            msg = "Not yet parsed"
            raise AOFError(msg)
        constant: BaseConstant = AddressOffsetConstant(offset, base=address)
        self.offset_constants[address].append(constant)

    def area_address(self, address: int) -> tuple[Area, int]:
        """Return tuple of Area and offset for given absolute address.

        :param address: absolute address
        :type address: int
        :return: tuple of Area and offset
        :rtype: (Area, int)
        """
        msg: str
        if not self.parsed:
            msg = "Not yet parsed"
            raise AOFError(msg)
        area_tag: int
        for area_tag in self.area_order:
            area: Area = self.areas[area_tag]
            offset: int | None = area.offset(address)
            if offset is not None:
                return area, offset
        msg = f"Area not found for address: {address}"
        raise IndexError(msg)

    def _data_offset(self, address: int) -> int:
        """Return offset of address in data.

        :param address: absolute address
        :type address: int
        :return: data offset
        :rtype: int
        """
        msg: str
        offset: int = address - self._base
        if offset < 0 or offset >= len(self.data):
            msg = f"Address outside data: {address}"
            raise IndexError(msg)
        return offset

    @override
    def address_valid(self, address: int) -> bool:
        """Check if address is valid for processor.

        :param address: address to check
        :type address: int
        :return: address is valid
        :rtype: bool
        """
        return 0 <= address < 0x1_0000_0000

    @override
    def data_address_valid(self, address: int) -> bool:
        """Check if address is valid for data.

        :param address: address
        :type address: int
        :return: address is valid
        :rtype: bool
        """
        msg: str
        if not self.parsed:
            msg = "Not yet parsed"
            raise AOFError(msg)
        return any(start <= address < end for start, end in self.regions)

    @override
    def label_address_valid(self, address: int) -> bool:
        """Check if address is valid for label.

        :param address: address to check
        :type address: int
        :return: address is valid
        :rtype: bool
        """
        msg: str
        if not self.parsed:
            msg = "Not yet parsed"
            raise AOFError(msg)
        return any(start <= address < end for start, end in self.label_regions)

    @override
    def get_byte(self, address: int) -> int:
        """Get single byte of module data.

        :param address: address to read
        :type address: int
        :return: data at address
        :rtype: int
        """
        msg: str
        if not self.parsed:
            msg = "Not yet parsed"
            raise AOFError(msg)
        offset: int = self._data_offset(address)
        return self.data[offset]

    @override
    def get_bytes(self, address: int, count: int) -> bytes:
        """Get range of bytes of module data.

        :param address: address to start read
        :type address: int
        :param count: count of bytes to read
        :type count: int
        :return: data at address
        :rtype: bytes
        """
        msg: str
        if not self.parsed:
            msg = "Not yet parsed"
            raise AOFError(msg)
        if count <= 0:
            msg = f"Bad count: {count}"
            raise IndexError(msg)
        offset: int = self._data_offset(address)
        return bytes(self.data[offset : offset + count])

    @override
    def get_memtype(self, address: int) -> MemTypeFlag:
        """Get memory type for address.

        :param address: address
        :type address: int
        :return: memory type
        :rtype: MemTypeFlag
        """
        msg: str
        if not self.parsed:
            msg = "Not yet parsed"
            raise AOFError(msg)
        offset: int = self._data_offset(address)
        return MemTypeFlag(self.data_type[offset])

    @override
    def get_ext_address(self, ext_no: int, address: int, d: DisRefABC, offset: int = 0) -> int | None:
        """Get address for given ext_no and offset.

        :param ext_no: ext_no
        :type ext_no: int
        :param address: source address
        :type address: int
        :param d: disassembler reference
        :type d: DisRefABC
        :param offset: ext_no offset
        :type offset: int, optional
        :return: address
        :rtype: int|None
        """
        msg: str
        if ext_no not in self.linktable:
            msg = f"Invalid ext_no: {ext_no}"
            raise AOFError(msg)
        return self.linktable[ext_no].get_address(offset)

    @override
    def get_ext_label(self, ext_no: int, address: int, d: DisRefABC) -> str | None:
        """Get label for given ext_no.

        :param ext_no: ext_no
        :type ext_no: int
        :param address: source address
        :type address: int
        :param d: disassembler reference
        :type d: DisRefABC
        :return: label
        :rtype: str|None
        """
        msg: str
        if ext_no not in self.linktable:
            msg = f"Invalid ext_no: {ext_no}"
            raise AOFError(msg)
        return self.linktable[ext_no].get_label(d)

    @override
    def get_sb_address(self, offset: int, address: int, d: DisRefABC) -> int | None:
        """Get address for given SB offset.

        :param offset: SB offset
        :type offset: int
        :param address: source address
        :type address: int
        :param d: disassembler reference
        :type d: DisRefABC
        :return: address
        :rtype: int|None
        """
        if self.sb is None:
            return None
        return self.sb.get_address(offset)

    @override
    def get_sb_label(self, address: int, d: DisRefABC) -> str | None:
        """Get label for SB.

        :param address: source address
        :type address: int
        :param d: disassembler reference
        :type d: DisRefABC
        :return: label
        :rtype: str|None
        """
        if self.sb is None:
            return None
        return self.sb.get_label()

    @override
    def header_lines(self, d: DisRefABC) -> list[str]:
        """Get header lines.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: list of header lines
        :rtype: list[str]
        """
        out: list[str] = [
            emit("MODULE", self.name),
            f"; {self.time:%Y-%m-%d %H:%M:%S}",
        ]
        if self.source:
            out.append(f"; source: {self.source}")
        if self.language:
            out.append(f"; language: {self.language.name}")
        if self.info:
            out.append(f"; {self.info}")
        out.extend(i.emit(d) for i in self.imports.values())
        out.extend(i.emit(d) for i in self.symbols.values())
        out.extend(i.emit(d) for i in self.areas.values())
        if self.sb is not None:
            out.append(self.sb.emit(d))
        if self.linktable:
            out.append(";")
            out.append("; link table")
            out.extend(self.linktable[i].emit(d) for i in sorted(self.linktable))
        if self.constants:
            out.append(";")
            out.extend(i.emit(d) for i in self.constants.values())
        return out

    @override
    def footer_lines(self, d: DisRefABC) -> list[str]:
        """Get footer lines.

        :param d: disassembler instance
        :type d: DisRefABC
        :return list of footer lines
        :rtype: list[str]
        """
        out: list[str] = []
        area_tag: int
        for area_tag in self.area_order:
            area = self.areas[area_tag]
            if area.size == 0:
                # output any unused areas
                out.extend(area.pre_lines(offset=0, d=d))
                out.extend(area.mid_lines(offset=0, d=d))
                out.extend(area.post_lines(offset=0, d=d))
        out.append(";")
        out.append(emit("END"))
        return out

    @override
    def pre_lines(self, address: int, d: DisRefABC) -> list[str]:
        """Get before label lines for given address.

        :param address: address
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: list of before label lines
        :rtype: list[str]
        """
        area: Area
        offset: int
        try:
            area, offset = self.area_address(address)
        except IndexError:
            return []
        else:
            return area.pre_lines(offset, d)

    @override
    def mid_lines(self, address: int, d: DisRefABC) -> list[str]:
        """Get after label lines for given address.

        :param address: address
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: list of after label lines
        :rtype: list[str]
        """
        area: Area
        offset: int
        try:
            area, offset = self.area_address(address)
        except IndexError:
            return []
        else:
            return area.mid_lines(offset, d)

    @override
    def post_lines(self, address: int, d: DisRefABC) -> list[str]:
        """Get postfix lines for given address.

        :param address: address
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: list of postfix lines
        :rtype: list[str]
        """
        out: list[str] = []
        if address in self.offset_constants:
            out.extend(c.emit(d) for c in sorted(self.offset_constants[address], key=attrgetter("offset")))
        area: Area
        offset: int
        try:
            area, offset = self.area_address(address)
        except IndexError:
            pass
        else:
            out.extend(area.post_lines(offset, d))
        return out

    @override
    def emit_constant(self, d: DisRefABC, name: str, value: str) -> str:
        """Emit constant.

        :param d: disassembler instance
        :type d: DisRefABC
        :param name: constant name
        :type name: str
        :param value: constant value
        :type value: str
        :return: constant string
        :rtype: str
        """
        _ = d
        return emit("EQU", value, name)

    @override
    def emit_offset_constant(self, d: DisRefABC, address: int, offset: int) -> str:
        """Emit offset constant.

        :param d: disassembler instance
        :type d: DisRefABC
        :param address: base address
        :type address: int
        :param offset: constant offset
        :type offset: int
        :return: constant string
        :rtype: str
        """
        base_label: str | None = d.get_label(address)
        label: str | None = d.get_label(address + offset)
        assert base_label is not None
        assert label is not None
        return emit("EQU", f"{base_label}{offset_sign(offset)}", label)

    @override
    def emit_label_constant(self, d: DisRefABC, name: str, address: int) -> str:
        """Emit constant.

        :param d: disassembler instance
        :type d: DisRefABC
        :param name: constant name
        :type name: str
        :param address: constant value
        :type address: int
        :return: constant string
        :rtype: str
        """
        _ = d
        value: str = f":{address:04X}"
        return emit("EQU", value, name)

    def parse(self) -> None:
        """Parse all commands from command list in module.

        Will throw an exception if module already parsed.
        """
        msg: str
        if self.parsed:
            msg = "Already parsed"
            raise AOFError(msg)
        self._process_header()
        self._process_areas()
        self._process_full()
        self.parsed = True

    def _process_header(self) -> None:
        msg: str
        seen_header: bool = False
        cmd: BaseCmd
        for cmd in filter(lambda c: c.command == Cmd.MODULE_HEADER, self.commands):
            assert isinstance(cmd, ModuleHeaderCmd)
            if seen_header:
                msg = "Multiple module header commands"
                raise AOFError(msg)
            self.name = cmd.name
            self.info = cmd.info
            time: dt.datetime = dt.datetime.fromisoformat(cmd.time)
            if time.year < 1970:
                time = time.replace(year=time.year + 100)
            self.time = time
            if HeaderFlag.SOURCE in cmd.flags:
                assert cmd.source is not None
                self.source = cmd.source
            if HeaderFlag.LANGUAGE in cmd.flags:
                assert cmd.language is not None
                self.language = cmd.language
            self.case_sensitive = HeaderFlag.CASE in cmd.flags
            self.deferred = HeaderFlag.DEFERRED in cmd.flags
            seen_header = True

    def _process_areas(self) -> None:
        msg: str
        area: Area
        i: int
        area_tag: int
        cmd: BaseCmd
        for area_tag, cmd in enumerate(filter(lambda c: c.command == Cmd.AREA, self.commands), start=1):
            assert isinstance(cmd, AreaCmd)
            flags: AreaFlag = cmd.flags & ~AreaFlag.OPT_ONLY
            if AreaFlag.CODE in flags:
                area = CodeArea(area_tag, flags, cmd.name, cmd.align, cmd.size)
                assert isinstance(area, CodeArea)
                if self.code_area is not None:
                    msg = "Multiple code areas"
                    raise AOFError(msg)
                self.code_area = area
            elif AreaFlag.COMMON in flags:
                area = CommonArea(area_tag, flags, cmd.name, cmd.align, cmd.size)
                assert isinstance(area, CommonArea)
                if area.name in self.common_areas:
                    msg = f"Duplicate common area: {area.name!r}"
                    raise AOFError(msg)
                self.common_areas[area.name] = area
            else:
                area = Area(area_tag, flags, cmd.name, cmd.align, cmd.size)
            self.areas[area_tag] = area
        total_size: int = 0
        current_base: int = self._base
        align_ranges: list[range] = []
        for area in sorted(self.areas.values(), key=attrgetter("order", "area_tag")):
            self.area_order.append(area.area_tag)
            if area.size:
                new_base: int = round_up(current_base, max(area.align, 0x100))
                if new_base != current_base:
                    align_ranges.append(range(current_base, new_base))
                    total_size += new_base - current_base
                    current_base = new_base
                area.set_base(current_base)
                current_base += area.size
                total_size += area.size
        self.data = bytearray(total_size)
        self.data_type = bytearray(total_size)
        if total_size:
            self._add_region(self._base, total_size)
        r: range
        for r in align_ranges:
            for i in r:
                self.data_type[i - self._base] |= MemTypeFlag.ALIGN
        if self.code_area is not None:
            data_offset: int = self._data_offset(self.code_area.address(0))
            for i in range(data_offset, data_offset + self.code_area.size):
                self.data_type[i] |= MemTypeFlag.CODE

    def _process_full(self) -> None:
        msg: str
        cur_area: Area | None = self.areas.get(1)
        cur_offset: int = 0
        cmd: BaseCmd
        for cmd in self.commands:
            match cmd:
                case EntryCmd():
                    if self.code_area is None:
                        msg = "EntryCmd found with no code area"
                        raise AOFError(msg)
                    self.code_area.set_entry(cmd.offset)
                case HandlerCmd():
                    if self.code_area is None:
                        msg = "HandlerCmd found with no code area"
                        raise AOFError(msg)
                    self.code_area.set_handler(cmd.offset)
                case SBCmd():
                    if self.code_area is None:
                        msg = "SBCmd found with no code area"
                        raise AOFError(msg)
                    self._process_sb(cmd)
                case SymbolCmd():
                    self._process_symbol(cmd)
                case LinkCmd():
                    self._process_link(cmd)
                case PosCmd():
                    cur_area = self.areas.get(cmd.area_tag)
                    cur_offset = cmd.offset
                    if cur_area is None:
                        msg = f"PosCmd found with invalid area_tag: {cmd.area_tag}"
                        raise AOFError(msg)
                case StoreCmd():
                    if cur_area is None:
                        msg = "StoreCmd found with no valid area"
                        raise AOFError(msg)
                    self._store(cur_area, cmd.data, cur_offset)
                    cur_offset += len(cmd.data)
                case RepeatStoreCmd():
                    if cur_area is None:
                        msg = "RepeatStoreCmd found with no valid area"
                        raise AOFError(msg)
                    self._store(cur_area, cmd.data * cmd.count, cur_offset)
                    cur_offset += len(cmd.data) * cmd.count
                case RelocCmd():
                    if cur_area is None:
                        msg = "RelocCmd found with no valid area"
                        raise AOFError(msg)
                    self._process_reloc(cur_area, cur_offset, cmd)
                    self._store(cur_area, RELOC_DATA, cur_offset, MemTypeFlag.RELOC)
                    cur_offset += 4
                case _:
                    pass

    def _store(self, area: Area, data: bytes, offset: int, type_: MemTypeFlag | None = None) -> None:
        msg: str
        if type_ is None:
            type_ = MemTypeFlag(0)
        assert type_ is not None
        if not (area.offset_valid(offset) and area.offset_valid(offset + len(data) - 1)):
            msg = f"Store outside area: {offset}"
            raise AOFError(msg)
        data_offset: int = self._data_offset(area.address(offset))
        self.data[data_offset : data_offset + len(data)] = data
        i: int
        for i in range(data_offset, data_offset + len(data)):
            self.data_type[i] |= MemTypeFlag.INIT | type_

    def _process_sb(self, cmd: SBCmd) -> None:
        msg: str
        sb: BaseSB
        match cmd.mode:
            case SBType.CONSTANT:
                sb = AbsoluteSB(cmd.offset)
            case SBType.AREA:
                assert cmd.area_tag is not None
                area: Area | None = self.areas.get(cmd.area_tag)
                if area is None:
                    msg = f"Area DEFSB with invalid area_tag: {cmd.area_tag}"
                    raise AOFError(msg)
                sb = AreaSB(cmd.offset, area=area)
            case SBType.SYMBOL:
                assert cmd.module is not None
                assert cmd.symbol is not None
                sb = SymbolSB(cmd.offset, module=cmd.module, symbol=cmd.symbol)
        self._add_import(sb.import_)
        self._add_constant(sb.constant)
        if self.sb is not None:
            msg = "Multiple SBCmd found"
            raise AOFError(msg)
        self.sb = sb

    def _process_symbol(self, cmd: SymbolCmd) -> None:
        msg: str
        symbol: BaseSymbol
        area: Area | None
        type_info: bytes | None = None
        if cmd.sym_type in {SymbolType.ABS_T, SymbolType.DATA_T, SymbolType.CODE_T}:
            type_info = cmd.type_info
        match cmd.sym_type:
            case SymbolType.CODE | SymbolType.CODE_T:
                area = self.code_area
                if area is None:
                    msg = "Code symbol with no code area"
                    raise AOFError(msg)
                assert isinstance(area, CodeArea)
                if not area.offset_valid(cmd.offset):
                    msg = f"Code symbol with offset outside code area: {cmd.offset}"
                    raise AOFError(msg)
                symbol = CodeSymbol(cmd.offset, cmd.name, type_info=type_info, area=area)
            case SymbolType.DATA | SymbolType.DATA_T:
                assert cmd.area_tag is not None
                area = self.areas.get(cmd.area_tag)
                if area is None:
                    msg = f"Data symbol with invalid area_tag: {cmd.area_tag}"
                    raise AOFError(msg)
                symbol = DataSymbol(cmd.offset, cmd.name, type_info=type_info, area=area)
            case SymbolType.ABS | SymbolType.ABS_T:
                symbol = AbsoluteSymbol(cmd.offset, cmd.name, type_info=type_info)
        self._add_constant(symbol.constant)
        if cmd.name in self.symbols:
            msg = f"Duplicate symbol name: {cmd.name!r}"
            raise AOFError(msg)
        self.symbols[cmd.name] = symbol

    def _process_link(self, cmd: LinkCmd) -> None:
        msg: str
        area: Area | None
        link: BaseLink
        match cmd.mode:
            case LinkType.CONST:
                assert cmd.offset is not None
                link = ConstLink(cmd.ext_no, cmd.offset)
            case LinkType.AREA:
                assert cmd.area_tag is not None
                assert cmd.offset is not None
                area = self.areas.get(cmd.area_tag)
                if area is None:
                    msg = f"Area link with invalid area_tag: {cmd.area_tag}"
                    raise AOFError(msg)
                link = AreaLink(cmd.ext_no, cmd.offset, area=area)
            case LinkType.SYMBOL:
                assert cmd.module is not None
                assert cmd.symbol is not None
                assert cmd.offset is not None
                assert cmd.offset == 0
                # not sure how offset != 0 is handled for link table imports
                link = SymbolLink(cmd.ext_no, cmd.offset, module=cmd.module, symbol=cmd.symbol)
            case LinkType.GCODE:
                assert cmd.module is not None
                assert cmd.symbol is not None
                link = GlobalCodeLink(cmd.ext_no, offset=0, module=cmd.module, symbol=cmd.symbol)
            case LinkType.LCODE:
                assert cmd.offset is not None
                area = self.code_area
                if area is None:
                    msg = "Local code link with no code area"
                    raise AOFError(msg)
                assert isinstance(area, CodeArea)
                link = LocalCodeLink(cmd.ext_no, cmd.offset, area=area)
            case LinkType.LEN:
                assert cmd.area_tag is not None
                assert cmd.offset is not None
                area = self.areas.get(cmd.area_tag)
                if area is None:
                    msg = f"Area length link with invalid area_tag: {cmd.area_tag}"
                    raise AOFError(msg)
                link = AreaLenLink(cmd.ext_no, cmd.offset, area=area)
            case LinkType.END:
                assert cmd.area_tag is not None
                assert cmd.offset is not None
                area = self.areas.get(cmd.area_tag)
                if area is None:
                    msg = f"Area end link with invalid area_tag: {cmd.area_tag}"
                    raise AOFError(msg)
                link = AreaEndLink(cmd.ext_no, cmd.offset, area=area)
        self._add_import(link.import_)
        self._add_constant(link.constant)
        if cmd.ext_no in self.linktable:
            msg = f"Duplicate link ext_no: {cmd.ext_no}"
            raise AOFError(msg)
        self.linktable[cmd.ext_no] = link

    def _process_reloc(self, reloc_area: Area, reloc_offset: int, cmd: RelocCmd) -> None:
        msg: str
        area: Area | None
        reloc: BaseReloc
        match cmd.mode:
            case LinkType.CONST:
                assert cmd.offset is not None
                reloc = ConstReloc(reloc_area, reloc_offset, cmd.offset)
            case LinkType.AREA:
                assert cmd.area_tag is not None
                assert cmd.offset is not None
                area = self.areas.get(cmd.area_tag)
                if area is None:
                    msg = f"Area reloc with invalid area_tag: {cmd.area_tag}"
                    raise AOFError(msg)
                reloc = AreaReloc(reloc_area, reloc_offset, cmd.offset, area=area)
            case LinkType.SYMBOL:
                assert cmd.module is not None
                assert cmd.symbol is not None
                assert cmd.offset is not None
                reloc = SymbolReloc(reloc_area, reloc_offset, cmd.offset, module=cmd.module, symbol=cmd.symbol)
            case LinkType.GCODE:
                assert cmd.module is not None
                assert cmd.symbol is not None
                reloc = GlobalCodeReloc(reloc_area, reloc_offset, offset=0, module=cmd.module, symbol=cmd.symbol)
            case LinkType.LCODE:
                assert cmd.offset is not None
                area = self.code_area
                if area is None:
                    msg = "Local code reloc with no code area"
                    raise AOFError(msg)
                assert isinstance(area, CodeArea)
                reloc = LocalCodeReloc(reloc_area, reloc_offset, cmd.offset, area=area)
            case LinkType.LEN:
                assert cmd.area_tag is not None
                assert cmd.offset is not None
                area = self.areas.get(cmd.area_tag)
                if area is None:
                    msg = f"Area length reloc with invalid area_tag: {cmd.area_tag}"
                    raise AOFError(msg)
                reloc = AreaLenReloc(reloc_area, reloc_offset, cmd.offset, area=area)
            case LinkType.END:
                assert cmd.area_tag is not None
                assert cmd.offset is not None
                area = self.areas.get(cmd.area_tag)
                if area is None:
                    msg = f"Area end reloc with invalid area_tag: {cmd.area_tag}"
                    raise AOFError(msg)
                reloc = AreaEndReloc(reloc_area, reloc_offset, cmd.offset, area=area)
        self._add_import(reloc.import_)
        self._add_constant(reloc.constant)
        address: int = reloc_area.address(reloc_offset)
        if address in self.relocs:
            msg = f"Duplicate reloc address: 0x{address:04X}"
            raise AOFError(msg)
        self.relocs[address] = reloc
