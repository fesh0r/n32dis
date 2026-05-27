"""AOF module."""

import datetime as dt
from collections import defaultdict
from operator import attrgetter
from typing import ClassVar, override

from n32dis.binstream import BinaryStream
from n32dis.dis.dis import MemTypeFlag, ProcessorType, RelocABC
from n32dis.dis.dis_n32 import ALIGN_STR, N32DisDataABC
from n32dis.util import cn, emit, round_up

from .commands import (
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
from .util import AOFError, full_sym, offset_label, offset_sign

RELOC_DATA: bytes = b"\xde\xad\xbe\xef"
"""Reloc placeholder bytes."""

_MODULE_BASE: int = 0x1000


class Module(N32DisDataABC):
    """Class implementing single :class:`Module` of aof file."""

    # build mapping of command byte to class
    # noinspection PyClassVar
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
        self.data: bytearray = bytearray()
        """Module data."""
        self.data_type: bytearray = bytearray()
        """List of type of all module data."""
        self.area_order: list[int] = []
        """Array of area tags in order of areas in memory."""
        self._base: int = _MODULE_BASE
        """Base of module data."""
        self._all_names: set[str] = set()
        """Set of all names in use in module, used for duplicate detection."""
        self._label_address: dict[str, int] = {}
        """Dict of label addresses keyed by name, used for label lookup."""

    @override
    def __str__(self) -> str:
        return f"Module name:{self.name!r} commands:{len(self.commands)} areas:{len(self.areas)}"

    @property
    @override
    def processor(self) -> ProcessorType:
        """Get processor type for data.

        :return: processor
        :rtype: ProcessorType
        """
        return ProcessorType.N32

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
            self.commands.append(Module._cmd_map[c].read(stream))
            if c in {Cmd.MODULE_END, Cmd.FILE_END}:
                break
        self.parse()
        return stream.eof() or c == Cmd.FILE_END

    def name_exists(self, name: str) -> bool:
        """Check if name exists in module.

        :param name: name to check
        :type name: str
        :return: does name already exist
        :rtype: bool
        """
        return name in self._all_names

    def add_name(self, name: str, *, force: bool = False) -> None:
        """Add name to use list.

        :param name: name to add
        :type name: str
        :param force: allow already exists
        :type force: bool, optional
        """
        msg: str
        if name in self._all_names:
            if force:
                return
            msg = f"Duplicate name: {name!r}"
            raise AOFError(msg)
        self._all_names.add(name)

    def add_constant(self, constant: "BaseConstant | None", *, force: bool = False) -> None:
        """Add constant to module.

        :param constant: constant class to add
        :type constant: BaseConstant
        :param force: allow already exists
        :type force: bool, optional
        """
        if constant is None:
            return
        if constant.label not in self.constants:
            self.add_name(constant.label, force=force)
            self.constants[constant.label] = constant

    def add_import(self, import_: "Import | None", *, force: bool = False) -> None:
        """Add import to module.

        :param import_: import class to add
        :type import_: Import
        :param force: allow already exists
        :type force: bool, optional
        """
        if import_ is None:
            return
        if import_.label not in self.imports:
            self.add_name(import_.label, force=force)
            self.imports[import_.label] = import_

    def add_label_address(self, name: str, address: int) -> None:
        """Add label to label_address.

        :param name: label name
        :type name: str
        :param address: label address
        :type address: int
        """
        self._label_address[name] = address

    @property
    @override
    def base(self) -> int:
        """Get base address of data.

        :return: base address
        :rtype: int
        """
        msg: str
        if not self.parsed:
            msg = "Not yet parsed"
            raise AOFError(msg)
        return self._base

    @property
    @override
    def length(self) -> int:
        """Get length of data.

        :return: data length
        :rtype: int
        """
        msg: str
        if not self.parsed:
            msg = "Not yet parsed"
            raise AOFError(msg)
        return len(self.data)

    @override
    def has_label(self, address: int) -> bool:
        """Check if label exists for address.

        :param address: label address
        :type address: int
        :return: label exists
        :rtype: bool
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
            return False
        return offset in area.labels or offset == 0

    @override
    def get_label(self, address: int) -> str | None:
        """Get first label for address.

        :param address: label address
        :type address: int
        :return: first label at address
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
            return None
        if offset in area.labels and len(area.labels[offset]):
            return area.labels[offset][0]
        return None

    @override
    def get_all_labels(self, address: int) -> list[str]:
        """Get all labels for address.

        :param address: label address
        :type address: int
        :return: list of labels at address
        :rtype: list[str]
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
            return []
        return area.labels.get(offset, [])

    @override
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
        if not self.parsed:
            msg = "Not yet parsed"
            raise AOFError(msg)
        area: Area
        offset: int
        area, offset = self.area_address(address)
        return area.make_label(offset, name=name, code_label=code_label)

    @override
    def get_label_address(self, label: int | str, *, name: str | None = None) -> int:
        """Get address for label or address.

        If no label exists for address and name is provided will create one.

        :param label: address or label
        :type label: int|str
        :param name: new label name
        :type name: str, optional
        :return: address
        :rtype: int
        """
        msg: str
        address: int
        if isinstance(label, str):
            if label not in self._label_address:
                msg = f"Invalid label: {label!r}"
                raise AOFError(msg)
            address = self._label_address[label]
        else:
            address = label
        if name is not None:
            _ = self.make_label(address, name=name)
        return address

    @override
    def make_constant(self, value: int, *, name: str | None = None, force: bool = False) -> str:
        """Make a constant with given value.

        :param value: constant value
        :type value: int
        :param name: constant name or None to generate name
        :type name: str, optional
        :param force: force creation of constant
        :type force: bool, optional
        :return: new constant
        :rtype: str
        """
        constant: BaseConstant = ValueConstant(value, label=name)
        self.add_constant(constant, force=force)
        return constant.label

    @override
    def make_offset(self, base: str, offset: int, *, name: str | None = None, force: bool = False) -> str:
        """Make a offset constant with given value.

        :param base: constant base
        :type base: str
        :param offset: constant offset
        :type offset: int
        :param name: constant name or None to generate name
        :type name: str, optional
        :param force: force creation of constant
        :type force: bool, optional
        :return: new constant
        :rtype: str
        """
        _ = self.get_label_address(base)
        constant: BaseConstant = OffsetConstant(offset, base=base, label=name)
        self.add_constant(constant, force=force)
        return constant.label

    @override
    def get_entry_points(self) -> list[int]:
        """Get list of entry points.

        :return: list of entry points
        :rtype: list[int]
        """
        msg: str
        if not self.parsed:
            msg = "Not yet parsed"
            raise AOFError(msg)
        entries: set[int] = set()
        if self.code_area is not None:
            if self.code_area.entry is not None:
                entries.add(self.code_area.address(self.code_area.entry))
            if self.code_area.handler is not None:
                entries.add(self.code_area.address(self.code_area.handler))
            address: int | None
            symbol: BaseSymbol
            for symbol in self.symbols.values():
                if isinstance(symbol, CodeSymbol):
                    if symbol.name == self.name and symbol.offset == 0 and "F_MAIN" in self.code_area.symbols:
                        # skip base of area code symbol in main f77 module
                        continue
                    address = symbol.get_address()
                    if address is not None:
                        entries.add(address)
            link: BaseLink
            for link in self.linktable.values():
                if isinstance(link, LocalCodeLink):
                    address = link.get_address(0)
                    if address is not None:
                        entries.add(address)
            area: Area
            for area in self.areas.values():
                reloc: BaseReloc
                for reloc in area.relocs.values():
                    if isinstance(reloc, LocalCodeReloc):
                        address = reloc.get_address()
                        if address is not None:
                            entries.add(address)
        return sorted(entries, reverse=True)

    @override
    def get_relocs(self) -> dict[int, RelocABC]:
        """Get relocs.

        :return: dict of relocs
        :rtype: dict[int, RelocABC]
        """
        msg: str
        if not self.parsed:
            msg = "Not yet parsed"
            raise AOFError(msg)
        out: dict[int, RelocABC] = {}
        area: Area
        for area in self.areas.values():
            offset: int
            reloc: BaseReloc
            for offset, reloc in area.relocs.items():
                out[area.address(offset)] = reloc
        return out

    def area_address(self, address: int) -> "tuple[Area, int]":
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
        for area_tag in self.area_order:
            area: Area = self.areas[area_tag]
            offset: int | None = area.offset(address)
            if offset is not None:
                return area, offset
        msg = f"Area not found for address: {address}"
        raise IndexError(msg)

    @override
    def data_offset(self, address: int) -> int:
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
        """Check if address is valid.

        :param address: address to check
        :type address: int
        :return: address is valid
        :rtype: bool
        """
        msg: str
        if not self.parsed:
            msg = "Not yet parsed"
            raise AOFError(msg)
        try:
            _ = self.data_offset(address)
        except IndexError:
            return False
        return True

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
        offset: int = self.data_offset(address)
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
        offset: int = self.data_offset(address)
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
        offset: int = self.data_offset(address)
        return MemTypeFlag(self.data_type[offset])

    @override
    def get_ext_address(self, ext_no: int, offset: int) -> int | None:
        """Get address for given ext_no and offset.

        :param ext_no: ext_no
        :type ext_no: int
        :param offset: ext_no offset
        :type offset: int
        :return: address
        :rtype: int|None
        """
        msg: str
        if ext_no not in self.linktable:
            msg = f"Invalid ext_no: {ext_no}"
            raise AOFError(msg)
        return self.linktable[ext_no].get_address(offset)

    @override
    def get_ext_label(self, ext_no: int) -> str | None:
        """Get label for given ext_no.

        :param ext_no: ext_no
        :type ext_no: int
        :return: label
        :rtype: str|None
        """
        msg: str
        if ext_no not in self.linktable:
            msg = f"Invalid ext_no: {ext_no}"
            raise AOFError(msg)
        return self.linktable[ext_no].get_label()

    @override
    def get_sb_address(self, offset: int) -> int | None:
        """Get address for given SB offset.

        :param offset: SB offset
        :type offset: int
        :return: address
        :rtype: int|None
        """
        if self.sb is None:
            return None
        return self.sb.get_address(offset)

    @override
    def get_sb_label(self) -> str | None:
        """Get label for SB.

        :return: label
        :rtype: str|None
        """
        if self.sb is None:
            return None
        return self.sb.get_label()

    @override
    def header_lines(self, *, debug: bool = False) -> list[str]:
        """Get header lines.

        :param debug: include debug info
        :type debug: bool, optional
        :return: list of header lines
        :rtype: list[str]
        """
        line: str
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
        import_: Import
        for import_ in self.imports.values():
            line = import_.emit()
            if debug:
                line = f"{line:60}; {import_}"
            out.append(line)
        symbol: BaseSymbol
        for symbol in self.symbols.values():
            line = symbol.emit()
            if debug:
                line = f"{line:60}; {symbol}"
            out.append(line)
        area: Area
        for area in self.areas.values():
            line = area.emit()
            if debug:
                line = f"{line:60}; {area}"
            out.append(line)
        if self.sb is not None:
            line = self.sb.emit()
            if debug:
                line = f"{line:60}; {self.sb}"
            out.append(line)
        if self.linktable:
            out.append(";")
            out.append("; link table")
            for ext_no in sorted(self.linktable):
                entry: BaseLink = self.linktable[ext_no]
                line = f"; EXT({ext_no}) {entry.get_label()}"
                if debug:
                    line = f"{line:60}; {entry}"
                out.append(line)
        if self.constants:
            out.append(";")
            constant: BaseConstant
            for constant in self.constants.values():
                line = constant.emit()
                if debug:
                    line = f"{line:60}; {constant}"
                out.append(line)
        return out

    @override
    def footer_lines(self, *, debug: bool = False) -> list[str]:
        """Get footer lines.

        :param debug: include debug info
        :type debug: bool, optional
        :return list of footer lines
        :rtype: list[str]
        """
        out: list[str] = []
        for area_tag in self.area_order:
            area = self.areas[area_tag]
            if area.size == 0:
                # output any unused areas
                out.extend(area.pre_lines(0, debug=debug))
                out.extend(area.mid_lines(0, debug=debug))
                out.extend(area.post_lines(0, debug=debug))
        out.append(";")
        out.append(emit("END"))
        return out

    @override
    def pre_lines(self, address: int, *, debug: bool = False) -> list[str]:
        """Get before label lines for given address.

        :param address: address
        :type address: int
        :param debug: include debug info
        :type debug: bool, optional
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
            return area.pre_lines(offset, debug=debug)

    @override
    def mid_lines(self, address: int, *, debug: bool = False) -> list[str]:
        """Get after label lines for given address.

        :param address: address
        :type address: int
        :param debug: include debug info
        :type debug: bool, optional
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
            return area.mid_lines(offset, debug=debug)

    @override
    def post_lines(self, address: int, *, debug: bool = False) -> list[str]:
        """Get postfix lines for given address.

        :param address: address
        :type address: int
        :param debug: include debug info
        :type debug: bool, optional
        :return: list of postfix lines
        :rtype: list[str]
        """
        area: Area
        offset: int
        try:
            area, offset = self.area_address(address)
        except IndexError:
            return []
        else:
            return area.post_lines(offset, debug=debug)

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
        for area_tag, cmd in enumerate(filter(lambda c: c.command == Cmd.AREA, self.commands), start=1):
            assert isinstance(cmd, AreaCmd)
            flags: AreaFlag = cmd.flags & ~AreaFlag.OPT_ONLY
            area: Area
            if AreaFlag.CODE in flags:
                area = CodeArea(area_tag, flags, cmd.name, cmd.align, cmd.size, self)
                assert isinstance(area, CodeArea)
                if self.code_area is not None:
                    msg = "Multiple code areas"
                    raise AOFError(msg)
                self.code_area = area
            elif AreaFlag.COMMON in flags:
                area = CommonArea(area_tag, flags, cmd.name, cmd.align, cmd.size, self)
                assert isinstance(area, CommonArea)
                if area.name in self.common_areas:
                    msg = f"Duplicate common area: {area.name!r}"
                    raise AOFError(msg)
                self.common_areas[area.name] = area
            else:
                area = Area(area_tag, flags, cmd.name, cmd.align, cmd.size, self)
            self.areas[area_tag] = area
            self.add_name(area.label)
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
        for r in align_ranges:
            for i in r:
                self.data_type[i - self._base] |= MemTypeFlag.ALIGN
        if ca := self.code_area:
            data_offset: int = self.data_offset(ca.address(0))
            for i in range(data_offset, data_offset + ca.size):
                self.data_type[i] |= MemTypeFlag.CODE

    def _process_full(self) -> None:
        msg: str
        cur_area: Area | None = self.areas.get(1)
        cur_offset: int = 0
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

    def _store(self, area: "Area", data: bytes, offset: int, type_: MemTypeFlag | None = None) -> None:
        msg: str
        if type_ is None:
            type_ = MemTypeFlag(0)
        assert type_ is not None
        if not (area.offset_valid(offset) and area.offset_valid(offset + len(data) - 1)):
            msg = f"Store outside area: {offset}"
            raise AOFError(msg)
        data_offset: int = self.data_offset(area.address(offset))
        self.data[data_offset : data_offset + len(data)] = data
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
        self.add_constant(sb.get_constant())
        self.add_import(sb.get_import())
        if self.sb is not None:
            msg = "Multiple SBCmd found"
            raise AOFError(msg)
        self.sb = sb

    def _process_symbol(self, cmd: SymbolCmd) -> None:
        msg: str
        symbol: BaseSymbol
        area: Area | None = None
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
        self.add_constant(symbol.get_constant())
        if area:
            area.add_symbol(symbol)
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
        self.add_constant(link.get_constant())
        self.add_import(link.get_import())
        if cmd.ext_no in self.linktable:
            msg = f"Duplicate link ext_no: {cmd.ext_no}"
            raise AOFError(msg)
        self.linktable[cmd.ext_no] = link

    def _process_reloc(self, reloc_area: "Area", reloc_offset: int, cmd: RelocCmd) -> None:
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
        self.add_constant(reloc.get_constant())
        self.add_import(reloc.get_import())
        if reloc_offset in reloc_area.relocs:
            msg = f"Duplicate reloc offset: {reloc_offset}"
            raise AOFError(msg)
        reloc_area.relocs[reloc_offset] = reloc


class Area:
    """Class implementing :class:`Area` in aof module."""

    order: int = 1
    """Sort order of area in memory."""

    def __init__(self, area_tag: int, flags: AreaFlag, name: str, align: int, size: int, m: Module) -> None:
        """Initialise new :class:`Area`.

        :param area_tag: tag for area
        :type area_tag: int
        :param flags: :class:`AreaFlag` bitfield of flags
        :type flags: AreaFlag
        :param name: name of area. Normally only set for :attr:`AreaFlag.COMMON` areas
        :type name: str
        :param align: alignment of area content
        :type align: int
        :param size: total size of area
        :type size: int
        """
        self.area_tag: int = area_tag
        """Tag of area."""
        self.flags: AreaFlag = flags
        """AreaFlag bitfield of flags.

        Flags :attr:`AreaFlag.NO_INIT`, :attr:`AreaFlag.NO_RELOC` or :attr:`AreaFlag.CONTIG` should not be set.
        """
        self.name: str = name
        """Name of area.

        Normally only set for :attr:`AreaFlag.COMMON` areas.
        """
        self.align: int = 2**align
        """Alignment of area content."""
        self.size: int = size
        """Size of area."""
        self._m: Module = m
        """Reference to parent module."""
        self.symbols: dict[str, BaseSymbol] = {}
        """Dict of symbols in area, keyed by symbol name."""
        self.relocs: dict[int, BaseReloc] = {}
        """Dict of relocs in area, keyed by offset."""
        self.labels: dict[int, list[str]] = defaultdict(list)
        """Dict of lists of labels in area, keyed by offset."""
        self._label_offset: dict[str, int] = {}
        """Dict of label offsets keyed by name, used for duplicate check."""
        self._base: int | None = None
        """Base address of area."""

    @override
    def __repr__(self) -> str:
        return (
            f"{cn(self)}(area_tag={self.area_tag},flags={self.flags!r},name={self.name!r},"
            f"align={self.align},size={self.size})"
        )

    @override
    def __str__(self) -> str:
        details: str
        if AreaFlag.COMDEF in self.flags:
            details = "COMDEF"
        elif AreaFlag.COMMON in self.flags:
            details = "COMMON"
        elif AreaFlag.CODE in self.flags:
            details = "CODE"
        else:
            details = "DATA"
        return f"{cn(self)} type:{details} label:{self.label!r} size:{self.size}"

    @property
    def label(self) -> str:
        """Get Area label.

        :return: label
        :rtype: str
        """
        return f"DATA{self.area_tag}"

    def set_base(self, address: int) -> None:
        """Set base address of area.

        :param address: absolute address
        :type address: int
        """
        assert address >= 0
        self._base = address

    def offset(self, address: int) -> int | None:
        """Get area offset for address, if possible.

        :param address: absolute address
        :type address: int
        :return: area offset or None if outside area
        :rtype int|None
        """
        if self.size == 0:
            return None
        assert self._base is not None
        offset: int = address - self._base
        if self.offset_valid(offset):
            return offset
        return None

    def offset_valid(self, offset: int) -> bool:
        """Check if offset is valid.

        :param offset: offset
        :type offset: int
        :return: address is valid
        :rtype: bool
        """
        return 0 <= offset < self.size

    def address(self, offset: int) -> int:
        """Get absolute address for area offset.

        :param offset: area offset
        :type offset: int
        :return: absolute address
        :rtype: int
        """
        msg: str
        assert self._base is not None
        if not self.offset_valid(offset):
            msg = f"Offset outside area: {offset}"
            raise IndexError(msg)
        return offset + self._base

    def add_symbol(self, symbol: "BaseSymbol") -> None:
        """Add symbol to area.

        :param symbol: :class:`BaseSymbol` to add
        :type symbol: BaseSymbol
        """
        msg: str
        if not (self.offset_valid(symbol.offset) or (symbol.offset == 0 and self.size == 0)):
            msg = f"Symbol outside area: {symbol.offset}"
            raise IndexError(msg)
        name: str = symbol.name
        if name in self.symbols:
            msg = f"Duplicate symbol name: {name!r}"
            raise AOFError(msg)
        self.symbols[name] = symbol
        _ = self.make_label(symbol.offset, name=name)

    def make_label(
        self, offset: int, *, name: str | None = None, code_label: bool = False, allow_area: bool = False
    ) -> str:
        """Get or create label for area offset.

        :param offset: label offset
        :type offset: int
        :param name: label name or None to generate name
        :type name: str, optional
        :param code_label: is this a code label
        :type code_label: bool, optional
        :param allow_area: allow bare area label
        :type allow_area: bool, optional
        :return: new label
        :rtype: str
        """
        msg: str
        if not self.offset_valid(offset):
            msg = f"Label outside area: {offset}"
            raise IndexError(msg)
        if name is None:
            if allow_area and not code_label and offset == 0:
                return self.label
            if offset in self.labels:
                return self.labels[offset][0]
            name = self.label_name(offset, code_label=code_label)
        if name == "":
            msg = "Empty name for label"
            raise AOFError(msg)
        old_offset: int | None = self._label_offset.get(name)
        if old_offset is not None and old_offset != offset:
            msg = f"Duplicate label name: {name!r}"
            raise AOFError(msg)
        if name not in self.labels[offset]:
            self._m.add_name(name)
            self._label_offset[name] = offset
            self.labels[offset].append(name)
            self._m.add_label_address(name, self.address(offset))
        return name

    def label_name(self, offset: int, *, code_label: bool = False) -> str:
        """Generate label name for area offset.

        :param offset: label offset
        :type offset: int
        :param code_label: is this a code label
        :type code_label: bool, optional
        :return: label name
        :rtype: str
        """
        if code_label:
            return f"j_{offset}"
        return f"l_{self.label}{offset_label(offset, include_zero=True)}"

    def emit(self) -> str:
        """Emit AREADEF for area.

        :return: AREADEF string
        :rtype: str
        """
        name: str = self.label
        if self.name:
            name += f"='{self.name}'"
        flags: list[str] = []
        if AreaFlag.CODE in self.flags:
            flags.append("CODE")
        elif AreaFlag.COMDEF in self.flags:
            flags.append("COMDEF")
        elif AreaFlag.COMMON in self.flags:
            flags.append("COMMON")
        else:
            flags.append("DATA")
        if AreaFlag.READONLY in self.flags:
            flags.append("READ")
        else:
            flags.append("WRITE")
        if AreaFlag.PIC in self.flags:
            flags.append("PIC")
        if AreaFlag.SHARED in self.flags:
            flags.append("SHARED")
        align: str = ALIGN_STR.get(self.align, str(self.align))
        params: str = name + ",[" + ",".join(flags) + "]," + align
        return emit("AREADEF", params)

    def pre_lines(self, offset: int, *, debug: bool = False) -> list[str]:
        """Get before label lines for given area offset.

        :param offset: offset
        :type offset: int
        :param debug: include debug info
        :type debug: bool, optional
        :return: list of before label lines
        :rtype: list[str]
        """
        _ = debug
        out: list[str] = []
        if offset == 0:
            # start of area
            out.append(";")
            out.append(emit("AREA", self.label))
        return out

    def mid_lines(self, offset: int, *, debug: bool = False) -> list[str]:
        """Get after label lines for given area offset.

        :param offset: offset
        :type offset: int
        :param debug: include debug info
        :type debug: bool, optional
        :return: list of after label lines
        :rtype: list[str]
        """
        _ = offset
        _ = debug
        return []

    def post_lines(self, offset: int, *, debug: bool = False) -> list[str]:
        """Get postfix lines for given area offset.

        :param offset: offset
        :type offset: int
        :param debug: include debug info
        :type debug: bool, optional
        :return: list of postfix lines
        :rtype: list[str]
        """
        _ = offset
        _ = debug
        return []


class CodeArea(Area):
    """Class implementing :class:`CodeArea` in aof module."""

    order: int = 0
    """Sort order of area in memory."""

    def __init__(self, area_tag: int, flags: AreaFlag, name: str, align: int, size: int, m: Module) -> None:
        """Initialise new :class:`CodeArea`.

        :param area_tag: tag for area
        :type area_tag: int
        :param flags: :class:`AreaFlag` bitfield of flags
        :type flags: AreaFlag
        :param name: name of area. Normally only set for :attr:`AreaFlag.COMMON` areas
        :type name: str
        :param align: alignment of area content
        :type align: int
        :param size: total size of area
        :type size: int
        """
        msg: str
        super().__init__(area_tag, flags, name, align, size, m)
        self.entry: int | None = None
        """Offset of code entry if present in area."""
        self.handler: int | None = None
        """Offset of handler entry if present in area."""
        if AreaFlag.CODE not in self.flags:
            msg = "CodeArea without CODE flag"
            raise AOFError(msg)

    @property
    @override
    def label(self) -> str:
        """Get Area label.

        :return: label
        :rtype: str
        """
        return f"CODE{self.area_tag}"

    def set_entry(self, offset: int) -> None:
        """Set entry offset for :class:`CodeArea`.

        :param offset: entry offset
        :type offset: int
        """
        msg: str
        if not self.offset_valid(offset):
            msg = f"Entry outside code area: {offset}"
            raise AOFError(msg)
        self.entry = offset
        _ = self.make_label(offset, name="entry_")

    def set_handler(self, offset: int) -> None:
        """Set handler offset for :class:`CodeArea`.

        :param offset: handler offset
        :type offset: int
        """
        msg: str
        if not self.offset_valid(offset):
            msg = f"Handler outside code area: {offset}"
            raise AOFError(msg)
        self.handler = offset
        _ = self.make_label(offset, name="handler_")

    @override
    def mid_lines(self, offset: int, *, debug: bool = False) -> list[str]:
        """Get after label lines for given area offset.

        :param offset: offset
        :type offset: int
        :param debug: include debug info
        :type debug: bool, optional
        :return: list of after label lines
        :rtype: list[str]
        """
        out: list[str] = super().mid_lines(offset, debug=debug)
        if offset == self.entry:
            out.append(emit("ENTRY"))
        if offset == self.handler:
            out.append(emit("HANDLER"))
        return out


class CommonArea(Area):
    """Class implementing :class:`CommonArea` in aof module."""

    order: int = 2
    """Sort order of area in memory."""

    def __init__(self, area_tag: int, flags: AreaFlag, name: str, align: int, size: int, m: Module) -> None:
        """Initialise new :class:`ComonArea`.

        :param area_tag: tag for area
        :type area_tag: int
        :param flags: :class:`AreaFlag` bitfield of flags
        :type flags: AreaFlag
        :param name: name of area. Normally only set for :attr:`AreaFlag.COMMON` areas
        :type name: str
        :param align: alignment of area content
        :type align: int
        :param size: total size of area
        :type size: int
        """
        msg: str
        super().__init__(area_tag, flags, name, align, size, m)
        if AreaFlag.COMMON not in self.flags:
            msg = "CommonArea without COMMON flag"
            raise AOFError(msg)

    @property
    @override
    def label(self) -> str:
        """Get Area label.

        :return: label
        :rtype: str
        """
        if self.name and self.name != "F_BLANK":
            return f"C_{self.name}"
        return f"COMN{self.area_tag}"


class Import:
    """Import class."""

    def __init__(self, symbol: str, module: str = "") -> None:
        """Initialise new :class:`Import`.

        :param symbol: external symbol
        :type symbol: str
        :param module: external module
        :type module: str
        """
        self.symbol: str = symbol
        """Import symbol."""
        self.module: str = module
        """Import module."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(symbol={self.symbol!r},module={self.module!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} symbol:{full_sym(self.module, self.symbol)}"

    @property
    def label(self) -> str:
        """Get label for Import.

        :return: label
        :rtype: str
        """
        return f"{self.symbol}_"

    def emit(self) -> str:
        """Emit string for import.

        :return: import line
        :rtype: str
        """
        return emit("IMPORT", f"{self.label}={full_sym(self.module, self.symbol)}")


class CodeImport(Import):
    """CodeImport class."""

    @property
    @override
    def label(self) -> str:
        """Get label for Import.

        :return: label
        :rtype: str
        """
        return f"_{self.symbol}"

    @override
    def emit(self) -> str:
        """Emit string for import.

        :return: import line
        :rtype: str
        """
        return emit("IMPORTC", f"{self.label}={full_sym(self.module, self.symbol)}")


class BaseConstant:
    """BaseConstant class."""

    def __init__(self, offset: int, *, label: str | None = None) -> None:
        """Initialise new :class:`BaseConstant`.

        :param offset: constant offset/value
        :type offset: int
        :param label: constant label
        :type label: str, optional
        """
        self.offset: int = offset
        """Constant value."""
        self._label: str | None = label
        """Constant label."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(offset={self.offset},label={self._label!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} offset:{self.offset} label:{self.label!r}"

    @property
    def label(self) -> str:
        """Get label for Constant.

        :return: label
        :rtype: str
        """
        raise NotImplementedError

    def emit(self) -> str:
        """Emit string for constant.

        :return: constant line
        :rtype: str
        """
        raise NotImplementedError


class ValueConstant(BaseConstant):
    """ValueConstant class."""

    @property
    @override
    def label(self) -> str:
        """Get label for Constant.

        :return: label
        :rtype: str
        """
        if self._label:
            return self._label
        return f"const{offset_label(self.offset, include_zero=True)}"

    @override
    def emit(self) -> str:
        """Emit string for constant.

        :return: constant line
        :rtype: str
        """
        return emit("EQU", str(self.offset), self.label)


class OffsetConstant(BaseConstant):
    """OffsetConstant class."""

    def __init__(self, offset: int, *, base: str, label: str | None = None) -> None:
        """Initialise new :class:`OffsetConstant`.

        :param offset: constant offset/value
        :type offset: int
        :param base: constant base
        :type base: str
        :param label: constant label
        :type label: str, optional
        """
        super().__init__(offset, label=label)
        self.base: str = base
        """Constant base."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(offset={self.offset},base={self.base!r},label={self._label!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} offset:{self.offset} base:{self.base!r} label:{self.label!r}"

    @property
    @override
    def label(self) -> str:
        """Get label for Constant.

        :return: label
        :rtype: str
        """
        if self._label:
            return self._label
        return f"off_{self.base}{offset_label(self.offset, include_zero=True)}"

    @override
    def emit(self) -> str:
        """Emit string for constant.

        :return: constant line
        :rtype: str
        """
        return emit("EQU", f"{self.base}{offset_sign(self.offset)}", self.label)


class ImportOffsetConstant(BaseConstant):
    """ImportOffsetConstant class."""

    def __init__(self, offset: int, *, import_: Import, label: str | None = None) -> None:
        """Initialise new :class:`ImportOffsetConstant`.

        :param offset: constant offset/value
        :type offset: int
        :param import_: constant import
        :type import_: str
        :param label: constant label
        :type label: str, optional
        """
        msg: str
        super().__init__(offset, label=label)
        self.import_: Import = import_
        """Constant import."""
        if isinstance(import_, CodeImport):
            msg = f"Can't offset CodeImport: {import_.label}"
            raise AOFError(msg)

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(offset={self.offset},import_={self.import_!r},label={self._label!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} offset:{self.offset} import:{self.import_.label} label:{self.label!r}"

    @property
    @override
    def label(self) -> str:
        """Get label for Constant.

        :return: label
        :rtype: str
        """
        if self._label:
            return self._label
        return f"off_{self.import_.symbol}{offset_label(self.offset, include_zero=True)}"

    @override
    def emit(self) -> str:
        """Emit string for constant.

        :return: constant line
        :rtype: str
        """
        return emit("EQU", f"{self.import_.label}{offset_sign(self.offset)}", self.label)


class AreaLenConstant(BaseConstant):
    """AreaLenConstant class."""

    def __init__(self, offset: int, *, area: Area, label: str | None = None) -> None:
        """Initialise new :class:`AreaLenConstant`.

        :param offset: constant offset/value
        :type offset: int
        :param area: constant area
        :type area: Area
        :param label: constant label
        :type label: str, optional
        """
        super().__init__(offset, label=label)
        self.area: Area = area
        """Constant area."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(offset={self.offset},area={self.area!r},label={self._label!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} offset:{self.offset} area:{self.area.label!r} label:{self.label!r}"

    @property
    @override
    def label(self) -> str:
        """Get label for Constant.

        :return: label
        :rtype: str
        """
        if self._label:
            return self._label
        return f"arealen_{self.area.label}{offset_label(self.offset)}"

    @override
    def emit(self) -> str:
        """Emit string for constant.

        :return: constant line
        :rtype: str
        """
        return emit("AREALEN", f"{self.area.label}{offset_sign(self.offset)}", self.label)


class AreaEndConstant(BaseConstant):
    """AreaEndConstant class."""

    def __init__(self, offset: int, *, area: Area, label: str | None = None) -> None:
        """Initialise new :class:`AreaEndConstant`.

        :param offset: constant offset/value
        :type offset: int
        :param area: constant area
        :type area: Area
        :param label: constant label
        :type label: str, optional
        """
        super().__init__(offset, label=label)
        self.area: Area = area
        """Constant area."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(offset={self.offset},area={self.area!r},label={self._label!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} offset:{self.offset} area:{self.area.label!r} label:{self.label!r}"

    @property
    @override
    def label(self) -> str:
        """Get label for Constant.

        :return: label
        :rtype: str
        """
        if self._label:
            return self._label
        return f"areaend_{self.area.label}{offset_label(self.offset)}"

    @override
    def emit(self) -> str:
        """Emit string for constant.

        :return: constant line
        :rtype: str
        """
        return emit("AREAEND", f"{self.area.label}{offset_sign(self.offset)}", self.label)


class BaseSymbol:
    """Base class of symbol."""

    def __init__(self, offset: int, name: str, *, type_info: bytes | None = None) -> None:
        """Initialise new :class:`BaseSymbol`.

        :param offset: symbol offset/value
        :type offset: int
        :param name: symbol name
        :type name: str
        :param type_info: type description
        :type type_info: bytes, optional
        """
        self.offset: int = offset
        """Symbol offset."""
        self.name: str = name
        """Symbol name."""
        self.type_info: bytes | None = type_info
        """Type description."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(offset={self.offset},name={self.name!r},type_info={self.type_info!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} name:{self.name!r} offset:{self.offset}"

    def get_constant(self) -> BaseConstant | None:
        """Get required constant for Symbol.

        :return: constant instance
        :rtype: BaseConstant|None
        """
        return None

    def get_address(self) -> int | None:
        """Get address for symbol.

        :return: symbol address
        :rtype: int|None
        """
        return None

    def emit(self) -> str:
        """Emit string for symbol.

        :return: symbol line
        :rtype: str
        """
        return emit("EXPORT", self.name)


class AbsoluteSymbol(BaseSymbol):
    """Class implementing :class:`AbsoluteSymbol`."""

    @override
    def get_constant(self) -> BaseConstant | None:
        """Get required constant for Symbol.

        :return: constant instance
        :rtype: BaseConstant|None
        """
        return ValueConstant(self.offset, label=self.name)


class DataSymbol(BaseSymbol):
    """Class implementing :class:`DataSymbol`."""

    def __init__(self, offset: int, name: str, *, area: Area, type_info: bytes | None = None) -> None:
        """Initialise new :class:`DataSymbol`.

        :param offset: symbol offset/value
        :type offset: int
        :param name: symbol name
        :type name: str
        :param area: symbol area
        :type area: Area
        :param type_info: type description
        :type type_info: bytes, optional
        """
        super().__init__(offset, name, type_info=type_info)
        self.area: Area = area
        """Symbol :class:`Area`."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(offset={self.offset},name={self.name!r},area={self.area!r},type_info={self.type_info!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} name:{self.name!r} offset:{self.offset} area:{self.area.label!r}"

    @override
    def get_address(self) -> int | None:
        """Get address for symbol.

        :return: symbol address
        :rtype: int|None
        """
        return self.area.address(self.offset)


class CodeSymbol(BaseSymbol):
    """Class implementing :class:`CodeSymbol`."""

    def __init__(self, offset: int, name: str, *, area: CodeArea, type_info: bytes | None = None) -> None:
        """Initialise new :class:`CodeSymbol`.

        :param offset: symbol offset/value
        :type offset: int
        :param name: symbol name
        :type name: str
        :param area: symbol area
        :type area: CodeArea
        :param type_info: type description
        :type type_info: bytes, optional
        """
        super().__init__(offset, name, type_info=type_info)
        self.area: CodeArea = area
        """Symbol :class:`CodeArea`."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(offset={self.offset},name={self.name!r},area={self.area!r},type_info={self.type_info!r})"

    @override
    def get_address(self) -> int | None:
        """Get address for symbol.

        :return: symbol address
        :rtype: int|None
        """
        return self.area.address(self.offset)

    @override
    def emit(self) -> str:
        """Emit string for symbol.

        :return: symbol line
        :rtype: str
        """
        return emit("EXPORTC", self.name)


class BaseSB:
    """Base class of defsb."""

    def __init__(self, offset: int) -> None:
        """Initialise new :class:`BaseSB`.

        :param offset: SB offset
        :type offset: int
        """
        self.offset: int = offset
        """SB offset."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(offset={self.offset})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} offset:{self.offset} label:{self.get_label()!r}"

    def get_label(self) -> str:
        """Get label for SB.

        :return: label
        :rtype: str
        """
        raise NotImplementedError

    def get_constant(self) -> BaseConstant | None:
        """Get required constant for SB.

        :return: constant instance
        :rtype: BaseConstant|None
        """
        return None

    def get_import(self) -> Import | None:
        """Get required import for SB.

        :return: import instance
        :rtype: Import|None
        """
        return None

    def get_address(self, offset: int) -> int | None:
        """Get address for given SB offset.

        :param offset: SB offset
        :type offset: int
        :return: address
        :rtype: int|None
        """
        _ = offset
        return None

    def emit(self) -> str:
        """Emit string for DEFSB.

        :return: DEFSB string
        :rtype: str
        """
        return emit("DEFSB", f"{self.get_label()}{offset_sign(self.offset)}")


class AbsoluteSB(BaseSB):
    """Class implementing :class:`AbsoluteSB`."""

    @override
    def get_label(self) -> str:
        """Get label for SB.

        :return: label
        :rtype: str
        """
        constant: BaseConstant | None = self.get_constant()
        assert constant is not None
        return constant.label

    @override
    def get_constant(self) -> BaseConstant | None:
        """Get required constant for SB.

        :return: constant instance
        :rtype: BaseConstant|None
        """
        return ValueConstant(self.offset)

    @override
    def get_address(self, offset: int) -> int | None:
        """Get address for given SB offset.

        :param offset: SB offset
        :type offset: int
        :return: address
        :rtype: int|None
        """
        return self.offset + offset

    @override
    def emit(self) -> str:
        """Emit string for DEFSB.

        :return: DEFSB string
        :rtype: str
        """
        return emit("DEFSB", self.get_label())


class AreaSB(BaseSB):
    """Class implementing :class:`AreaSB`."""

    def __init__(self, offset: int, *, area: Area) -> None:
        """Initialise new :class:`AreaSB`.

        :param offset: SB offset
        :type offset: int
        :param area: SB area
        :type area: Area
        """
        super().__init__(offset)
        self.area: Area = area
        """SB area."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(offset={self.offset},area={self.area!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} area:{self.area.label!r} offset:{self.offset}"

    @override
    def get_label(self) -> str:
        """Get label for SB.

        :return: label
        :rtype: str
        """
        return self.area.label

    @override
    def get_address(self, offset: int) -> int | None:
        """Get address for given SB offset.

        :param offset: SB offset
        :type offset: int
        :return: address
        :rtype: int|None
        """
        return self.area.address(self.offset + offset)


class SymbolSB(BaseSB):
    """Class implementing :class:`SymbolSB`."""

    def __init__(self, offset: int, *, module: str, symbol: str) -> None:
        """Initialise new :class:`SymbolSB`.

        :param offset: SB offset
        :type offset: int
        :param module: SB module
        :type module: str
        :param symbol: SB symbol
        :type symbol: str
        """
        super().__init__(offset)
        self.module: str = module
        """SB module."""
        self.symbol: str = symbol
        """SB symbol."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(offset={self.offset},module={self.module!r},symbol={self.symbol!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} symbol:{full_sym(self.module, self.symbol)} offset:{self.offset} "

    @override
    def get_label(self) -> str:
        """Get label for SB.

        :return: label
        :rtype: str
        """
        import_: Import | None = self.get_import()
        assert import_ is not None
        return import_.label

    @override
    def get_import(self) -> Import | None:
        """Get required import for SB.

        :return: import instance
        :rtype: Import
        """
        return Import(self.symbol, self.module)


class BaseLink:
    """Base class of link."""

    def __init__(self, ext_no: int, offset: int) -> None:
        """Initialise new :class:`BaseLink`.

        :param ext_no: link index
        :type ext_no: int
        :param offset: entry offset
        :type offset: int
        """
        self.ext_no: int = ext_no
        """Link index."""
        self.offset: int = offset
        """Entry offset."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(ext_no={self.ext_no},offset={self.offset})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} ext_no:{self.ext_no} offset:{self.offset}"

    def get_label(self) -> str:
        """Get label for Link.

        :return: label
        :rtype: str
        """
        raise NotImplementedError

    def get_constant(self) -> BaseConstant | None:
        """Get required constant for Link.

        :return: constant instance
        :rtype: BaseConstant|None
        """
        return None

    def get_import(self) -> Import | None:
        """Get required import for Link.

        :return: import instance
        :rtype: Import|None
        """
        return None

    def get_address(self, offset: int) -> int | None:
        """Get target address of link with offset.

        :param offset: offset from link
        :type offset:int
        :return: address of link with offset
        :rtype: int|None
        """
        _ = offset
        return None


class ConstLink(BaseLink):
    """Class implementing :class:`ConstLink`."""

    @override
    def get_label(self) -> str:
        """Get label for Link.

        :return: label
        :rtype: str
        """
        return f"const{offset_label(self.offset, include_zero=True)}"

    @override
    def get_constant(self) -> BaseConstant | None:
        """Get required constant for Link.

        :return: constant instance
        :rtype: BaseConstant|None
        """
        return ValueConstant(self.offset)


class AreaLink(BaseLink):
    """Class implementing :class:`AreaLink`."""

    def __init__(self, ext_no: int, offset: int, *, area: Area) -> None:
        """Initialise new :class:`AreaLink`.

        :param ext_no: link index
        :type ext_no: int
        :param offset: entry offset
        :type offset: int
        :param area: entry area
        :type area: Area
        """
        super().__init__(ext_no, offset)
        self.area: Area = area
        """Entry :class:`Area`."""
        _ = self.get_label()

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(ext_no={self.ext_no},offset={self.offset},area={self.area!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} ext_no:{self.ext_no} offset:{self.offset} area:{self.area.label!r}"

    @override
    def get_label(self) -> str:
        """Get label for Link.

        :return: label
        :rtype: str
        """
        return self.area.make_label(self.offset, allow_area=True)

    @override
    def get_address(self, offset: int) -> int | None:
        """Get target address of link with offset.

        :param offset: offset from link
        :type offset:int
        :return: address of link with offset
        :rtype: int|None
        """
        try:
            return self.area.address(self.offset + offset)
        except IndexError:
            return None


class SymbolLink(BaseLink):
    """Class implementing :class:`SymbolLink`."""

    def __init__(self, ext_no: int, offset: int, *, module: str, symbol: str) -> None:
        """Initialise new :class:`SymbolLink`.

        :param ext_no: link index
        :type ext_no: int
        :param offset: entry offset
        :type offset: int
        :param module: symbol module
        :type module: str
        :param symbol: symbol name
        :type symbol: str
        """
        super().__init__(ext_no, offset)
        self.module: str = module
        """Symbol module."""
        self.symbol: str = symbol
        """Symbol name."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(ext_no={self.ext_no},offset={self.offset},module={self.module!r},symbol={self.symbol!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} ext_no:{self.ext_no} offset:{self.offset} symbol:{full_sym(self.module, self.symbol)}"

    @override
    def get_label(self) -> str:
        """Get label for Link.

        :return: label
        :rtype: str
        """
        if self.offset:
            constant: BaseConstant | None = self.get_constant()
            assert constant is not None
            return constant.label
        import_: Import | None = self.get_import()
        assert import_ is not None
        return import_.label

    @override
    def get_constant(self) -> BaseConstant | None:
        """Get required constant for Link.

        :return: constant instance
        :rtype: BaseConstant|None
        """
        if self.offset:
            import_: Import | None = self.get_import()
            assert import_ is not None
            return ImportOffsetConstant(self.offset, import_=import_)
        return None

    @override
    def get_import(self) -> Import | None:
        """Get required import for Link.

        :return: import instance
        :rtype: Import
        """
        return Import(self.symbol, self.module)


class GlobalCodeLink(BaseLink):
    """Class implementing :class:`GlobalCodeLink`."""

    def __init__(self, ext_no: int, offset: int, *, module: str, symbol: str) -> None:
        """Initialise new :class:`GlobalCodeLink`.

        :param ext_no: link index
        :type ext_no: int
        :param offset: entry offset
        :type offset: int
        :param module: symbol module
        :type module: str
        :param symbol: symbol name
        :type symbol: str
        """
        assert offset == 0
        super().__init__(ext_no, offset)
        self.module: str = module
        """Symbol module."""
        self.symbol: str = symbol
        """Symbol name."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(ext_no={self.ext_no},offset={self.offset},module={self.module!r},symbol={self.symbol!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} ext_no:{self.ext_no} offset:{self.offset} symbol:{full_sym(self.module, self.symbol)}"

    @override
    def get_label(self) -> str:
        """Get label for Link.

        :return: label
        :rtype: str
        """
        import_: Import | None = self.get_import()
        assert import_ is not None
        return import_.label

    @override
    def get_import(self) -> Import | None:
        """Get required import for Link.

        :return: import instance
        :rtype: Import
        """
        return CodeImport(self.symbol, self.module)


class LocalCodeLink(BaseLink):
    """Class implementing :class:`LocalCodeLink`."""

    def __init__(self, ext_no: int, offset: int, *, area: CodeArea) -> None:
        """Initialise new :class:`LocalCodeLink`.

        :param ext_no: link index
        :type ext_no: int
        :param offset: entry offset
        :type offset: int
        :param area: link area
        :type area: CodeArea
        """
        super().__init__(ext_no, offset)
        self.area: CodeArea = area
        """Link :class:`CodeArea`."""
        _ = self.get_label()

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(ext_no={self.ext_no},offset={self.offset},area={self.area!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} ext_no:{self.ext_no} offset:{self.offset}"

    @override
    def get_label(self) -> str:
        """Get label for Link.

        :return: label
        :rtype: str
        """
        return self.area.make_label(self.offset, code_label=True)

    @override
    def get_address(self, offset: int) -> int | None:
        """Get target address of link with offset.

        :param offset: offset from link
        :type offset:int
        :return: address of link with offset
        :rtype: int|None
        """
        return self.area.address(self.offset + offset)


class AreaLenLink(BaseLink):
    """Class implementing :class:`AreaLenLink`."""

    def __init__(self, ext_no: int, offset: int, *, area: Area) -> None:
        """Initialise new :class:`AreaLenLink`.

        :param ext_no: link index
        :type ext_no: int
        :param offset: entry offset
        :type offset: int
        :param area: link area
        :type area: Area
        """
        super().__init__(ext_no, offset)
        self.area: Area = area
        """Link :class:`Area`."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(ext_no={self.ext_no},offset={self.offset},area={self.area!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} ext_no:{self.ext_no} area:{self.area.label!r} offset:{self.offset}"

    @override
    def get_label(self) -> str:
        """Get label for Link.

        :return: label
        :rtype: str
        """
        constant: BaseConstant | None = self.get_constant()
        assert constant is not None
        return constant.label

    @override
    def get_constant(self) -> BaseConstant | None:
        """Get required constant for Link.

        :return: constant instance
        :rtype: BaseConstant|None
        """
        return AreaLenConstant(self.offset, area=self.area)


class AreaEndLink(BaseLink):
    """Class implementing :class:`AreaLastLink`."""

    def __init__(self, ext_no: int, offset: int, *, area: Area) -> None:
        """Initialise new :class:`AreaLastLink`.

        :param ext_no: link index
        :type ext_no: int
        :param offset: entry offset
        :type offset: int
        :param area: link area
        :type area: Area
        """
        super().__init__(ext_no, offset)
        self.area: Area = area
        """Link :class:`Area`."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(ext_no={self.ext_no},offset={self.offset},area={self.area!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} ext_no:{self.ext_no} area:{self.area.label!r} offset:{self.offset}"

    @override
    def get_label(self) -> str:
        """Get label for Link.

        :return: label
        :rtype: str
        """
        constant: BaseConstant | None = self.get_constant()
        assert constant is not None
        return constant.label

    @override
    def get_constant(self) -> BaseConstant | None:
        """Get required constant for Link.

        :return: constant instance
        :rtype: BaseConstant|None
        """
        return AreaEndConstant(self.offset, area=self.area)


class BaseReloc(RelocABC):
    """Base class of reloc."""

    def __init__(self, r_area: Area, r_offset: int, offset: int) -> None:
        """Initialise new :class:`BaseReloc`.

        :param r_area: :class:`Area` containing reloc
        :type r_area: Area
        :param r_offset: offset of reloc within area
        :type r_offset: int
        :param offset: entry offset
        :type offset: int
        """
        self.r_area: Area = r_area
        """:class:`Area` containing reloc."""
        self.r_offset: int = r_offset
        """offset of reloc within area."""
        self.offset: int = offset
        """Entry offset."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(r_area={self.r_area!r},r_offset={self.r_offset},offset={self.offset})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} offset:{self.offset}"

    @property
    @override
    def width(self) -> int:
        """Get Reloc width in bytes.

        :return: reloc width
        :rtype: int
        """
        return 4

    def get_label(self) -> str:
        """Get label for Reloc.

        :return: label
        :rtype: str
        """
        raise NotImplementedError

    def get_constant(self) -> BaseConstant | None:
        """Get required constant for Reloc.

        :return: constant instance
        :rtype: BaseConstant|None
        """
        return None

    def get_import(self) -> Import | None:
        """Get required import for Reloc.

        :return: import instance
        :rtype: Import|None
        """
        return None

    @override
    def get_address(self) -> int | None:
        """Get target address of reloc.

        :return: address of reloc
        :rtype: int|None
        """
        return None

    @override
    def emit(self) -> str:
        """Emit string for Reloc.

        :return: reloc string
        :rtype: str
        """
        operand: str = f"{self.get_label()}{offset_sign(self.offset)}"
        return emit("ADDRESS", operand)


class ConstReloc(BaseReloc):
    """Class implementing :class:`ConstReloc`."""

    @override
    def emit(self) -> str:
        """Emit string for Reloc.

        :return: reloc string
        :rtype: str
        """
        return emit("ADDRESS", str(self.offset))


class AreaReloc(BaseReloc):
    """Class implementing :class:`AreaReloc`."""

    def __init__(self, r_area: Area, r_offset: int, offset: int, *, area: Area) -> None:
        """Initialise new :class:`AreaReloc`.

        :param r_area: :class:`Area` containing reloc
        :type r_area: Area
        :param r_offset: offset of reloc within area
        :type r_offset: int
        :param offset: entry offset
        :type offset: int
        :param area: entry area
        :type area: Area
        """
        super().__init__(r_area, r_offset, offset)
        self.area: Area = area
        """Entry :class:`Area`."""
        _ = self.get_label()

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(r_area={self.r_area!r},r_offset={self.r_offset},offset={self.offset},area={self.area!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} offset:{self.offset} area:{self.area.label!r}"

    @override
    def get_label(self) -> str:
        """Get label for Reloc.

        :return: label
        :rtype: str
        """
        return self.area.make_label(self.offset)

    @override
    def get_address(self) -> int | None:
        """Get target address of reloc.

        :return: address of reloc
        :rtype: int|None
        """
        return self.area.address(self.offset)

    @override
    def emit(self) -> str:
        """Emit string for Reloc.

        :return: reloc string
        :rtype: str
        """
        return emit("ADDRESS", self.get_label())


class SymbolReloc(BaseReloc):
    """Class implementing :class:`SymbolReloc`."""

    def __init__(self, r_area: Area, r_offset: int, offset: int, *, module: str, symbol: str) -> None:
        """Initialise new :class:`SymbolReloc`.

        :param r_area: :class:`Area` containing reloc
        :type r_area: Area
        :param r_offset: offset of reloc within area
        :type r_offset: int
        :param offset: entry offset
        :type offset: int
        :param module: symbol module
        :type module: str
        :param symbol: symbol name
        :type symbol: str
        """
        super().__init__(r_area, r_offset, offset)
        self.module: str = module
        """Symbol module."""
        self.symbol: str = symbol
        """Symbol name."""

    @override
    def __repr__(self) -> str:
        return (
            f"{cn(self)}(r_area={self.r_area!r},r_offset={self.r_offset},offset={self.offset},"
            f"module={self.module!r},symbol={self.symbol!r})"
        )

    @override
    def __str__(self) -> str:
        return f"{cn(self)} offset:{self.offset} symbol:{full_sym(self.module, self.symbol)}"

    @override
    def get_label(self) -> str:
        """Get label for Reloc.

        :return: label
        :rtype: str
        """
        import_: Import | None = self.get_import()
        assert import_ is not None
        return import_.label

    @override
    def get_import(self) -> Import | None:
        """Get required import for Reloc.

        :return: import instance
        :rtype: Import|None
        """
        return Import(self.symbol, self.module)


class GlobalCodeReloc(BaseReloc):
    """Class implementing :class:`GlobalCodeReloc`."""

    def __init__(self, r_area: Area, r_offset: int, offset: int, *, module: str, symbol: str) -> None:
        """Initialise new :class:`GlobalCodeReloc`.

        :param r_area: :class:`Area` containing reloc
        :type r_area: Area
        :param r_offset: offset of reloc within area
        :type r_offset: int
        :param offset: entry offset
        :type offset: int
        :param module: symbol module
        :type module: str
        :param symbol: symbol name
        :type symbol: str
        """
        assert offset == 0
        super().__init__(r_area, r_offset, offset)
        self.module: str = module
        """Symbol module."""
        self.symbol: str = symbol
        """Symbol name."""

    @override
    def __repr__(self) -> str:
        return (
            f"{cn(self)}(r_area={self.r_area!r},r_offset={self.r_offset},offset={self.offset},"
            f"module={self.module!r},symbol={self.symbol!r})"
        )

    @override
    def __str__(self) -> str:
        return f"{cn(self)} symbol:{full_sym(self.module, self.symbol)}"

    @override
    def get_label(self) -> str:
        """Get label for Reloc.

        :return: label
        :rtype: str
        """
        import_: Import | None = self.get_import()
        assert import_ is not None
        return import_.label

    @override
    def get_import(self) -> Import | None:
        """Get required import for Reloc.

        :return: import instance
        :rtype: Import|None
        """
        return CodeImport(self.symbol, self.module)

    @override
    def emit(self) -> str:
        """Emit string for Reloc.

        :return: reloc string
        :rtype: str
        """
        return emit("CDESC", self.get_label())


class LocalCodeReloc(BaseReloc):
    """Class implementing :class:`LocalCodeReloc`."""

    def __init__(self, r_area: Area, r_offset: int, offset: int, *, area: CodeArea) -> None:
        """Initialise new :class:`LocalCodeReloc`.

        :param r_area: :class:`Area` containing reloc
        :type r_area: Area
        :param r_offset: offset of reloc within area
        :type r_offset: int
        :param offset: entry offset
        :type offset: int
        :param area: link area
        :type area: CodeArea
        """
        super().__init__(r_area, r_offset, offset)
        self.area: CodeArea = area
        """Link :class:`CodeArea`."""
        _ = self.get_label()

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(r_area={self.r_area!r},r_offset={self.r_offset},offset={self.offset},area={self.area!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} offset:{self.offset}"

    @override
    def get_label(self) -> str:
        """Get label for Reloc.

        :return: label
        :rtype: str
        """
        return self.area.make_label(self.offset, code_label=True)

    @override
    def get_address(self) -> int | None:
        """Get target address of reloc.

        :return: address of reloc
        :rtype: int|None
        """
        return self.area.address(self.offset)

    @override
    def emit(self) -> str:
        """Emit string for Reloc.

        :return: reloc string
        :rtype: str
        """
        return emit("CDESC", self.get_label())


class AreaLenReloc(BaseReloc):
    """Class implementing :class:`AreaLenReloc`."""

    def __init__(self, r_area: Area, r_offset: int, offset: int, *, area: Area) -> None:
        """Initialise new :class:`AreaLenReloc`.

        :param r_area: :class:`Area` containing reloc
        :type r_area: Area
        :param r_offset: offset of reloc within area
        :type r_offset: int
        :param offset: entry offset
        :type offset: int
        :param area: link area
        :type area: Area
        """
        super().__init__(r_area, r_offset, offset)
        self.area: Area = area
        """Link :class:`Area`."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(r_area={self.r_area!r},r_offset={self.r_offset},offset={self.offset},area={self.area!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} offset:{self.offset} area:{self.area.label!r}"

    @override
    def get_label(self) -> str:
        """Get label for Reloc.

        :return: label
        :rtype: str
        """
        constant: BaseConstant | None = self.get_constant()
        assert constant is not None
        return constant.label

    @override
    def get_constant(self) -> BaseConstant | None:
        """Get required constant for Reloc.

        :return: constant instance
        :rtype: BaseConstant|None
        """
        # offset handled in emit
        return AreaLenConstant(offset=0, area=self.area)


class AreaEndReloc(BaseReloc):
    """Class implementing :class:`AreaEndReloc`."""

    def __init__(self, r_area: Area, r_offset: int, offset: int, *, area: Area) -> None:
        """Initialise new :class:`AreaEndReloc`.

        :param r_area: :class:`Area` containing reloc
        :type r_area: Area
        :param r_offset: offset of reloc within area
        :type r_offset: int
        :param offset: entry offset
        :type offset: int
        :param area: link area
        :type area: Area
        """
        super().__init__(r_area, r_offset, offset)
        self.area: Area = area
        """Link :class:`Area`."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(r_area={self.r_area!r},r_offset={self.r_offset},offset={self.offset},area={self.area!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} offset:{self.offset} area:{self.area.label!r}"

    @override
    def get_label(self) -> str:
        """Get label for Reloc.

        :return: label
        :rtype: str
        """
        constant: BaseConstant | None = self.get_constant()
        assert constant is not None
        return constant.label

    @override
    def get_constant(self) -> BaseConstant | None:
        """Get required constant for Reloc.

        :return: constant instance
        :rtype: BaseConstant|None
        """
        # offset handled in emit
        return AreaEndConstant(offset=0, area=self.area)
