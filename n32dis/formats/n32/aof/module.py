"""AOF module."""

import datetime as dt
from operator import attrgetter
from typing import ClassVar, override

from n32dis.binstream import BinaryStream
from n32dis.dis.base import DisRefABC, MemTypeFlag, ProcessorType
from n32dis.dis.n32.base import N32DisDataABC
from n32dis.util import emit, round_up

from .area import (
    Area,
    BaseConstant,
    CodeArea,
    CommonArea,
    Import,
    ValueConstant,
)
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
from .link import AreaEndLink, AreaLenLink, AreaLink, BaseLink, ConstLink, GlobalCodeLink, LocalCodeLink, SymbolLink
from .reloc import (
    AreaEndReloc,
    AreaLenReloc,
    AreaReloc,
    BaseReloc,
    ConstReloc,
    GlobalCodeReloc,
    LocalCodeReloc,
    SymbolReloc,
)
from .sb import AbsoluteSB, AreaSB, BaseSB, SymbolSB
from .symbol import AbsoluteSymbol, BaseSymbol, CodeSymbol, DataSymbol
from .util import AOFError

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
        self.relocs: dict[int, BaseReloc] = {}
        """Dict of relocs in module, keyed by address."""
        self.area_order: list[int] = []
        """Array of area tags in order of areas in memory."""
        self._base: int = _MODULE_BASE
        """Base of module data."""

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

    def add_constant(self, constant: BaseConstant | None) -> None:
        """Add constant to module.

        :param constant: constant class to add
        :type constant: BaseConstant
        """
        if constant is None:
            return
        if constant.label not in self.constants:
            self.constants[constant.label] = constant

    def add_import(self, import_: Import | None) -> None:
        """Add import to module.

        :param import_: import class to add
        :type import_: Import
        """
        if import_ is None:
            return
        if import_.label not in self.imports:
            self.imports[import_.label] = import_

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
    def update_references(self, d: DisRefABC) -> None:
        """Update references.

        :param d: disaseembler instance
        :type d: DisRefABC
        """
        msg: str
        if not self.parsed:
            msg = "Not yet parsed"
            raise AOFError(msg)
        self.process_entry_points(d)
        self.process_relocs(d)

    def process_entry_points(self, d: DisRefABC) -> None:
        """Process entry points.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        if self.code_area is not None:
            address: int | None
            reloc: BaseReloc
            for reloc in self.relocs.values():
                if isinstance(reloc, LocalCodeReloc):
                    address = reloc.get_address()
                    assert address is not None
                    d.add_entry(address)
            link: BaseLink
            for link in self.linktable.values():
                if isinstance(link, LocalCodeLink):
                    address = link.get_address()
                    assert address is not None
                    d.add_entry(address)
            symbol: BaseSymbol
            for symbol in self.symbols.values():
                if isinstance(symbol, CodeSymbol):
                    address = symbol.get_address()
                    assert address is not None
                    if symbol.name == self.name and symbol.offset == 0 and "F_MAIN" in self.symbols:
                        # skip base of area code symbol in main f77 module
                        _ = d.make_label(address, name=symbol.name)
                    else:
                        d.add_entry(address, name=symbol.name)
            if self.code_area.handler is not None:
                d.add_entry(self.code_area.address(self.code_area.handler), name="handler_")
            if self.code_area.entry is not None:
                d.add_entry(self.code_area.address(self.code_area.entry), name="entry_")

    def process_relocs(self, d: DisRefABC) -> None:
        """Process relocs.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        address: int
        reloc: BaseReloc
        for address, reloc in self.relocs.items():
            _ = d.make_reloc(address, reloc)

    @override
    def label_name(self, address: int, *, code_label: bool = False) -> str:
        """Generate label name for address.

        :param address: label address
        :type address: int
        :param code_label: is this a code label
        :type code_label: bool, optional
        :return: label name
        :rtype: str
        """
        msg: str
        if not self.parsed:
            msg = "Not yet parsed"
            raise AOFError(msg)
        area: Area
        offset: int
        area, offset = self.area_address(address)
        return area.label_name(offset, code_label=code_label)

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
        constant: BaseConstant = ValueConstant(value, label=name)
        self.add_constant(constant)
        return constant.label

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
                out.extend(area.pre_lines(offset=0, debug=debug))
                out.extend(area.mid_lines(offset=0, debug=debug))
                out.extend(area.post_lines(offset=0, debug=debug))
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

    def _store(self, area: Area, data: bytes, offset: int, type_: MemTypeFlag | None = None) -> None:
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
        self.add_import(sb.import_)
        self.add_constant(sb.constant)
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
        self.add_constant(symbol.constant)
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
        self.add_import(link.import_)
        self.add_constant(link.constant)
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
        self.add_import(reloc.import_)
        self.add_constant(reloc.constant)
        address: int = reloc_area.address(reloc_offset)
        if address in self.relocs:
            msg = f"Duplicate reloc address: 0x{address:04X}"
            raise AOFError(msg)
        self.relocs[address] = reloc
