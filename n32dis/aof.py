"""N32 aof file parser."""

import datetime as dt
import enum
from dataclasses import dataclass
from enum import IntEnum, IntFlag
from pathlib import Path
from typing import ClassVar, Self, override

from n32dis.binstream import BinaryStream

AOF_EXT: str = ".aof"
"""Standard extension for AOF files."""
AOF_SIG: bytes = b"PbE2"
"""Header bytes for AOF file."""
AOF_FULL_SIG: bytes = b"\x01PbE2"
"""Header bytes for AOF file including HeaderCmd byte."""
RELOC_DATA: bytes = b"\xef\xbe\xad\xde"
"""Reloc placeholder bytes."""


class Cmd(IntEnum):
    """Enum of AOF command byte values."""

    MODULE_HEADER = 1
    MODULE_END = 2
    FILE_END = 3
    AREA = 4
    SYMBOL = 5
    POS = 6
    STORE = 7
    REPEAT_STORE = 8
    LINK = 9
    CHECK = 10
    RELOC = 11
    NOP = 12
    REPEAT_NOP = 13
    COMMENT = 14
    SB = 15
    ENTRY = 16
    HANDLER = 17
    TYPE_DICT = 18


class HeaderFlag(IntFlag, boundary=enum.STRICT):
    """Flag bitfield of AOF header flags."""

    PACKED = 1 << 0
    CASE = 1 << 1
    ALIGNED = 1 << 2
    LANGUAGE = 1 << 3
    SOURCE = 1 << 4
    DEFERRED = 1 << 5


class LanguageCode(IntEnum):
    """Enum of AOF header language codes."""

    UNKNOWN = 0
    ALGOL_68C = 1
    BCPL = 2
    C_1 = 3
    C_2 = 4
    COBOL = 5
    FORTH = 6
    FORTRAN_77 = 7
    IMP = 8
    LISP = 9
    MODULA_2 = 10
    PASCAL = 11


class AreaFlag(IntFlag, boundary=enum.STRICT):
    """Flag bitfield of AOF Area flags."""

    READONLY = 1 << 0
    PIC = 1 << 1
    SHARED = 1 << 2
    CODE = 1 << 3
    COMMON = 1 << 4
    COMDEF = 1 << 5
    NO_INIT = 1 << 6
    NO_RELOC = 1 << 7
    CONTIG = 1 << 8
    PURE = READONLY | PIC | SHARED
    OPT_ONLY = NO_INIT | NO_RELOC | CONTIG


class SymbolType(IntEnum):
    """Enum of AOF Symbol types."""

    ABS = 0
    DATA = 1
    CODE = 2
    ABS_T = 128
    DATA_T = 129
    CODE_T = 130


class LinkType(IntEnum):
    """Enum of AOF Link types."""

    CONST = 0
    AREA = 1
    SYMBOL = 3
    GCODE = 4
    LCODE = 5
    LEN = 6
    LAST = 7


class SBType(IntEnum):
    """Enum of AOF SBCmd types."""

    CONSTANT = 0
    AREA = 1
    SYMBOL = 3


class Error(Exception):
    """Base class for aof exceptions."""


class AOFError(Error):
    """Exception for aof file format errors."""


def full_sym(module: str | None, symbol: str | None) -> str:
    """Convert module and symbol to full symbol name.

    :param module: module name
    :type module: str
    :param symbol: symbol name
    :type symbol: str
    :return: full symbol name
    :rtype: str
    """
    if module:
        return f"{module!r}.{symbol!r}"
    return f"{symbol!r}"


class AOF:
    """:class:`AOF` file reader."""

    def __init__(
        self, *, data: bytes | None = None, file_path: Path | str | None = None, force_fortran: bool = False
    ) -> None:
        """Initialise :class:`AOF`, optionally providing initial data or file to read from.

        Either data or file_path should be provided, not both.

        :param data: bytes to use as aof content
        :type data: bytes, optional
        :param file_path: filename to read aof content from
        :type file_path: Path | str, optional
        :param force_fortran: Force Fortran style aof file output
        :type force_fortran: bool, optional
        """
        self.modules: dict[str, Module] = {}
        """Dict of all modules in aof file, keyed by module name."""
        self.fortran_udisp_bug: bool = False
        """When True Fortran udisp bug has been found in aof file."""
        self.force_fortran: bool = force_fortran
        """If True force Fortran style aof file output."""
        if data is not None or file_path is not None:
            self.read(data=data, file_path=file_path)

    @override
    def __str__(self) -> str:
        return f"AOF modules:{len(self.modules)}"

    def write(self, file_path: Path | str) -> int:
        """Write all modules to single aof file.

        Will write Fortran format if Fortran bug found in aof file, or if force_fortran is True.

        :param file_path: filename to write aof content to
        :type file_path: Path | str
        :return: count of bytes written
        :rtype: int
        """
        if isinstance(file_path, str):
            file_path = Path(file_path)
        assert isinstance(file_path, Path)
        stream: BinaryStream = BinaryStream()
        if self.fortran_udisp_bug or self.force_fortran:
            stream.force_sdisp_write = True
        bytes_written: int = 0
        for m in self.modules.values():
            bytes_written += m.write(stream)
        _ = stream.write_file(file_path)
        return bytes_written

    def split_modules(self, out_path: Path | str) -> None:
        """Write each module in aof file to separate aof file.

        Only modules with at least 1 module will be output. This will skip the header found in Fortran lib files.

        :param out_path: directory to write individual aof files to
        :type out_path: Path | str
        """
        if isinstance(out_path, str):
            out_path = Path(out_path)
        assert isinstance(out_path, Path)
        for m in self.modules.values():
            if len(m.areas) > 0:
                stream: BinaryStream = BinaryStream()
                _ = m.write(stream)
                file_path: Path = out_path / (m.name + AOF_EXT)
                _ = stream.write_file(file_path)

    def read(self, *, data: bytes | None = None, file_path: Path | str | None = None) -> None:
        """Read and parse all modules in aof file.

        Either data or file_path should be provided, not both.
        Will set fortran_udisp_bug if Fortran udisp bug found in aof file.

        :param data: bytes to use as aof content
        :type data: bytes, optional
        :param file_path: filename to read aof content from
        :type file_path: Path | str, optional
        """
        stream: BinaryStream = BinaryStream(data=data, file_path=file_path)
        sig: bytes = stream.peek(len(AOF_FULL_SIG))
        if sig != AOF_FULL_SIG:
            msg = f"bad aof sig: {sig!r}"
            raise ValueError(msg)
        eof: bool = False
        while not eof:
            cur_module: Module = Module()
            eof = cur_module.read(stream)
            name: str = cur_module.name
            if len(name) == 0 or len(name) > 16:
                name = f"module_{len(self.modules)}"
            if name in self.modules:
                msg = f"duplicate module name: {name!r}"
                raise AOFError(msg)
            self.modules[name] = cur_module
        if stream.oversize_disp_found:
            self.fortran_udisp_bug = True

    def parse(self) -> None:
        """Parse all modules in aof file."""
        for m in self.modules.values():
            m.parse()


@dataclass(slots=True, frozen=True)
class BaseCmd:
    """Base dataclass of module commands."""

    command: ClassVar[Cmd]
    """Command byte for class."""

    @override
    def __str__(self) -> str:
        return self._cls()

    def _cls(self) -> str:
        """Return class name.

        :return: class name
        :rtype: str
        """
        return self.__class__.__name__

    def write(self, stream: BinaryStream) -> int:
        """Write command data to stream.

        :param stream: stream to write to
        :type stream: BinaryStream
        :return: count of bytes written
        :rtype: int
        """
        bytes_written: int = stream.write_uint8(self.command)
        return bytes_written

    @classmethod
    def read(cls, stream: BinaryStream) -> Self:
        """Read command data from stream, returning new Cmd instance.

        :param stream: stream to read from
        :type stream: BinaryStream
        :return: New Command instance representing read data
        :rtype: Self
        """
        t: int = stream.read_uint8()
        assert t == cls.command
        return cls()


@dataclass(slots=True, frozen=True)
class ModuleHeaderCmd(BaseCmd):
    """Dataclass for module header command."""

    command: ClassVar[Cmd] = Cmd.MODULE_HEADER
    """Command byte for class."""

    flags: HeaderFlag
    """:class:`HeaderFlag` bitfield of flags for header."""
    length: int | None
    """Length of module.
    
    Only set for :attr:`HeaderFlag.PACKED` modules.
    """
    name: str
    """Name of module."""
    time: str
    """Generation time."""
    source: str | None
    """Source file of modules."""
    info: str
    """General information."""
    language: LanguageCode | None
    """:class:`LanguageCode` language of module."""

    def __post_init__(self) -> None:
        """Dataclass post-init validating command data."""
        if HeaderFlag.PACKED in self.flags and self.length is None:
            msg = "Header PACKED flag requires length"
            raise AOFError(msg)
        if HeaderFlag.SOURCE in self.flags and self.source is None:
            msg = "Header SOURCE flag requires source"
            raise AOFError(msg)
        if HeaderFlag.LANGUAGE in self.flags and self.language is None:
            msg = "Header LANGUAGE flag requires language"
            raise AOFError(msg)
        if HeaderFlag.DEFERRED in self.flags and self.name == "":
            msg = "Header DEFERRED flag requires name"
            raise AOFError(msg)

    @override
    def __str__(self) -> str:
        return f"{self._cls()} name:{self.name!r}"

    @override
    def write(self, stream: BinaryStream) -> int:
        bytes_written: int = super().write(stream)
        bytes_written += stream.write(AOF_SIG)
        bytes_written += stream.write_uint8(self.flags)
        if HeaderFlag.PACKED in self.flags:
            assert self.length is not None
            bytes_written += stream.write_udisp(self.length, full=True)
        bytes_written += stream.write_pstr(self.name)
        bytes_written += stream.write_pstr(self.time)
        if HeaderFlag.SOURCE in self.flags:
            assert self.source is not None
            bytes_written += stream.write_pstr(self.source)
        bytes_written += stream.write_pstr(self.info)
        if HeaderFlag.LANGUAGE in self.flags:
            assert self.language is not None
            bytes_written += stream.write_udisp(self.language)
        return bytes_written

    @override
    @classmethod
    def read(cls, stream: BinaryStream) -> Self:
        t: int = stream.read_uint8()
        assert t == cls.command
        sig: bytes = stream.read(4)
        assert sig == AOF_SIG
        flags: HeaderFlag = HeaderFlag(stream.read_uint8())
        length: int | None = None
        if HeaderFlag.PACKED in flags:
            length = stream.read_udisp(allow_full=True)
        name: str = stream.read_pstr()
        time: str = stream.read_pstr()
        source: str | None = None
        if HeaderFlag.SOURCE in flags:
            source = stream.read_pstr()
        info: str = stream.read_pstr()
        language: LanguageCode | None = None
        if HeaderFlag.LANGUAGE in flags:
            language = LanguageCode(stream.read_udisp())
        return cls(flags, length, name, time, source, info, language)


@dataclass(slots=True, frozen=True)
class ModuleEndCmd(BaseCmd):
    """Dataclass for module end command."""

    command: ClassVar[Cmd] = Cmd.MODULE_END
    """Command byte for class."""


@dataclass(slots=True, frozen=True)
class FileEndCmd(BaseCmd):
    """Dataclass for file end command."""

    command: ClassVar[Cmd] = Cmd.FILE_END
    """Command byte for class."""


@dataclass(slots=True, frozen=True)
class AreaCmd(BaseCmd):
    """Dataclass for declare area command."""

    command: ClassVar[Cmd] = Cmd.AREA
    """Command byte for class."""

    flags: AreaFlag
    """:class:`AreaFlag` bitfield of flags for area."""
    align: int
    """Alignment for area."""
    size: int
    """Size of area."""
    name: str
    """Name of area.
    
    Normally only set for :attr:`AreaFlag.COMMON` areas.
    """

    def __post_init__(self) -> None:
        """Dataclass post-init validating command data."""
        if AreaFlag.COMMON in self.flags:
            if self.name == "":
                msg = "Area type COMMON requires name"
                raise AOFError(msg)
            if AreaFlag.CODE in self.flags:
                msg = "Area type COMMON has CODE"
                raise AOFError(msg)
        if AreaFlag.COMDEF in self.flags and AreaFlag.COMMON not in self.flags:
            msg = "Area type COMDEF requires COMMON"
            raise AOFError(msg)
        if AreaFlag.CODE in self.flags:
            if AreaFlag.SHARED in self.flags and (
                AreaFlag.READONLY not in self.flags or AreaFlag.PIC not in self.flags
            ):
                msg = "Area type CODE with SHARED requires READONLY and PIC"
                raise AOFError(msg)
            if AreaFlag.NO_INIT in self.flags:
                msg = "Area type CODE has NO_INIT"
                raise AOFError(msg)
        if AreaFlag.CONTIG in self.flags and (AreaFlag.PIC not in self.flags or AreaFlag.NO_RELOC not in self.flags):
            msg = "Area with CONTIG requires PIC and NO_RELOC"
            raise AOFError(msg)

    @override
    def __str__(self) -> str:
        if AreaFlag.COMDEF in self.flags:
            details = "COMDEF"
        elif AreaFlag.COMMON in self.flags:
            details = "COMMON"
        elif AreaFlag.CODE in self.flags:
            details = "CODE"
        else:
            details = "DATA"
        return f"{self._cls()} type:{details} name:{self.name!r} size:{self.size}"

    @override
    def write(self, stream: BinaryStream) -> int:
        bytes_written: int = super().write(stream)
        bytes_written += stream.write_uint32(self.flags)
        bytes_written += stream.write_uint8(self.align)
        bytes_written += stream.write_udisp(self.size)
        bytes_written += stream.write_pstr(self.name)
        return bytes_written

    @override
    @classmethod
    def read(cls, stream: BinaryStream) -> Self:
        t: int = stream.read_uint8()
        assert t == cls.command
        flags: AreaFlag = AreaFlag(stream.read_uint32())
        align: int = stream.read_uint8()
        size: int = stream.read_udisp()
        name: str = stream.read_pstr()
        return cls(flags, align, size, name)


@dataclass(slots=True, frozen=True)
class SymbolCmd(BaseCmd):
    """Dataclass for define global symbol command."""

    command: ClassVar[Cmd] = Cmd.SYMBOL
    """Command byte for class."""

    sym_type: SymbolType
    """:class:`SymbolType` type of symbol."""
    offset: int
    """Symbol offset."""
    area_tag: int | None
    """Area for symbol.
    
    Only set for :attr:`SymbolType.DATA` type symbols.
    """
    name: str
    """Symbol name."""
    type_info: bytes | None
    """Symbol type information.
    
    Only set for symbol types :attr:`SymbolType.ABS_T`, :attr:`SymbolType.DATA_T`, or :attr:`SymbolType.CODE_T`.
    """

    def __post_init__(self) -> None:
        """Dataclass post-init validating command data."""
        if self.sym_type in {SymbolType.DATA, SymbolType.DATA_T} and self.area_tag is None:
            msg = "Symbol type DATA requires area_tag"
            raise AOFError(msg)
        if self.sym_type in {SymbolType.ABS_T, SymbolType.DATA_T, SymbolType.CODE_T} and self.type_info is None:
            msg = "Symbol TYPE flag requires type_info"
            raise AOFError(msg)

    @override
    def __str__(self) -> str:
        details: str = ""
        if self.sym_type in {SymbolType.DATA, SymbolType.DATA_T}:
            details += f" area:{self.area_tag}"
        return f"{self._cls()} type:{self.sym_type.name} name:{self.name!r} offset:{self.offset}{details}"

    @override
    def write(self, stream: BinaryStream) -> int:
        bytes_written: int = super().write(stream)
        bytes_written += stream.write_uint8(self.sym_type)
        bytes_written += stream.write_sdisp(self.offset)
        if self.sym_type in {SymbolType.DATA, SymbolType.DATA_T}:
            assert self.area_tag is not None
            bytes_written += stream.write_udisp(self.area_tag)
        bytes_written += stream.write_pstr(self.name)
        if self.sym_type in {SymbolType.ABS_T, SymbolType.DATA_T, SymbolType.CODE_T}:
            assert self.type_info is not None
            bytes_written += stream.write_vdata(self.type_info)
        return bytes_written

    @override
    @classmethod
    def read(cls, stream: BinaryStream) -> Self:
        t: int = stream.read_uint8()
        assert t == cls.command
        sym_type: SymbolType = SymbolType(stream.read_uint8())
        offset: int = stream.read_sdisp()
        area_tag: int | None = None
        if sym_type in {SymbolType.DATA, SymbolType.DATA_T}:
            area_tag = stream.read_udisp()
        name: str = stream.read_pstr()
        type_info: bytes | None = None
        if sym_type in {SymbolType.ABS_T, SymbolType.DATA_T, SymbolType.CODE_T}:
            type_info = stream.read_vdata()
        return cls(sym_type, offset, area_tag, name, type_info)


@dataclass(slots=True, frozen=True)
class PosCmd(BaseCmd):
    """Dataclass for set position command."""

    command: ClassVar[Cmd] = Cmd.POS
    """Command byte for class."""

    area_tag: int
    """Position area."""
    offset: int
    """Position offset."""

    @override
    def __str__(self) -> str:
        return f"{self._cls()} area:{self.area_tag} offset:{self.offset}"

    @override
    def write(self, stream: BinaryStream) -> int:
        bytes_written: int = super().write(stream)
        bytes_written += stream.write_udisp(self.area_tag)
        bytes_written += stream.write_udisp(self.offset)
        return bytes_written

    @override
    @classmethod
    def read(cls, stream: BinaryStream) -> Self:
        t: int = stream.read_uint8()
        assert t == cls.command
        area_tag: int = stream.read_udisp()
        offset: int = stream.read_udisp()
        return cls(area_tag, offset)


@dataclass(slots=True, frozen=True)
class StoreCmd(BaseCmd):
    """Dataclass for store block command."""

    command: ClassVar[Cmd] = Cmd.STORE
    """Command byte for class."""

    data: bytes
    """Data block."""

    @override
    def __str__(self) -> str:
        return f"{self._cls()} length:{len(self.data)}"

    @override
    def write(self, stream: BinaryStream) -> int:
        bytes_written: int = super().write(stream)
        bytes_written += stream.write_vdata(self.data)
        return bytes_written

    @override
    @classmethod
    def read(cls, stream: BinaryStream) -> Self:
        t: int = stream.read_uint8()
        assert t == cls.command
        data: bytes = stream.read_vdata()
        return cls(data)


@dataclass(slots=True, frozen=True)
class RepeatStoreCmd(BaseCmd):
    """Dataclass for repeat store command."""

    command: ClassVar[Cmd] = Cmd.REPEAT_STORE
    """Command byte for class."""

    count: int
    """Repeat count of data block."""
    data: bytes
    """Data block."""

    @override
    def __str__(self) -> str:
        return f"{self._cls()} count:{self.count} length:{len(self.data)}"

    @override
    def write(self, stream: BinaryStream) -> int:
        bytes_written: int = super().write(stream)
        bytes_written += stream.write_udisp(self.count)
        bytes_written += stream.write_vdata(self.data)
        return bytes_written

    @override
    @classmethod
    def read(cls, stream: BinaryStream) -> Self:
        t: int = stream.read_uint8()
        assert t == cls.command
        count: int = stream.read_udisp()
        data: bytes = stream.read_vdata()
        return cls(count, data)


@dataclass(slots=True, frozen=True)
class LinkCmd(BaseCmd):
    """Dataclass for initialise link command."""

    command: ClassVar[Cmd] = Cmd.LINK
    """Command byte for class."""

    ext_no: int
    """External number for link entry."""
    mode: LinkType
    """:class:`LinkType` type of link entry."""
    offset: int | None
    """Offset for link entry.
    
    Required for all link entry types except :attr:`LinkType.GCODE`.
    """
    area_tag: int | None
    """Area for link entry.
    
    Required for link entry types :attr:`LinkType.AREA`, :attr:`LinkType.LEN` and :attr:`LinkType.LAST`.
    """
    module: str | None
    """Module name for link entry.
    
    Required for link entry types :attr:`LinkType.SYMBOL` and :attr:`LinkType.GCODE`.
    """
    symbol: str | None
    """Symbol name for link entry.
    
    Required for link entry types :attr:`LinkType.SYMBOL` and :attr:`LinkType.GCODE`.
    """

    def __post_init__(self) -> None:
        """Dataclass post-init validating command data."""
        if self.mode != LinkType.GCODE and self.offset is None:
            msg = "Link type requires offset"
            raise AOFError(msg)
        if self.mode in {LinkType.AREA, LinkType.LEN, LinkType.LAST} and self.area_tag is None:
            msg = "Link type requires area_tag"
            raise AOFError(msg)
        if self.mode in {LinkType.SYMBOL, LinkType.GCODE} and (self.module is None or self.symbol is None):
            msg = "Link type requires module and symbol"
            raise AOFError(msg)

    @override
    def __str__(self) -> str:
        details: str = ""
        if self.mode in {LinkType.AREA, LinkType.LEN, LinkType.LAST}:
            details += f" area:{self.area_tag}"
        if self.mode in {LinkType.SYMBOL, LinkType.GCODE}:
            details += f" symbol:{full_sym(self.module, self.symbol)}"
        if self.mode != LinkType.GCODE:
            details += f" offset:{self.offset}"
        return f"{self._cls()} ext_no:{self.ext_no} type:{self.mode.name}{details}"

    @override
    def write(self, stream: BinaryStream) -> int:
        bytes_written: int = super().write(stream)
        bytes_written += stream.write_sdisp(self.ext_no)
        bytes_written += stream.write_uint8(self.mode)
        if self.mode != LinkType.GCODE:
            assert self.offset is not None
            bytes_written += stream.write_sdisp(self.offset)
        if self.mode in {LinkType.AREA, LinkType.LEN, LinkType.LAST}:
            assert self.area_tag is not None
            bytes_written += stream.write_udisp(self.area_tag)
        if self.mode in {LinkType.SYMBOL, LinkType.GCODE}:
            assert self.module is not None
            assert self.symbol is not None
            bytes_written += stream.write_pstr(self.module)
            bytes_written += stream.write_pstr(self.symbol)
        return bytes_written

    @override
    @classmethod
    def read(cls, stream: BinaryStream) -> Self:
        t: int = stream.read_uint8()
        assert t == cls.command
        ext_no: int = stream.read_sdisp()
        mode: LinkType = LinkType(stream.read_uint8())
        offset: int | None = None
        if mode != LinkType.GCODE:
            offset = stream.read_sdisp()
        area_tag: int | None = None
        if mode in {LinkType.AREA, LinkType.LEN, LinkType.LAST}:
            area_tag = stream.read_udisp()
        module: str | None = None
        symbol: str | None = None
        if mode in {LinkType.SYMBOL, LinkType.GCODE}:
            module = stream.read_pstr()
            symbol = stream.read_pstr()
        return cls(ext_no, mode, offset, area_tag, module, symbol)


@dataclass(slots=True, frozen=True)
class CheckCmd(BaseCmd):
    """Dataclass for check use command."""

    command: ClassVar[Cmd] = Cmd.CHECK
    """Command byte for class."""

    check_type: SymbolType
    """:class:`SymbolType` type of symbol check."""
    module: str
    """Module of symbol to check."""
    symbol: str
    """name of symbol to check."""
    type_info: bytes
    """Symbol type information."""

    @override
    def __str__(self) -> str:
        return (
            f"{self._cls()} type:{self.check_type.name} symbol:{full_sym(self.module, self.symbol)}"
            f" length:{len(self.type_info)}"
        )

    @override
    def write(self, stream: BinaryStream) -> int:
        bytes_written: int = super().write(stream)
        bytes_written += stream.write_uint8(self.check_type)
        bytes_written += stream.write_pstr(self.module)
        bytes_written += stream.write_pstr(self.symbol)
        bytes_written += stream.write_vdata(self.type_info)
        return bytes_written

    @override
    @classmethod
    def read(cls, stream: BinaryStream) -> Self:
        t: int = stream.read_uint8()
        assert t == cls.command
        check_type: SymbolType = SymbolType(stream.read_uint8())
        module: str = stream.read_pstr()
        symbol: str = stream.read_pstr()
        type_info: bytes = stream.read_vdata()
        return cls(check_type, module, symbol, type_info)


@dataclass(slots=True, frozen=True)
class RelocCmd(BaseCmd):
    """Dataclass for relocate doubleword command."""

    command: ClassVar[Cmd] = Cmd.RELOC
    """Command byte for class."""

    mode: LinkType
    """:class:`LinkType` type of relocation."""
    offset: int | None
    """Offset for relocation.
    
    Required for all relocation types except :attr:`LinkType.GCODE`.
    """
    area_tag: int | None
    """Area for relocation.
    
    Required for relocation types :attr:`LinkType.AREA`, :attr:`LinkType.LEN` and :attr:`LinkType.LAST`.
    """
    module: str | None
    """Module name for relocation.
    
    Required for relocation types :attr:`LinkType.SYMBOL` and :attr:`LinkType.GCODE`.
    """
    symbol: str | None
    """Symbol name for relocation.
    
    Required for relocation types :attr:`LinkType.SYMBOL` and :attr:`LinkType.GCODE`.
    """

    def __post_init__(self) -> None:
        """Dataclass post-init validating command data."""
        if self.mode != LinkType.GCODE and self.offset is None:
            msg = "Reloc type requires offset"
            raise AOFError(msg)
        if self.mode in {LinkType.AREA, LinkType.LEN, LinkType.LAST} and self.area_tag is None:
            msg = "Reloc type requires area_tag"
            raise AOFError(msg)
        if self.mode in {LinkType.SYMBOL, LinkType.GCODE} and (self.module is None or self.symbol is None):
            msg = "Reloc type requires module and symbol"
            raise AOFError(msg)

    @override
    def __str__(self) -> str:
        details: str = ""
        if self.mode in {LinkType.AREA, LinkType.LEN, LinkType.LAST}:
            details += f" area:{self.area_tag}"
        if self.mode in {LinkType.SYMBOL, LinkType.GCODE}:
            details += f" symbol:{full_sym(self.module, self.symbol)}"
        if self.mode != LinkType.GCODE:
            details += f" offset:{self.offset}"
        return f"{self._cls()} type:{self.mode.name}{details}"

    @override
    def write(self, stream: BinaryStream) -> int:
        bytes_written: int = super().write(stream)
        bytes_written += stream.write_uint8(self.mode)
        if self.mode != LinkType.GCODE:
            assert self.offset is not None
            bytes_written += stream.write_sdisp(self.offset)
        if self.mode in {LinkType.AREA, LinkType.LEN, LinkType.LAST}:
            assert self.area_tag is not None
            bytes_written += stream.write_udisp(self.area_tag)
        if self.mode in {LinkType.SYMBOL, LinkType.GCODE}:
            assert self.module is not None
            assert self.symbol is not None
            bytes_written += stream.write_pstr(self.module)
            bytes_written += stream.write_pstr(self.symbol)
        return bytes_written

    @override
    @classmethod
    def read(cls, stream: BinaryStream) -> Self:
        t: int = stream.read_uint8()
        assert t == cls.command
        mode: LinkType = LinkType(stream.read_uint8())
        offset: int | None = None
        if mode != LinkType.GCODE:
            offset = stream.read_sdisp()
        area_tag: int | None = None
        if mode in {LinkType.AREA, LinkType.LEN, LinkType.LAST}:
            area_tag = stream.read_udisp()
        module: str | None = None
        symbol: str | None = None
        if mode in {LinkType.SYMBOL, LinkType.GCODE}:
            module = stream.read_pstr()
            symbol = stream.read_pstr()
        return cls(mode, offset, area_tag, module, symbol)


@dataclass(slots=True, frozen=True)
class NopCmd(BaseCmd):
    """Dataclass for nop command."""

    command: ClassVar[Cmd] = Cmd.NOP
    """Command byte for class."""


@dataclass(slots=True, frozen=True)
class RepeatNopCmd(BaseCmd):
    """Dataclass for repeat nop command."""

    command: ClassVar[Cmd] = Cmd.REPEAT_NOP
    """Command byte for class."""

    data: bytes
    """Ignored data."""

    @override
    def __str__(self) -> str:
        return f"{self._cls()} length:{len(self.data)}"

    @override
    def write(self, stream: BinaryStream) -> int:
        bytes_written: int = super().write(stream)
        bytes_written += stream.write_vdata(self.data)
        return bytes_written

    @override
    @classmethod
    def read(cls, stream: BinaryStream) -> Self:
        t: int = stream.read_uint8()
        assert t == cls.command
        data: bytes = stream.read_vdata()
        return cls(data)


@dataclass(slots=True, frozen=True)
class CommentCmd(BaseCmd):
    """Dataclass for comment command."""

    command: ClassVar[Cmd] = Cmd.COMMENT
    """Command byte for class."""

    data: bytes
    """Comment data."""

    @override
    def __str__(self) -> str:
        return f"{self._cls()} comment:{self.data!r}"

    @override
    def write(self, stream: BinaryStream) -> int:
        bytes_written: int = super().write(stream)
        bytes_written += stream.write_pdata(self.data)
        return bytes_written

    @override
    @classmethod
    def read(cls, stream: BinaryStream) -> Self:
        t: int = stream.read_uint8()
        assert t == cls.command
        data: bytes = stream.read_pdata()
        return cls(data)


@dataclass(slots=True, frozen=True)
class SBCmd(BaseCmd):
    """Dataclass for define SB command."""

    command: ClassVar[Cmd] = Cmd.SB
    """Command byte for class."""

    mode: SBType
    """:class:`SBType` type of SB definition."""
    area_tag: int | None
    """Area for SB definition.
    
    Required for SB definition type :attr:`SBType.AREA`.
    """
    offset: int
    """Offset for SB definition."""
    module: str | None
    """Module name for SB definition.
    
    Required for SB definition type :attr:`SBType.SYMBOL`.
    """
    symbol: str | None
    """Symbol name for SB definition.
    
    Required for SB definition type :attr:`SBType.SYMBOL`.
    """

    def __post_init__(self) -> None:
        """Dataclass post-init validating command data."""
        if self.mode == SBType.AREA and self.area_tag is None:
            msg = "SB type AREA requires area"
            raise AOFError(msg)
        if self.mode == SBType.SYMBOL and (self.module is None or self.symbol is None):
            msg = "SB type SYMBOL requires module and symbol"
            raise AOFError(msg)

    @override
    def __str__(self) -> str:
        details: str = ""
        if self.mode == SBType.AREA:
            details += f" area:{self.area_tag}"
        if self.mode == SBType.SYMBOL:
            details += f" symbol:{full_sym(self.module, self.symbol)}"
        details += f" offset:{self.offset}"
        return f"{self._cls()} type:{self.mode.name}{details}"

    @override
    def write(self, stream: BinaryStream) -> int:
        bytes_written: int = super().write(stream)
        bytes_written += stream.write_uint8(self.mode)
        if self.mode == SBType.AREA:
            assert self.area_tag is not None
            bytes_written += stream.write_udisp(self.area_tag)
        bytes_written += stream.write_sdisp(self.offset)
        if self.mode == SBType.SYMBOL:
            assert self.module is not None
            assert self.symbol is not None
            bytes_written += stream.write_pstr(self.module)
            bytes_written += stream.write_pstr(self.symbol)
        return bytes_written

    @override
    @classmethod
    def read(cls, stream: BinaryStream) -> Self:
        t: int = stream.read_uint8()
        assert t == cls.command
        mode: SBType = SBType(stream.read_uint8())
        area_tag: int | None = None
        if mode == SBType.AREA:
            area_tag = stream.read_udisp()
        offset: int = stream.read_sdisp()
        module: str | None = None
        symbol: str | None = None
        if mode == SBType.SYMBOL:
            module = stream.read_pstr()
            symbol = stream.read_pstr()
        return cls(mode, area_tag, offset, module, symbol)


@dataclass(slots=True, frozen=True)
class EntryCmd(BaseCmd):
    """Dataclass for define entry command."""

    command: ClassVar[Cmd] = Cmd.ENTRY
    """Command byte for class."""

    offset: int
    """Offset of program entry."""

    @override
    def __str__(self) -> str:
        return f"{self._cls()} offset:{self.offset}"

    @override
    def write(self, stream: BinaryStream) -> int:
        bytes_written: int = super().write(stream)
        bytes_written += stream.write_udisp(self.offset)
        return bytes_written

    @override
    @classmethod
    def read(cls, stream: BinaryStream) -> Self:
        t: int = stream.read_uint8()
        assert t == cls.command
        offset: int = stream.read_udisp()
        return cls(offset)


@dataclass(slots=True, frozen=True)
class HandlerCmd(BaseCmd):
    """Dataclass for define handler command."""

    command: ClassVar[Cmd] = Cmd.HANDLER
    """Command byte for class."""

    offset: int
    """Offset of handler routine."""

    @override
    def __str__(self) -> str:
        return f"{self._cls()} offset:{self.offset}"

    @override
    def write(self, stream: BinaryStream) -> int:
        bytes_written: int = super().write(stream)
        bytes_written += stream.write_udisp(self.offset)
        return bytes_written

    @override
    @classmethod
    def read(cls, stream: BinaryStream) -> Self:
        t: int = stream.read_uint8()
        assert t == cls.command
        offset: int = stream.read_udisp()
        return cls(offset)


@dataclass(slots=True, frozen=True)
class TypeDictCmd(BaseCmd):
    """Dataclass for define type dictionary command."""

    command: ClassVar[Cmd] = Cmd.TYPE_DICT
    """Command byte for class."""

    data: bytes
    """Type information data."""

    @override
    def __str__(self) -> str:
        return f"{self._cls()} length:{len(self.data)}"

    @override
    def write(self, stream: BinaryStream) -> int:
        bytes_written: int = super().write(stream)
        bytes_written += stream.write_vdata(self.data)
        return bytes_written

    @override
    @classmethod
    def read(cls, stream: BinaryStream) -> Self:
        t: int = stream.read_uint8()
        assert t == cls.command
        data: bytes = stream.read_vdata()
        return cls(data)


class Module:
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
        self.sb: BaseSB | None = None
        """SB type for module."""
        self.equates: dict[int, list[str]] = {}
        """Dict of lists of equates in module, keyed by offset."""

    @override
    def __str__(self) -> str:
        return f"Module name:{self.name!r} commands:{len(self.commands)} areas:{len(self.areas)}"

    def write(self, stream: BinaryStream) -> int:
        """Write all commands in module to given stream.

        :param stream: stream to write commands to
        :type stream: BinaryStream
        :return: count of bytes written
        :rtype: int
        """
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
        if self.parsed:
            msg: str = "Already parsed"
            raise AOFError(msg)
        c: Cmd | None = None
        while t := stream.peek(1):
            c = Cmd(t[0])
            assert c is not None
            self.commands.append(Module._cmd_map[c].read(stream))
            if c in [Cmd.MODULE_END, Cmd.FILE_END]:
                break
        self.parse()
        return stream.eof() or c == Cmd.FILE_END

    def add_equate(self, offset: int, equate: str) -> None:
        """Add equate to module.

        :param offset: equate offset
        :type offset: int
        :param equate: equate name
        :type equate: str
        """
        if offset not in self.equates:
            self.equates[offset] = []
        if equate not in self.equates[offset]:
            self.equates[offset].append(equate)

    def parse(self) -> None:
        """Parse all commands from command list in module.

        Will throw an exception if module already parsed.
        """
        if self.parsed:
            msg: str = "Already parsed"
            raise AOFError(msg)
        self._process_header()
        self._process_areas()
        self._process_symbols()
        self._process_links()
        self._process_data()
        self._process_other()
        self.parsed = True

    def _process_header(self) -> None:
        seen_header: bool = False
        for cmd in filter(lambda c: c.command == Cmd.MODULE_HEADER, self.commands):
            assert isinstance(cmd, ModuleHeaderCmd)
            if seen_header:
                msg: str = "Multiple module header commands"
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
        for area_tag, cmd in enumerate(filter(lambda c: c.command == Cmd.AREA, self.commands), start=1):
            assert isinstance(cmd, AreaCmd)
            flags: AreaFlag = cmd.flags & ~AreaFlag.OPT_ONLY
            area: Area
            int_name: str
            if AreaFlag.CODE in flags:
                if self.code_area is not None:
                    msg: str = "Multiple code areas"
                    raise AOFError(msg)
                int_name = f"CODE{area_tag}"
                if cmd.name:
                    int_name += f"_{cmd.name}"
                area = CodeArea(area_tag, flags, cmd.name, cmd.align, cmd.size, int_name)
                assert isinstance(area, CodeArea)
                self.code_area = area
            elif AreaFlag.COMMON in flags:
                int_name = f"COMN{area_tag}"
                if cmd.name:
                    int_name += f"_{cmd.name}"
                area = CommonArea(area_tag, flags, cmd.name, cmd.align, cmd.size, int_name)
                assert isinstance(area, CommonArea)
                self.common_areas[area.name] = area
            else:
                int_name = f"DATA{area_tag}"
                if cmd.name:
                    int_name += f"_{cmd.name}"
                area = Area(area_tag, flags, cmd.name, cmd.align, cmd.size, int_name)
            self.areas[area_tag] = area

    def _process_symbols(self) -> None:
        msg: str
        for cmd in filter(lambda c: c.command == Cmd.SYMBOL, self.commands):
            assert isinstance(cmd, SymbolCmd)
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
                    symbol = CodeSymbol(cmd.offset, cmd.name, type_info=type_info, area=area)
                    area.add_symbol(symbol)
                case SymbolType.DATA | SymbolType.DATA_T:
                    assert cmd.area_tag is not None
                    area = self.areas.get(cmd.area_tag)
                    if area is None:
                        msg = "Data symbol with missing area"
                        raise AOFError(msg)
                    symbol = DataSymbol(cmd.offset, cmd.name, type_info=type_info, area=area)
                    area.add_symbol(symbol)
                case SymbolType.ABS | SymbolType.ABS_T:
                    symbol = AbsoluteSymbol(cmd.offset, cmd.name, type_info=type_info)
                    self.add_equate(cmd.offset, cmd.name)
            if symbol.name in self.symbols:
                msg = "Duplicate symbol name"
                raise AOFError(msg)
            self.symbols[symbol.name] = symbol

    def _process_links(self) -> None:
        msg: str
        for cmd in filter(lambda c: c.command == Cmd.LINK, self.commands):
            assert isinstance(cmd, LinkCmd)
            area: Area | None
            link: BaseLink
            label: str
            match cmd.mode:
                case LinkType.CONST:
                    assert cmd.offset is not None
                    label = f"lnk_{cmd.offset}"
                    link = ConstLink(cmd.ext_no, offset=cmd.offset, label=label)
                    self.add_equate(cmd.offset, label)
                case LinkType.AREA:
                    assert cmd.area_tag is not None
                    assert cmd.offset is not None
                    area = self.areas.get(cmd.area_tag)
                    if area is None:
                        msg = "Area link with missing area"
                        raise AOFError(msg)
                    label = f"lnk_{area.int_name.lower()}"
                    if cmd.offset > 0:
                        label += f"_{cmd.offset}"
                    link = AreaLink(cmd.ext_no, area=area, offset=cmd.offset, label=label)
                    area.add_label(cmd.offset, label)
                case LinkType.SYMBOL:
                    assert cmd.module is not None
                    assert cmd.symbol is not None
                    assert cmd.offset is not None
                    link = SymbolLink(cmd.ext_no, module=cmd.module, symbol=cmd.symbol, offset=cmd.offset)
                case LinkType.GCODE:
                    assert cmd.module is not None
                    assert cmd.symbol is not None
                    link = GlobalCodeLink(cmd.ext_no, module=cmd.module, symbol=cmd.symbol)
                case LinkType.LCODE:
                    assert cmd.offset is not None
                    area = self.code_area
                    if area is None:
                        msg = "Local code link with no code area"
                        raise AOFError(msg)
                    assert isinstance(area, CodeArea)
                    label = f"lnk_{area.int_name.lower()}_{cmd.offset}"
                    link = LocalCodeLink(cmd.ext_no, area=area, offset=cmd.offset, label=label)
                    area.add_label(cmd.offset, label)
                case LinkType.LEN:
                    assert cmd.area_tag is not None
                    assert cmd.offset is not None
                    area = self.areas.get(cmd.area_tag)
                    if area is None:
                        msg = "Area length link with missing area"
                        raise AOFError(msg)
                    label = f"lnk_len_{area.int_name.lower()}"
                    if cmd.offset > 0:
                        label += f"_{cmd.offset}"
                    link = AreaLenLink(cmd.ext_no, area=area, offset=cmd.offset, label=label)
                case LinkType.LAST:
                    assert cmd.area_tag is not None
                    assert cmd.offset is not None
                    area = self.areas.get(cmd.area_tag)
                    if area is None:
                        msg = "Area last link with missing area"
                        raise AOFError(msg)
                    label = f"lnk_lst_{area.int_name.lower()}"
                    if cmd.offset > 0:
                        label += f"_{cmd.offset}"
                    link = AreaLastLink(cmd.ext_no, area=area, offset=cmd.offset, label=label)
            if cmd.ext_no in self.linktable:
                msg = "Duplicate link ext_no"
                raise AOFError(msg)
            self.linktable[cmd.ext_no] = link

    def _process_data(self) -> None:
        msg: str
        cur_area: Area | None = self.areas.get(1)
        cur_offset: int = 0
        for cmd in filter(lambda c: c.command in {Cmd.POS, Cmd.STORE, Cmd.REPEAT_STORE, Cmd.RELOC}, self.commands):
            match cmd:
                case PosCmd():
                    cur_area = self.areas.get(cmd.area_tag)
                    cur_offset = cmd.offset
                    if cur_area is None:
                        msg = "PosCmd found with invalid area_tag"
                        raise AOFError(msg)
                case StoreCmd():
                    if cur_area is None:
                        msg = "StoreCmd found with no valid area"
                        raise AOFError(msg)
                    cur_area.store(cmd.data, cur_offset)
                    cur_offset += len(cmd.data)
                case RepeatStoreCmd():
                    if cur_area is None:
                        msg = "RepeatStoreCmd found with no valid area"
                        raise AOFError(msg)
                    cur_area.store(cmd.data * cmd.count, cur_offset)
                    cur_offset += len(cmd.data) * cmd.count
                case RelocCmd():
                    if cur_area is None:
                        msg = "RelocCmd found with no valid area"
                        raise AOFError(msg)
                    self._process_reloc(cur_area, cur_offset, cmd)
                    cur_area.store(RELOC_DATA, cur_offset)
                    cur_offset += 4
                case _:
                    pass

    def _process_reloc(self, reloc_area: "Area", reloc_offset: int, cmd: RelocCmd) -> None:
        msg: str
        area: Area | None
        reloc: BaseReloc
        match cmd.mode:
            case LinkType.CONST:
                assert cmd.offset is not None
                label = f"rel_{cmd.offset}"
                reloc = ConstReloc(reloc_area, reloc_offset, offset=cmd.offset, label=label)
                self.add_equate(cmd.offset, label)
            case LinkType.AREA:
                assert cmd.area_tag is not None
                assert cmd.offset is not None
                area = self.areas.get(cmd.area_tag)
                if area is None:
                    msg = "Area reloc with missing area"
                    raise AOFError(msg)
                label = f"rel_{area.int_name.lower()}"
                if cmd.offset > 0:
                    label += f"_{cmd.offset}"
                reloc = AreaReloc(reloc_area, reloc_offset, area=area, offset=cmd.offset, label=label)
                area.add_label(cmd.offset, label)
            case LinkType.SYMBOL:
                assert cmd.module is not None
                assert cmd.symbol is not None
                assert cmd.offset is not None
                reloc = SymbolReloc(reloc_area, reloc_offset, module=cmd.module, symbol=cmd.symbol, offset=cmd.offset)
            case LinkType.GCODE:
                assert cmd.module is not None
                assert cmd.symbol is not None
                reloc = GlobalCodeReloc(reloc_area, reloc_offset, module=cmd.module, symbol=cmd.symbol)
            case LinkType.LCODE:
                assert cmd.offset is not None
                area = self.code_area
                if area is None:
                    msg = "Local code reloc with no code area"
                    raise AOFError(msg)
                assert isinstance(area, CodeArea)
                label = f"rel_{area.int_name.lower()}_{cmd.offset}"
                reloc = LocalCodeReloc(reloc_area, reloc_offset, area=area, offset=cmd.offset, label=label)
                area.add_label(cmd.offset, label)
            case LinkType.LEN:
                assert cmd.area_tag is not None
                assert cmd.offset is not None
                area = self.areas.get(cmd.area_tag)
                if area is None:
                    msg = "Area length reloc with missing area"
                    raise AOFError(msg)
                label = f"rel_len_{area.int_name.lower()}"
                if cmd.offset > 0:
                    label += f"_{cmd.offset}"
                reloc = AreaLenReloc(reloc_area, reloc_offset, area=area, offset=cmd.offset, label=label)
            case LinkType.LAST:
                assert cmd.area_tag is not None
                assert cmd.offset is not None
                area = self.areas.get(cmd.area_tag)
                if area is None:
                    msg = "Area last reloc with missing area"
                    raise AOFError(msg)
                label = f"rel_lst_{area.int_name.lower()}"
                if cmd.offset > 0:
                    label += f"_{cmd.offset}"
                reloc = AreaLastReloc(reloc_area, reloc_offset, area=area, offset=cmd.offset, label=label)
        if reloc_offset in reloc_area.relocs:
            msg = "Duplicate reloc offset"
            raise AOFError(msg)
        reloc_area.relocs[reloc_offset] = reloc

    def _process_other(self) -> None:
        msg: str
        for cmd in filter(lambda c: c.command in {Cmd.ENTRY, Cmd.HANDLER, Cmd.SB}, self.commands):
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
                    sb: BaseSB
                    label: str
                    match cmd.mode:
                        case SBType.CONSTANT:
                            label = f"sb_{cmd.offset}"
                            sb = AbsoluteSB(cmd.offset, label=label)
                            self.add_equate(cmd.offset, label)
                        case SBType.AREA:
                            assert cmd.area_tag is not None
                            area: Area | None = self.areas.get(cmd.area_tag)
                            if area is None:
                                msg = "Area DEFSB with missing area"
                                raise AOFError(msg)
                            label = f"sb_{area.int_name.lower()}"
                            if cmd.offset > 0:
                                label += f"_{cmd.offset}"
                            sb = AreaSB(cmd.offset, area=area, label=label)
                            area.add_label(cmd.offset, label)
                        case SBType.SYMBOL:
                            assert cmd.module is not None
                            assert cmd.symbol is not None
                            sb = SymbolSB(cmd.offset, module=cmd.module, symbol=cmd.symbol)
                    self.sb = sb
                case _:
                    pass


class Area:
    """Class implementing :class:`Area` in aof module."""

    def __init__(self, area_tag: int, flags: AreaFlag, name: str, align: int, size: int, int_name: str) -> None:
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
        :param int_name: internal name of area
        :type int_name: str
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
        self.data: bytearray = bytearray(size)
        """Area data."""
        self.set_data: bytearray = bytearray(size)
        """Array of area data that has been set by store command."""
        self.symbols: dict[str, BaseSymbol] = {}
        """Dict of symbols in area, keyed by symbol name."""
        self.relocs: dict[int, BaseReloc] = {}
        """Dict of relocs in area, keyed by offset."""
        self.labels: dict[int, list[str]] = {}
        """Dict of lists of labels in area, keyed by offset."""
        self.int_name: str = int_name

    @override
    def __str__(self) -> str:
        if AreaFlag.COMDEF in self.flags:
            details = "COMDEF"
        elif AreaFlag.COMMON in self.flags:
            details = "COMMON"
        elif AreaFlag.CODE in self.flags:
            details = "CODE"
        else:
            details = "DATA"
        return f"{self.__class__.__name__} type:{details} int_name:{self.int_name} size:{len(self.data)}"

    def store(self, data: bytes, offset: int) -> None:
        """Store data in :class:`Area`.

        :param data: data to store
        :type data: bytes
        :param offset: offset to store data
        :type offset: int
        """
        if len(data) + offset > len(self.data):
            msg: str = "store past end of area"
            raise AOFError(msg)
        self.data[offset : offset + len(data)] = data
        self.set_data[offset : offset + len(data)] = b"\xff" * len(data)

    def add_symbol(self, symbol: "BaseSymbol") -> None:
        """Add symbol to area.

        :param symbol: :class:`BaseSymbol` to add
        :type symbol: BaseSymbol
        """
        if symbol.offset >= len(self.data) and not (len(self.data) == 0 and symbol.offset == 0):
            msg: str = "Symbol outside area"
            raise AOFError(msg)
        self.symbols[symbol.name] = symbol
        self.add_label(symbol.offset, symbol.name)

    def add_label(self, offset: int, label: str) -> None:
        """Add label to area offset.

        :param offset: label offset
        :type offset: int
        :param label: label name
        :type label: str
        """
        if offset not in self.labels:
            self.labels[offset] = []
        if label not in self.labels[offset]:
            self.labels[offset].append(label)


class CodeArea(Area):
    """Class implementing :class:`CodeArea` in aof module."""

    def __init__(self, area_tag: int, flags: AreaFlag, name: str, align: int, size: int, int_name: str) -> None:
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
        :param int_name: internal name of area
        :type int_name: str
        """
        super().__init__(area_tag, flags, name, align, size, int_name)
        self.entry: int | None = None
        """Offset of code entry if present in area."""
        self.handler: int | None = None
        """Offset of handler entry if present in area."""
        if AreaFlag.CODE not in self.flags:
            msg: str = "CodeArea without CODE flag"
            raise AOFError(msg)

    def set_entry(self, offset: int) -> None:
        """Set entry offset for :class:`CodeArea`.

        :param offset: entry offset
        :type offset: int
        """
        if offset >= len(self.data):
            msg: str = "Entry outside code area"
            raise AOFError(msg)
        self.entry = offset
        self.add_label(offset, "entry_")

    def set_handler(self, offset: int) -> None:
        """Set handler offset for :class:`CodeArea`.

        :param offset: handler offset
        :type offset: int
        """
        if offset >= len(self.data):
            msg: str = "Handler outside code area"
            raise AOFError(msg)
        self.handler = offset
        self.add_label(offset, "handler_")


class CommonArea(Area):
    """Class implementing :class:`CommonArea` in aof module."""

    def __init__(self, area_tag: int, flags: AreaFlag, name: str, align: int, size: int, int_name: str) -> None:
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
        :param int_name: internal name of area
        :type int_name: str
        """
        super().__init__(area_tag, flags, name, align, size, int_name)
        if AreaFlag.COMMON not in self.flags:
            msg: str = "CommonArea without COMMON flag"
            raise AOFError(msg)


class BaseSymbol:
    """Base class of symbol."""

    def __init__(self, offset: int, name: str, *, type_info: bytes | None = None) -> None:
        """Initialise new :class:`BaseSymbol`.

        :param offset: symbol offset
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
    def __str__(self) -> str:
        return f"{self._cls()} name:{self.name!r} offset:{self.offset}"

    def _cls(self) -> str:
        """Return class name.

        :return: class name
        :rtype: str
        """
        return self.__class__.__name__


class AbsoluteSymbol(BaseSymbol):
    """Class implementing :class:`AbsoluteSymbol`."""


class DataSymbol(BaseSymbol):
    """Class implementing :class:`DataSymbol`."""

    def __init__(self, offset: int, name: str, *, area: Area, type_info: bytes | None = None) -> None:
        """Initialise new :class:`DataSymbol`.

        :param offset: symbol offset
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
    def __str__(self) -> str:
        return f"{self._cls()} name:{self.name!r} offset:{self.offset} area:{self.area.int_name}"


class CodeSymbol(BaseSymbol):
    """Class implementing :class:`CodeSymbol`."""

    def __init__(self, offset: int, name: str, *, area: CodeArea, type_info: bytes | None = None) -> None:
        """Initialise new :class:`CodeSymbol`.

        :param offset: symbol offset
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
    def __str__(self) -> str:
        return f"{self._cls()} offset:{self.offset}"

    def _cls(self) -> str:
        """Return class name.

        :return: class name
        :rtype: str
        """
        return self.__class__.__name__


class AbsoluteSB(BaseSB):
    """Class implementing :class:`AbsoluteSB`."""

    def __init__(self, offset: int, label: str) -> None:
        """Initialise new :class:`AbsoluteSB`.

        :param offset: SB offset
        :type offset: int
        :param label: SB label
        :type label: str
        """
        super().__init__(offset)
        self.label: str = label
        """SB label."""

    @override
    def __str__(self) -> str:
        return f"{self._cls()} offset:{self.offset} label:{self.label}"


class AreaSB(BaseSB):
    """Class implementing :class:`AreaSB`."""

    def __init__(self, offset: int, *, area: Area, label: str) -> None:
        """Initialise new :class:`AreaSB`.

        :param offset: SB offset
        :type offset: int
        :param area: SB area
        :type area: Area
        :param label: SB label
        :type label: str
        """
        super().__init__(offset)
        self.area: Area = area
        """SB area."""
        self.label: str = label
        """SB label."""

    @override
    def __str__(self) -> str:
        return f"{self._cls()} area:{self.area.int_name} offset:{self.offset} label:{self.label}"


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
    def __str__(self) -> str:
        return f"{self._cls()} symbol:{full_sym(self.module, self.symbol)} offset:{self.offset}"


class BaseLink:
    """Base class of link."""

    def __init__(self, ext_no: int) -> None:
        """Initialise new :class:`BaseLink`.

        :param ext_no: link index
        :type ext_no: int
        """
        self.ext_no: int = ext_no
        """Link index."""

    @override
    def __str__(self) -> str:
        return f"{self._cls()} ext_no:{self.ext_no}"

    def _cls(self) -> str:
        """Return class name.

        :return: class name
        :rtype: str
        """
        return self.__class__.__name__


class ConstLink(BaseLink):
    """Class implementing :class:`ConstLink`."""

    def __init__(self, ext_no: int, *, offset: int, label: str) -> None:
        """Initialise new :class:`ConstLink`.

        :param ext_no: link index
        :type ext_no: int
        :param offset: entry offset
        :type offset: int
        :param label: entry label
        :type label: str
        """
        super().__init__(ext_no)
        self.offset: int = offset
        """Entry offset."""
        self.label: str = label
        """Entry label."""

    @override
    def __str__(self) -> str:
        return f"{self._cls()} ext_no:{self.ext_no} offset:{self.offset} label:{self.label}"


class AreaLink(BaseLink):
    """Class implementing :class:`AreaLink`."""

    def __init__(self, ext_no: int, *, area: Area, offset: int, label: str) -> None:
        """Initialise new :class:`AreaLink`.

        :param ext_no: link index
        :type ext_no: int
        :param area: entry area
        :type area: Area
        :param offset: entry offset
        :type offset: int
        :param label: entry label
        :type label: str
        """
        super().__init__(ext_no)
        self.area: Area = area
        """Entry :class:`Area`."""
        self.offset: int = offset
        """Entry offset."""
        self.label: str = label
        """Entry label."""

    @override
    def __str__(self) -> str:
        return f"{self._cls()} ext_no:{self.ext_no} area:{self.area.int_name} offset:{self.offset} label:{self.label}"


class SymbolLink(BaseLink):
    """Class implementing :class:`SymbolLink`."""

    def __init__(self, ext_no: int, *, module: str, symbol: str, offset: int = 0) -> None:
        """Initialise new :class:`SymbolLink`.

        :param ext_no: link index
        :type ext_no: int
        :param module: symbol module
        :type module: str
        :param symbol: symbol name
        :type symbol: str
        :param offset: symbol offset
        :type offset: int, optional
        """
        super().__init__(ext_no)
        self.module: str = module
        """Symbol module."""
        self.symbol: str = symbol
        """Symbol name."""
        self.offset: int = offset
        """Symbol offset."""

    @override
    def __str__(self) -> str:
        return f"{self._cls()} ext_no:{self.ext_no} symbol:{full_sym(self.module, self.symbol)} offset:{self.offset}"


class GlobalCodeLink(BaseLink):
    """Class implementing :class:`GlobalCodeLink`."""

    def __init__(self, ext_no: int, *, module: str, symbol: str) -> None:
        """Initialise new :class:`GlobalCodeLink`.

        :param ext_no: link index
        :type ext_no: int
        :param module: symbol module
        :type module: str
        :param symbol: symbol name
        :type symbol: str
        """
        super().__init__(ext_no)
        self.module: str = module
        """Symbol module."""
        self.symbol: str = symbol
        """Symbol name."""

    @override
    def __str__(self) -> str:
        return f"{self._cls()} ext_no:{self.ext_no} symbol:{full_sym(self.module, self.symbol)}"


class LocalCodeLink(BaseLink):
    """Class implementing :class:`LocalCodeLink`."""

    def __init__(self, ext_no: int, *, area: CodeArea, offset: int, label: str) -> None:
        """Initialise new :class:`LocalCodeLink`.

        :param ext_no: link index
        :type ext_no: int
        :param area: link area
        :type area: CodeArea
        :param offset: link offset
        :type offset: int
        :param label: link label
        :type label: str
        """
        super().__init__(ext_no)
        self.area: CodeArea = area
        """Link :class:`CodeArea`."""
        self.offset: int = offset
        """Link offset."""
        self.label: str = label
        """Link label."""

    @override
    def __str__(self) -> str:
        return f"{self._cls()} ext_no:{self.ext_no} offset:{self.offset} label:{self.label}"


class AreaLenLink(BaseLink):
    """Class implementing :class:`AreaLenLink`."""

    def __init__(self, ext_no: int, *, area: Area, offset: int, label: str) -> None:
        """Initialise new :class:`AreaLenLink`.

        :param ext_no: link index
        :type ext_no: int
        :param area: link area
        :type area: Area
        :param offset: link offset
        :type offset: int
        :param label: link label
        :typ label: str
        """
        super().__init__(ext_no)
        self.area: Area = area
        """Link :class:`Area`."""
        self.offset: int = offset
        """Link offset."""
        self.label: str = label
        """Link label."""

    @override
    def __str__(self) -> str:
        return f"{self._cls()} ext_no:{self.ext_no} area:{self.area.int_name} offset:{self.offset} label:{self.label}"


class AreaLastLink(BaseLink):
    """Class implementing :class:`AreaLastLink`."""

    def __init__(self, ext_no: int, *, area: Area, offset: int, label: str) -> None:
        """Initialise new :class:`AreaLastLink`.

        :param ext_no: link index
        :type ext_no: int
        :param area: link area
        :type area: Area
        :param offset: link offset
        :type offset: int
        :param label: link label
        :type label: str
        """
        super().__init__(ext_no)
        self.area: Area = area
        """Link :class:`Area`."""
        self.offset: int = offset
        """Link offset."""
        self.label: str = label
        """Link label."""

    @override
    def __str__(self) -> str:
        return f"{self._cls()} ext_no:{self.ext_no} area:{self.area.int_name} offset:{self.offset} label:{self.label}"


class BaseReloc:
    """Base class of reloc."""

    def __init__(self, reloc_area: Area, reloc_offset: int) -> None:
        """Initialise new :class:`BaseReloc`.

        :param reloc_area: :class:`Area` containing reloc
        :type reloc_area: Area
        :param reloc_offset: offset of reloc within area
        :type reloc_offset: int
        """
        self.reloc_area: Area = reloc_area
        """:class:`Area` containing reloc."""
        self.reloc_offset: int = reloc_offset
        """offset of reloc within area."""

    @override
    def __str__(self) -> str:
        return f"{self._cls()} r_area:{self.reloc_area.int_name} r_offset:{self.reloc_offset}"

    def _cls(self) -> str:
        """Return class name.

        :return: class name
        :rtype: str
        """
        return self.__class__.__name__


class ConstReloc(BaseReloc):
    """Class implementing :class:`ConstReloc`."""

    def __init__(self, reloc_area: Area, reloc_offset: int, *, offset: int, label: str) -> None:
        """Initialise new :class:`ConstReloc`.

        :param reloc_area: :class:`Area` containing reloc
        :type reloc_area: Area
        :param reloc_offset: offset of reloc within area
        :type reloc_offset: int
        :param offset: entry offset
        :type offset: int
        :param label: entry label
        :type label: str
        """
        super().__init__(reloc_area, reloc_offset)
        self.offset: int = offset
        """Entry offset."""
        self.label: str = label
        """Entry label."""

    @override
    def __str__(self) -> str:
        return (
            f"{self._cls()} r_area:{self.reloc_area.int_name} r_offset:{self.reloc_offset}"
            f" offset:{self.offset} label:{self.label}"
        )


class AreaReloc(BaseReloc):
    """Class implementing :class:`AreaReloc`."""

    def __init__(self, reloc_area: Area, reloc_offset: int, *, area: Area, offset: int, label: str) -> None:
        """Initialise new :class:`AreaReloc`.

        :param reloc_area: :class:`Area` containing reloc
        :type reloc_area: Area
        :param reloc_offset: offset of reloc within area
        :type reloc_offset: int
        :param area: entry area
        :type area: Area
        :param offset: entry offset
        :type offset: int
        :param label: entry label
        :type label: str
        """
        super().__init__(reloc_area, reloc_offset)
        self.area: Area = area
        """Entry :class:`Area`."""
        self.offset: int = offset
        """Entry offset."""
        self.label: str = label
        """Entry label."""

    @override
    def __str__(self) -> str:
        return (
            f"{self._cls()} r_area:{self.reloc_area.int_name} r_offset:{self.reloc_offset}"
            f" area:{self.area.int_name} offset:{self.offset} label:{self.label}"
        )


class SymbolReloc(BaseReloc):
    """Class implementing :class:`SymbolReloc`."""

    def __init__(self, reloc_area: Area, reloc_offset: int, *, module: str, symbol: str, offset: int = 0) -> None:
        """Initialise new :class:`SymbolReloc`.

        :param reloc_area: :class:`Area` containing reloc
        :type reloc_area: Area
        :param reloc_offset: offset of reloc within area
        :type reloc_offset: int
        :param module: symbol module
        :type module: str
        :param symbol: symbol name
        :type symbol: str
        :param offset: symbol offset
        :type offset: int, optional
        """
        super().__init__(reloc_area, reloc_offset)
        self.module: str = module
        """Symbol module."""
        self.symbol: str = symbol
        """Symbol name."""
        self.offset: int = offset
        """Symbol offset."""

    @override
    def __str__(self) -> str:
        return (
            f"{self._cls()} r_area:{self.reloc_area.int_name} r_offset:{self.reloc_offset}"
            f" symbol:{full_sym(self.module, self.symbol)} offset:{self.offset}"
        )


class GlobalCodeReloc(BaseReloc):
    """Class implementing :class:`GlobalCodeReloc`."""

    def __init__(self, reloc_area: Area, reloc_offset: int, *, module: str, symbol: str) -> None:
        """Initialise new :class:`GlobalCodeReloc`.

        :param reloc_area: :class:`Area` containing reloc
        :type reloc_area: Area
        :param reloc_offset: offset of reloc within area
        :type reloc_offset: int
        :param module: symbol module
        :type module: str
        :param symbol: symbol name
        :type symbol: str
        """
        super().__init__(reloc_area, reloc_offset)
        self.module: str = module
        """Symbol module."""
        self.symbol: str = symbol
        """Symbol name."""

    @override
    def __str__(self) -> str:
        return (
            f"{self._cls()} r_area:{self.reloc_area.int_name} r_offset:{self.reloc_offset}"
            f" symbol:{full_sym(self.module, self.symbol)}"
        )


class LocalCodeReloc(BaseReloc):
    """Class implementing :class:`LocalCodeReloc`."""

    def __init__(self, reloc_area: Area, reloc_offset: int, *, area: CodeArea, offset: int, label: str) -> None:
        """Initialise new :class:`LocalCodeReloc`.

        :param reloc_area: :class:`Area` containing reloc
        :type reloc_area: Area
        :param reloc_offset: offset of reloc within area
        :type reloc_offset: int
        :param area: link area
        :type area: CodeArea
        :param offset: link offset
        :type offset: int
        :param label: link label
        :type label: str
        """
        super().__init__(reloc_area, reloc_offset)
        self.area: CodeArea = area
        """Link :class:`CodeArea`."""
        self.offset: int = offset
        """Link offset."""
        self.label: str = label
        """Link label."""

    @override
    def __str__(self) -> str:
        return (
            f"{self._cls()} r_area:{self.reloc_area.int_name} r_offset:{self.reloc_offset}"
            f" offset:{self.offset} label:{self.label}"
        )


class AreaLenReloc(BaseReloc):
    """Class implementing :class:`AreaLenReloc`."""

    def __init__(self, reloc_area: Area, reloc_offset: int, *, area: Area, offset: int, label: str) -> None:
        """Initialise new :class:`AreaLenReloc`.

        :param reloc_area: :class:`Area` containing reloc
        :type reloc_area: Area
        :param reloc_offset: offset of reloc within area
        :type reloc_offset: int
        :param area: link area
        :type area: Area
        :param offset: link offset
        :type offset: int
        :param label: link label
        :type label: str
        """
        super().__init__(reloc_area, reloc_offset)
        self.area: Area = area
        """Link :class:`Area`."""
        self.offset: int = offset
        """Link offset."""
        self.label: str = label
        """Link label."""

    @override
    def __str__(self) -> str:
        return (
            f"{self._cls()} r_area:{self.reloc_area.int_name} r_offset:{self.reloc_offset}"
            f" area:{self.area.int_name} offset:{self.offset} label:{self.label}"
        )


class AreaLastReloc(BaseReloc):
    """Class implementing :class:`AreaLastReloc`."""

    def __init__(self, reloc_area: Area, reloc_offset: int, *, area: Area, offset: int, label: str) -> None:
        """Initialise new :class:`AreaLastReloc`.

        :param reloc_area: :class:`Area` containing reloc
        :type reloc_area: Area
        :param reloc_offset: offset of reloc within area
        :type reloc_offset: int
        :param area: link area
        :type area: Area
        :param offset: link offset
        :type offset: int
        :param label: link label
        :type label: str
        """
        super().__init__(reloc_area, reloc_offset)
        self.area: Area = area
        """Link :class:`Area`."""
        self.offset: int = offset
        """Link offset."""
        self.label: str = label
        """Link label."""

    @override
    def __str__(self) -> str:
        return (
            f"{self._cls()} r_area:{self.reloc_area.int_name} r_offset:{self.reloc_offset}"
            f" area:{self.area.int_name} offset:{self.offset} label:{self.label}"
        )
