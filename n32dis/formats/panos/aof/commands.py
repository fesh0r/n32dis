"""AOF commands."""

import enum
from dataclasses import dataclass
from enum import IntEnum, IntFlag
from typing import ClassVar, Self, override

from n32dis.binstream import BinaryStream

from .util import AOFError, full_sym

AOF_SIG: bytes = b"PbE2"
"""Header bytes for AOF file."""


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
        msg: str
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
        msg: str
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
        details: str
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
        msg: str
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
        msg: str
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
            assert self.module is not None
            assert self.symbol is not None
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
        msg: str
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
            assert self.module is not None
            assert self.symbol is not None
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
        msg: str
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
            assert self.module is not None
            assert self.symbol is not None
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
