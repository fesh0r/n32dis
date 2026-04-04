"""N32 aof file parser."""

import datetime as dt
from dataclasses import dataclass
from enum import STRICT, Enum, IntFlag
from pathlib import Path
from typing import ClassVar, Self, override

from n32dis.binstream import BinaryStream

AOF_EXT: str = ".aof"
"""Standard extension for AOF files."""

AOF_SIG: bytes = b"PbE2"
"""Header bytes for AOF file."""

AOF_FULL_SIG: bytes = b"\x01PbE2"
"""Header bytes for AOF file including HeaderCmd byte."""


class Cmd(int, Enum):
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


class HeaderFlag(IntFlag, boundary=STRICT):
    """Flag bitfield of AOF header flags."""

    __str__ = Enum.__str__
    PACKED = 1 << 0
    CASE = 1 << 1
    ALIGNED = 1 << 2
    LANGUAGE = 1 << 3
    SOURCE = 1 << 4
    DEFERRED = 1 << 5


class LanguageCode(int, Enum):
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


class AreaFlag(IntFlag, boundary=STRICT):
    """Flag bitfield of AOF Area flags."""

    __str__ = Enum.__str__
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


class SymbolType(int, Enum):
    """Enum of AOF Symbol types."""

    ABS = 0
    DATA = 1
    CODE = 2
    ABS_T = 128
    DATA_T = 129
    CODE_T = 130


class LinkType(int, Enum):
    """Enum of AOF Link types."""

    CONST = 0
    AREA = 1
    SYMBOL = 3
    GCODE = 4
    LCODE = 5
    LEN = 6
    LAST = 7


class SBType(int, Enum):
    """Enum of AOF SBCmd types."""

    CONSTANT = 0
    AREA = 1
    SYMBOL = 3


class Error(Exception):
    pass


class AOFError(Error):
    pass


class AOF:
    def __init__(
        self, *, data: bytes | None = None, file_path: Path | str | None = None, force_fortran: bool = False
    ) -> None:
        self.modules: dict[str, Module] = {}
        self.fortran_udisp_bug: bool = False
        self.force_fortran: bool = force_fortran
        if data is not None or file_path is not None:
            self.read(data=data, file_path=file_path)

    @override
    def __str__(self) -> str:
        return f"AOF modules:{len(self.modules)}"

    def read(self, *, data: bytes | None = None, file_path: Path | str | None = None) -> None:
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

    def write(self, file_path: Path | str) -> int:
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
        if isinstance(out_path, str):
            out_path = Path(out_path)
        assert isinstance(out_path, Path)
        for m in self.modules.values():
            if len(m.areas) > 0:
                stream: BinaryStream = BinaryStream()
                _ = m.write(stream)
                file_path: Path = out_path / (m.name + AOF_EXT)
                _ = stream.write_file(file_path)


@dataclass(slots=True, frozen=True)
class BaseCmd:
    command: ClassVar[Cmd]

    @override
    def __str__(self) -> str:
        return self.cls_name()

    def cls_name(self) -> str:
        return self.__class__.__name__

    def write(self, stream: BinaryStream) -> int:
        bytes_written: int = stream.write_uint8(self.command)
        return bytes_written

    @classmethod
    def read(cls, stream: BinaryStream) -> Self:
        t: int = stream.read_uint8()
        assert t == cls.command
        return cls()


@dataclass(slots=True, frozen=True)
class ModuleHeaderCmd(BaseCmd):
    command: ClassVar[Cmd] = Cmd.MODULE_HEADER

    flags: HeaderFlag
    length: int | None
    name: str
    time: str
    source: str | None
    info: str
    language: LanguageCode | None

    def __post_init__(self) -> None:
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
        return f"{self.cls_name()} name:{self.name!r}"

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
    command: ClassVar[Cmd] = Cmd.MODULE_END


@dataclass(slots=True, frozen=True)
class FileEndCmd(BaseCmd):
    command: ClassVar[Cmd] = Cmd.FILE_END


@dataclass(slots=True, frozen=True)
class AreaCmd(BaseCmd):
    command: ClassVar[Cmd] = Cmd.AREA

    flags: AreaFlag
    align: int
    size: int
    name: str

    def __post_init__(self) -> None:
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
        return f"{self.cls_name()} type:{details} name:{self.name!r} size:{self.size}"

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
    command: ClassVar[Cmd] = Cmd.SYMBOL

    sym_type: SymbolType
    offset: int
    area: int | None
    name: str
    type_info: bytes | None

    def __post_init__(self) -> None:
        if self.sym_type in {SymbolType.DATA, SymbolType.DATA_T} and self.area is None:
            msg = "Symbol type DATA requires area"
            raise AOFError(msg)
        if self.sym_type in {SymbolType.ABS_T, SymbolType.DATA_T, SymbolType.CODE_T} and self.type_info is None:
            msg = "Symbol TYPE flag requires type_info"
            raise AOFError(msg)

    @override
    def __str__(self) -> str:
        details: str = ""
        if self.sym_type in {SymbolType.DATA, SymbolType.DATA_T}:
            details = f"{details} area:{self.area}"
        return f"{self.cls_name()} type:{self.sym_type.name} name:{self.name!r} offset:{self.offset}{details}"

    @override
    def write(self, stream: BinaryStream) -> int:
        bytes_written: int = super().write(stream)
        bytes_written += stream.write_uint8(self.sym_type)
        bytes_written += stream.write_sdisp(self.offset)
        if self.sym_type in {SymbolType.DATA, SymbolType.DATA_T}:
            assert self.area is not None
            bytes_written += stream.write_udisp(self.area)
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
        area: int | None = None
        if sym_type in {SymbolType.DATA, SymbolType.DATA_T}:
            area = stream.read_udisp()
        name: str = stream.read_pstr()
        type_info: bytes | None = None
        if sym_type in {SymbolType.ABS_T, SymbolType.DATA_T, SymbolType.CODE_T}:
            type_info = stream.read_vdata()
        return cls(sym_type, offset, area, name, type_info)


@dataclass(slots=True, frozen=True)
class PosCmd(BaseCmd):
    command: ClassVar[Cmd] = Cmd.POS

    area: int
    offset: int

    @override
    def __str__(self) -> str:
        return f"{self.cls_name()} area:{self.area} offset:{self.offset}"

    @override
    def write(self, stream: BinaryStream) -> int:
        bytes_written: int = super().write(stream)
        bytes_written += stream.write_udisp(self.area)
        bytes_written += stream.write_udisp(self.offset)
        return bytes_written

    @override
    @classmethod
    def read(cls, stream: BinaryStream) -> Self:
        t: int = stream.read_uint8()
        assert t == cls.command
        area: int = stream.read_udisp()
        offset: int = stream.read_udisp()
        return cls(area, offset)


@dataclass(slots=True, frozen=True)
class StoreCmd(BaseCmd):
    command: ClassVar[Cmd] = Cmd.STORE

    data: bytes

    @override
    def __str__(self) -> str:
        return f"{self.cls_name()} length:{len(self.data)}"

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
    command: ClassVar[Cmd] = Cmd.REPEAT_STORE

    count: int
    data: bytes

    @override
    def __str__(self) -> str:
        return f"{self.cls_name()} count:{self.count} length:{len(self.data)}"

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
    command: ClassVar[Cmd] = Cmd.LINK

    ext_no: int
    mode: LinkType
    offset: int | None
    area: int | None
    module: str | None
    symbol: str | None

    def __post_init__(self) -> None:
        if self.mode != LinkType.GCODE and self.offset is None:
            msg = "Link type requires offset"
            raise AOFError(msg)
        if self.mode in {LinkType.AREA, LinkType.LEN, LinkType.LAST} and self.area is None:
            msg = "Link type requires area"
            raise AOFError(msg)
        if self.mode in {LinkType.SYMBOL, LinkType.GCODE} and (self.module is None or self.symbol is None):
            msg = "Link type requires module and symbol"
            raise AOFError(msg)

    @override
    def __str__(self) -> str:
        details: str = ""
        if self.mode in {LinkType.AREA, LinkType.LEN, LinkType.LAST}:
            details += f" area:{self.area}"
        if self.mode in {LinkType.SYMBOL, LinkType.GCODE}:
            details += f" module:{self.module!r} symbol:{self.symbol!r}"
        if self.mode != LinkType.GCODE:
            details += f" offset:{self.offset}"
        return f"{self.cls_name()} ext_no:{self.ext_no} type:{self.mode.name}{details}"

    @override
    def write(self, stream: BinaryStream) -> int:
        bytes_written: int = super().write(stream)
        bytes_written += stream.write_sdisp(self.ext_no)
        bytes_written += stream.write_uint8(self.mode)
        if self.mode != LinkType.GCODE:
            assert self.offset is not None
            bytes_written += stream.write_sdisp(self.offset)
        if self.mode in {LinkType.AREA, LinkType.LEN, LinkType.LAST}:
            assert self.area is not None
            bytes_written += stream.write_udisp(self.area)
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
        area: int | None = None
        if mode in {LinkType.AREA, LinkType.LEN, LinkType.LAST}:
            area = stream.read_udisp()
        module: str | None = None
        symbol: str | None = None
        if mode in {LinkType.SYMBOL, LinkType.GCODE}:
            module = stream.read_pstr()
            symbol = stream.read_pstr()
        return cls(ext_no, mode, offset, area, module, symbol)


@dataclass(slots=True, frozen=True)
class CheckCmd(BaseCmd):
    command: ClassVar[Cmd] = Cmd.CHECK

    check_type: SymbolType
    module: str
    symbol: str
    type_info: bytes

    @override
    def __str__(self) -> str:
        return (
            f"CheckCmd type:{self.check_type.name}"
            f" module:{self.module!r} symbol:{self.symbol!r} length:{len(self.type_info)}"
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
    command: ClassVar[Cmd] = Cmd.RELOC

    mode: LinkType
    offset: int | None
    area: int | None
    module: str | None
    symbol: str | None

    def __post_init__(self) -> None:
        if self.mode != LinkType.GCODE and self.offset is None:
            msg = "Reloc type requires offset"
            raise AOFError(msg)
        if self.mode in {LinkType.AREA, LinkType.LEN, LinkType.LAST} and self.area is None:
            msg = "Reloc type requires area"
            raise AOFError(msg)
        if self.mode in {LinkType.SYMBOL, LinkType.GCODE} and (self.module is None or self.symbol is None):
            msg = "Reloc type requires module and symbol"
            raise AOFError(msg)

    @override
    def __str__(self) -> str:
        details: str = ""
        if self.mode in {LinkType.AREA, LinkType.LEN, LinkType.LAST}:
            details += f" area:{self.area}"
        if self.mode in {LinkType.SYMBOL, LinkType.GCODE}:
            details += f" module:{self.module!r} symbol:{self.symbol!r}"
        if self.mode != LinkType.GCODE:
            details += f" offset:{self.offset}"
        return f"{self.cls_name()} type:{self.mode.name}{details}"

    @override
    def write(self, stream: BinaryStream) -> int:
        bytes_written: int = super().write(stream)
        bytes_written += stream.write_uint8(self.mode)
        if self.mode != LinkType.GCODE:
            assert self.offset is not None
            bytes_written += stream.write_sdisp(self.offset)
        if self.mode in {LinkType.AREA, LinkType.LEN, LinkType.LAST}:
            assert self.area is not None
            bytes_written += stream.write_udisp(self.area)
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
        area: int | None = None
        if mode in {LinkType.AREA, LinkType.LEN, LinkType.LAST}:
            area = stream.read_udisp()
        module: str | None = None
        symbol: str | None = None
        if mode in {LinkType.SYMBOL, LinkType.GCODE}:
            module = stream.read_pstr()
            symbol = stream.read_pstr()
        return cls(mode, offset, area, module, symbol)


@dataclass(slots=True, frozen=True)
class NopCmd(BaseCmd):
    command: ClassVar[Cmd] = Cmd.NOP


@dataclass(slots=True, frozen=True)
class RepeatNopCmd(BaseCmd):
    command: ClassVar[Cmd] = Cmd.REPEAT_NOP

    data: bytes

    @override
    def __str__(self) -> str:
        return f"{self.cls_name()} length:{len(self.data)}"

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
    command: ClassVar[Cmd] = Cmd.COMMENT

    data: bytes

    @override
    def __str__(self) -> str:
        return f"{self.cls_name()} comment:{self.data!r}"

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
    command: ClassVar[Cmd] = Cmd.SB

    mode: SBType
    area: int | None
    offset: int
    module: str | None
    symbol: str | None

    def __post_init__(self) -> None:
        if self.mode == SBType.AREA and self.area is None:
            msg = "SB type AREA requires area"
            raise AOFError(msg)
        if self.mode == SBType.SYMBOL and (self.module is None or self.symbol is None):
            msg = "SB type SYMBOL requires module and symbol"
            raise AOFError(msg)

    @override
    def __str__(self) -> str:
        details: str = ""
        if self.mode == SBType.AREA:
            details += f" area:{self.area}"
        if self.mode == SBType.SYMBOL:
            details += f" module:{self.module!r} symbol:{self.symbol!r}"
        details += f" offset:{self.offset}"
        return f"{self.cls_name()} type:{self.mode.name}{details}"

    @override
    def write(self, stream: BinaryStream) -> int:
        bytes_written: int = super().write(stream)
        bytes_written += stream.write_uint8(self.mode)
        if self.mode == SBType.AREA:
            assert self.area is not None
            bytes_written += stream.write_udisp(self.area)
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
        area: int | None = None
        if mode == SBType.AREA:
            area = stream.read_udisp()
        offset: int = stream.read_sdisp()
        module: str | None = None
        symbol: str | None = None
        if mode == SBType.SYMBOL:
            module = stream.read_pstr()
            symbol = stream.read_pstr()
        return cls(mode, area, offset, module, symbol)


@dataclass(slots=True, frozen=True)
class EntryCmd(BaseCmd):
    command: ClassVar[Cmd] = Cmd.ENTRY

    offset: int

    @override
    def __str__(self) -> str:
        return f"{self.cls_name()} offset:{self.offset}"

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
    command: ClassVar[Cmd] = Cmd.HANDLER

    offset: int

    @override
    def __str__(self) -> str:
        return f"{self.cls_name()} offset:{self.offset}"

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
    command: ClassVar[Cmd] = Cmd.TYPE_DICT

    data: bytes

    @override
    def __str__(self) -> str:
        return f"{self.cls_name()} length:{len(self.data)}"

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
    # build mapping of command byte to class
    # noinspection PyClassVar
    _cmd_map: ClassVar[dict[Cmd, type[BaseCmd]]] = {c.command: c for c in BaseCmd.__subclasses__()}

    def __init__(self) -> None:
        self.commands: list[BaseCmd] = []
        self.areas: dict[int, Area] = {}
        self.code_area: Area | None = None
        self.case_sensitive: bool = False
        self.deferred: bool = False
        self.name: str = ""
        self.info: str = ""
        self.time: dt.datetime = dt.datetime.now()
        self.source: str | None = None
        self.language: LanguageCode | None = None
        self.parsed: bool = False

    @override
    def __str__(self) -> str:
        return f"Module name:{self.name!r} commands:{len(self.commands)} areas:{len(self.areas)}"

    def write(self, stream: BinaryStream) -> int:
        bytes_written: int = 0
        for c in self.commands:
            bytes_written += c.write(stream)
        return bytes_written

    def read(self, stream: BinaryStream) -> bool:
        if self.parsed:
            msg = "Already parsed"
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

    def parse(self) -> None:
        if self.parsed:
            msg = "Already parsed"
            raise AOFError(msg)

        # process header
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

        # process areas
        area_tag: int = 0
        for cmd in filter(lambda c: c.command == Cmd.AREA, self.commands):
            assert isinstance(cmd, AreaCmd)
            area_tag += 1  # noqa: SIM113
            flags: AreaFlag = cmd.flags & ~(AreaFlag.NO_INIT | AreaFlag.NO_RELOC | AreaFlag.CONTIG)
            area: Area
            if AreaFlag.CODE in flags:
                if self.code_area is not None:
                    msg = "Multiple code areas"
                    raise AOFError(msg)
                area = CodeArea(area_tag, flags, cmd.name, cmd.align, cmd.size)
                self.code_area = area
            else:
                area = Area(area_tag, flags, cmd.name, cmd.align, cmd.size)
            self.areas[area_tag] = area

        self.parsed = True


class Area:
    def __init__(self, area_tag: int, flags: AreaFlag, name: str, align: int, size: int) -> None:
        self.area_tag: int = area_tag
        self.flags: AreaFlag = flags
        self.name: str = name
        self.align: int = 2**align
        self.data: bytearray = bytearray(size)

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
        return f"Area type:{details} tag:{self.area_tag} name:{self.name!r} size:{len(self.data)}"


class CodeArea(Area):
    def __init__(self, area_tag: int, flags: AreaFlag, name: str, align: int, size: int) -> None:
        super().__init__(area_tag, flags, name, align, size)
        self.entry: int | None = None
        self.handler: int | None = None
