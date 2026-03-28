"""
N32 aof file parser
"""

import os.path
from enum import Enum, IntFlag
from typing import Self, override

from n32dis.binstream import BinaryStream

AOF_EXT: str = ".aof"
AOF_SIG: bytes = b"PbE2"
AOF_FULL_SIG: bytes = b"\x01PbE2"


class Cmd(int, Enum):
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


class HeaderFlag(IntFlag):
    __str__ = Enum.__str__
    PACKED = 1 << 0
    CASE = 1 << 1
    ALIGNED = 1 << 2
    LANGUAGE = 1 << 3
    SOURCE = 1 << 4


class AreaFlag(IntFlag):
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


class SymbolType(int, Enum):
    ABS = 0
    DATA = 1
    CODE = 2
    ABS_T = 128
    DATA_T = 129
    CODE_T = 130


class LinkType(int, Enum):
    CONST = 0
    AREA = 1
    SYMBOL = 3
    GCODE = 4
    LCODE = 5
    LEN = 6
    LAST = 7


class SBType(int, Enum):
    CONSTANT = 0
    AREA = 1
    SYMBOL = 3


class AOF:
    def __init__(self, data: bytes | None = None, filename: str | None = None) -> None:
        self.modules: dict[str, Module] = {}
        if data is not None or filename is not None:
            self.parse(data=data, filename=filename)

    @override
    def __str__(self) -> str:
        modules: int = len(self.modules)
        commands: int = 0
        for m in self.modules:
            commands += len(m)
        return "AOF modules:{!r} commands:{!r}".format(modules, commands)

    def parse(self, data: bytes | None = None, filename: str | None = None) -> None:
        stream: BinaryStream = BinaryStream(data=data, filename=filename)
        sig: bytes = stream.peek(len(AOF_FULL_SIG))
        if sig != AOF_FULL_SIG:
            raise ValueError("bad aof sig: {!r}".format(sig))
        eof: bool = False
        while not eof:
            cur_module: Module = Module()
            eof = cur_module.parse(stream)
            if cur_module.name in self.modules:
                raise ValueError("duplicate module name: {!r}".format(cur_module.name))
            self.modules[cur_module.name] = cur_module

    def write(self, filename: str) -> int:
        stream: BinaryStream = BinaryStream()
        bytes_written: int = 0
        for m in self.modules.values():
            bytes_written += m.write(stream)
        filename = os.path.normpath(filename)
        _ = stream.write_file(filename)
        return bytes_written


class Module:
    def __init__(self) -> None:
        self.commands: list[BaseCmd] = []
        self.name: str = ""
        self.cur_area: int = 0
        self.store_area: int = 1
        self.store_offset: int = 0

        # build mapping of command byte to class
        self.cmd_map: dict[Cmd, type[BaseCmd]] = {c.command: c for c in BaseCmd.__subclasses__()}

    @override
    def __str__(self) -> str:
        return "Module name:{!r} commands:{!r} areas:{!r}".format(self.name, len(self.commands), self.cur_area)

    def __len__(self) -> int:
        return len(self.commands)

    def write(self, stream: BinaryStream) -> int:
        bytes_written: int = 0
        for c in self.commands:
            bytes_written += c.write(stream)
        return bytes_written

    def parse(self, stream: BinaryStream) -> bool:
        c: Cmd | None = None
        while t := stream.peek(1):
            c = Cmd(t[0])
            self.commands.append(self.cmd_map[c].parse(self, stream))
            if c in [Cmd.MODULE_END, Cmd.FILE_END]:
                break
        return stream.eof() or c == Cmd.FILE_END


class BaseCmd:
    command: Cmd = None  # type: ignore  # pyright: ignore[reportAssignmentType]

    def __init__(self, mod: Module) -> None:
        self.mod: Module = mod
        self.cls_name: str = self.__class__.__name__

    @override
    def __repr__(self) -> str:
        return "{}()".format(self.cls_name)

    @override
    def __str__(self) -> str:
        return "{}".format(self.cls_name)

    def write(self, stream: BinaryStream) -> int:
        bytes_written: int = stream.write_uint8(self.command)
        return bytes_written

    @classmethod
    def parse(cls, mod: Module, stream: BinaryStream) -> Self:
        t: int = stream.read_uint8()
        assert t == cls.command
        return cls(mod)


class ModuleHeaderCmd(BaseCmd):
    command: Cmd = Cmd.MODULE_HEADER

    def __init__(
        self,
        mod: Module,
        type_flags: HeaderFlag,
        length: int | None,
        name: str,
        time: str,
        source: str | None,
        info: str,
        language: int | None,
    ) -> None:
        super().__init__(mod)
        self.type_flags: HeaderFlag = type_flags
        self.length: int | None = length
        self.name: str = name
        self.time: str = time
        self.source: str | None = source
        self.info: str = info
        self.language: int | None = language
        mod.name = self.name
        if self.get_packed():
            assert self.length is not None
        if self.get_has_source():
            assert self.source is not None
        if self.get_has_language():
            assert self.language is not None

    @override
    def __repr__(self) -> str:
        return "{}({!r},{!r},{!r},{!r},{!r},{!r},{!r})".format(
            self.cls_name, self.type_flags, self.length, self.name, self.time, self.source, self.info, self.language
        )

    @override
    def __str__(self) -> str:
        return "{} name:{!r}".format(self.cls_name, self.name)

    def get_packed(self) -> bool:
        return HeaderFlag.PACKED in self.type_flags

    def get_case(self) -> bool:
        return HeaderFlag.CASE in self.type_flags

    def get_aligned(self) -> bool:
        return HeaderFlag.ALIGNED in self.type_flags

    def get_has_language(self) -> bool:
        return HeaderFlag.LANGUAGE in self.type_flags

    def get_has_source(self) -> bool:
        return HeaderFlag.SOURCE in self.type_flags

    @override
    def write(self, stream: BinaryStream) -> int:
        bytes_written: int = super().write(stream)
        bytes_written += stream.write(AOF_SIG)
        bytes_written += stream.write_uint8(self.type_flags)
        if self.get_packed():
            assert self.length is not None
            bytes_written += stream.write_udisp(self.length, full=True)
        bytes_written += stream.write_pstr(self.name)
        bytes_written += stream.write_pstr(self.time)
        if self.get_has_source():
            assert self.source is not None
            bytes_written += stream.write_pstr(self.source)
        bytes_written += stream.write_pstr(self.info)
        if self.get_has_language():
            assert self.language is not None
            bytes_written += stream.write_udisp(self.language)
        return bytes_written

    @override
    @classmethod
    def parse(cls, mod: Module, stream: BinaryStream) -> Self:
        t: int = stream.read_uint8()
        assert t == cls.command
        sig: bytes = stream.read(4)
        assert sig == AOF_SIG
        type_flags: HeaderFlag = HeaderFlag(stream.read_uint8())
        length: int | None = None
        if HeaderFlag.PACKED in type_flags:
            length = stream.read_udisp()
        name: str = stream.read_pstr()
        time: str = stream.read_pstr()
        source: str | None = None
        if HeaderFlag.SOURCE in type_flags:
            source = stream.read_pstr()
        info: str = stream.read_pstr()
        language: int | None = None
        if HeaderFlag.LANGUAGE in type_flags:
            language = stream.read_udisp()
        return cls(mod, type_flags, length, name, time, source, info, language)


class ModuleEndCmd(BaseCmd):
    command: Cmd = Cmd.MODULE_END


class FileEndCmd(BaseCmd):
    command: Cmd = Cmd.FILE_END


class AreaCmd(BaseCmd):
    command: Cmd = Cmd.AREA

    def __init__(self, mod: Module, flags: AreaFlag, align: int, size: int, name: str) -> None:
        super().__init__(mod)
        self.flags: AreaFlag = flags
        self.align: int = align
        self.size: int = size
        self.name: str = name
        mod.cur_area += 1
        self.area_tag: int = mod.cur_area

    @override
    def __repr__(self) -> str:
        return "{}({!r},{!r},{!r},{!r},{!r})".format(
            self.cls_name, self.area_tag, self.flags, self.align, self.size, self.name
        )

    @override
    def __str__(self) -> str:
        if self.get_comdef():
            type_str = "COMDEF"
        elif self.get_common():
            type_str = "COMMON"
        elif self.get_code():
            type_str = "CODE"
        else:
            type_str = "DATA"
        return "{} tag:{!r} type:{!r} name:{!r} size:{!r}".format(
            self.cls_name, self.area_tag, type_str, self.name, self.size
        )

    def get_readonly(self) -> bool:
        return AreaFlag.READONLY in self.flags

    def get_pic(self) -> bool:
        return AreaFlag.PIC in self.flags

    def get_shared(self) -> bool:
        return AreaFlag.SHARED in self.flags

    def get_code(self) -> bool:
        return AreaFlag.CODE in self.flags

    def get_common(self) -> bool:
        return AreaFlag.COMMON in self.flags

    def get_comdef(self) -> bool:
        return AreaFlag.COMDEF in self.flags

    def get_no_init(self) -> bool:
        return AreaFlag.NO_INIT in self.flags

    def get_no_reloc(self) -> bool:
        return AreaFlag.NO_RELOC in self.flags

    def get_contig(self) -> bool:
        return AreaFlag.CONTIG in self.flags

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
    def parse(cls, mod: Module, stream: BinaryStream) -> Self:
        t: int = stream.read_uint8()
        assert t == cls.command
        flags: AreaFlag = AreaFlag(stream.read_uint32())
        align: int = stream.read_uint8()
        size: int = stream.read_udisp()
        name: str = stream.read_pstr()
        return cls(mod, flags, align, size, name)


class SymbolCmd(BaseCmd):
    command: Cmd = Cmd.SYMBOL

    def __init__(
        self,
        mod: Module,
        sym_type: SymbolType,
        offset: int,
        area: int | None,
        name: str,
        type_info: bytes | None,
    ) -> None:
        super().__init__(mod)
        self.sym_type: SymbolType = sym_type
        self.offset: int = offset
        self.area: int | None = area
        self.name: str = name
        self.type_info: bytes | None = type_info

    @override
    def __repr__(self) -> str:
        return "{}({!r},{!r},{!r},{!r})".format(self.cls_name, self.sym_type, self.area, self.name, self.type_info)

    @override
    def __str__(self) -> str:
        return "{} type:{!r} name:{!r}".format(self.cls_name, self.sym_type.name, self.name)

    @override
    def write(self, stream: BinaryStream) -> int:
        bytes_written: int = super().write(stream)
        bytes_written += stream.write_uint8(self.sym_type)
        bytes_written += stream.write_sdisp(self.offset)
        if self.sym_type in [SymbolType.DATA, SymbolType.DATA_T]:
            assert self.area is not None
            bytes_written += stream.write_udisp(self.area)
        bytes_written += stream.write_pstr(self.name)
        if self.sym_type in [SymbolType.ABS_T, SymbolType.DATA_T, SymbolType.CODE_T]:
            assert self.type_info is not None
            bytes_written += stream.write_vdata(self.type_info)
        return bytes_written

    @override
    @classmethod
    def parse(cls, mod: Module, stream: BinaryStream) -> Self:
        t: int = stream.read_uint8()
        assert t == cls.command
        sym_type: SymbolType = SymbolType(stream.read_uint8())
        offset: int = stream.read_sdisp()
        area: int | None = None
        if sym_type in [SymbolType.DATA, SymbolType.DATA_T]:
            area = stream.read_udisp()
        name: str = stream.read_pstr()
        type_info: bytes | None = None
        if sym_type in [SymbolType.ABS_T, SymbolType.DATA_T, SymbolType.CODE_T]:
            type_info = stream.read_vdata()
        return cls(mod, sym_type, offset, area, name, type_info)


class PosCmd(BaseCmd):
    command: Cmd = Cmd.POS

    def __init__(self, mod: Module, area: int, offset: int) -> None:
        super().__init__(mod)
        self.area: int = area
        self.offset: int = offset
        mod.store_area = self.area
        mod.store_offset = self.offset

    @override
    def __repr__(self) -> str:
        return "{}({!r},{!r})".format(self.cls_name, self.area, self.offset)

    @override
    def __str__(self) -> str:
        return "{} area:{!r} offset:{!r}".format(self.cls_name, self.area, self.offset)

    @override
    def write(self, stream: BinaryStream) -> int:
        bytes_written: int = super().write(stream)
        bytes_written += stream.write_udisp(self.area)
        bytes_written += stream.write_udisp(self.offset)
        return bytes_written

    @override
    @classmethod
    def parse(cls, mod: Module, stream: BinaryStream) -> Self:
        t: int = stream.read_uint8()
        assert t == cls.command
        area: int = stream.read_udisp()
        offset: int = stream.read_udisp()
        return cls(mod, area, offset)


class StoreCmd(BaseCmd):
    command: Cmd = Cmd.STORE

    def __init__(self, mod: Module, data: bytes) -> None:
        super().__init__(mod)
        self.data: bytes = data
        self.area: int = mod.store_area
        self.offset: int = mod.store_offset
        mod.store_offset += len(self.data)

    @override
    def __repr__(self) -> str:
        return "{}({!r},{!r},{!r})".format(self.cls_name, self.area, self.offset, self.data)

    @override
    def __str__(self) -> str:
        return "{} area:{!r} offset:{!r} length:{!r}".format(self.cls_name, self.area, self.offset, len(self.data))

    def get_len(self) -> int:
        return len(self.data)

    def get_data(self) -> bytes:
        return self.data

    @override
    def write(self, stream: BinaryStream) -> int:
        bytes_written: int = super().write(stream)
        bytes_written += stream.write_vdata(self.data)
        return bytes_written

    @override
    @classmethod
    def parse(cls, mod: Module, stream: BinaryStream) -> Self:
        t: int = stream.read_uint8()
        assert t == cls.command
        data: bytes = stream.read_vdata()
        return cls(mod, data)


class RepeatStoreCmd(BaseCmd):
    command: Cmd = Cmd.REPEAT_STORE

    def __init__(self, mod: Module, count: int, rep_data: bytes) -> None:
        super().__init__(mod)
        self.count: int = count
        self.rep_data: bytes = rep_data
        self.data: bytes = rep_data * count
        self.area: int = mod.store_area
        self.offset: int = mod.store_offset
        mod.store_offset += len(self.data)

    @override
    def __repr__(self) -> str:
        return "{}({!r},{!r},{!r},{!r})".format(self.cls_name, self.area, self.offset, self.count, self.data)

    @override
    def __str__(self) -> str:
        return "{} area:{!r} offset:{!r} count:{!r} length:{!r}".format(
            self.cls_name, self.area, self.offset, self.count, len(self.data)
        )

    @override
    def write(self, stream: BinaryStream) -> int:
        bytes_written: int = super().write(stream)
        bytes_written += stream.write_udisp(self.count)
        bytes_written += stream.write_vdata(self.data)
        return bytes_written

    @override
    @classmethod
    def parse(cls, mod: Module, stream: BinaryStream) -> Self:
        t: int = stream.read_uint8()
        assert t == cls.command
        count: int = stream.read_udisp()
        data: bytes = stream.read_vdata()
        return cls(mod, count, data)


class LinkCmd(BaseCmd):
    command: Cmd = Cmd.LINK

    def __init__(
        self,
        mod: Module,
        ext_no: int,
        mode: LinkType,
        offset: int | None,
        area: int | None,
        module: str | None,
        symbol: str | None,
    ) -> None:
        super().__init__(mod)
        self.ext_no: int = ext_no
        self.mode: LinkType = mode
        self.offset: int | None = offset
        self.area: int | None = area
        self.module: str | None = module
        self.symbol: str | None = symbol
        if self.mode != LinkType.GCODE:
            assert self.offset is not None
        if self.mode in [LinkType.AREA, LinkType.LEN, LinkType.LAST]:
            assert self.area is not None
        if self.mode in [LinkType.SYMBOL, LinkType.GCODE]:
            assert self.module is not None
            assert self.symbol is not None

    @override
    def __repr__(self) -> str:
        return "{}({!r},{!r},{!r},{!r},{!r},{!r})".format(
            self.cls_name, self.ext_no, self.mode, self.offset, self.area, self.module, self.symbol
        )

    @override
    def __str__(self) -> str:
        return "{} ext_no:{!r} type:{!r}".format(self.cls_name, self.ext_no, self.mode.name)

    @override
    def write(self, stream: BinaryStream) -> int:
        bytes_written: int = stream.write_uint8(Cmd.LINK)
        bytes_written += stream.write_sdisp(self.ext_no)
        bytes_written += stream.write_uint8(self.mode)
        if self.mode != LinkType.GCODE:
            assert self.offset is not None
            bytes_written += stream.write_sdisp(self.offset)
        if self.mode in [LinkType.AREA, LinkType.LEN, LinkType.LAST]:
            assert self.area is not None
            bytes_written += stream.write_udisp(self.area)
        if self.mode in [LinkType.SYMBOL, LinkType.GCODE]:
            assert self.module is not None
            assert self.symbol is not None
            bytes_written += stream.write_pstr(self.module)
            bytes_written += stream.write_pstr(self.symbol)
        return bytes_written

    @override
    @classmethod
    def parse(cls, mod: Module, stream: BinaryStream) -> Self:
        t: int = stream.read_uint8()
        assert t == cls.command
        ext_no: int = stream.read_sdisp()
        mode: LinkType = LinkType(stream.read_uint8())
        offset: int | None = None
        if mode != LinkType.GCODE:
            offset = stream.read_sdisp()
        area: int | None = None
        if mode in [LinkType.AREA, LinkType.LEN, LinkType.LAST]:
            area = stream.read_udisp()
        module: str | None = None
        symbol: str | None = None
        if mode in [LinkType.SYMBOL, LinkType.GCODE]:
            module = stream.read_pstr()
            symbol = stream.read_pstr()
        return cls(mod, ext_no, mode, offset, area, module, symbol)


class CheckCmd(BaseCmd):
    command: Cmd = Cmd.CHECK

    def __init__(self, mod: Module, check_type: SymbolType, module: str, symbol: str, type_info: bytes) -> None:
        super().__init__(mod)
        self.check_type: SymbolType = check_type
        self.module: str = module
        self.symbol: str = symbol
        self.type_info: bytes = type_info

    @override
    def __repr__(self) -> str:
        return "CheckCmd({!r},{!r},{!r},{!r})".format(self.check_type, self.module, self.symbol, self.type_info)

    @override
    def __str__(self) -> str:
        return "CheckCmd type:{!r} module:{!r} symbol:{!r}".format(self.check_type.name, self.module, self.symbol)

    @override
    def write(self, stream: BinaryStream) -> int:
        bytes_written: int = stream.write_uint8(Cmd.CHECK)
        bytes_written += stream.write_uint8(self.check_type)
        bytes_written += stream.write_pstr(self.module)
        bytes_written += stream.write_pstr(self.symbol)
        bytes_written += stream.write_vdata(self.type_info)
        return bytes_written

    @override
    @classmethod
    def parse(cls, mod: Module, stream: BinaryStream) -> Self:
        t: int = stream.read_uint8()
        assert t == cls.command
        check_type: SymbolType = SymbolType(stream.read_uint8())
        module: str = stream.read_pstr()
        symbol: str = stream.read_pstr()
        type_info: bytes = stream.read_vdata()
        return cls(mod, check_type, module, symbol, type_info)


class RelocCmd(BaseCmd):
    command: Cmd = Cmd.RELOC

    def __init__(
        self,
        mod: Module,
        mode: LinkType,
        offset: int | None,
        area: int | None,
        module: str | None,
        symbol: str | None,
    ) -> None:
        super().__init__(mod)
        self.mode: LinkType = LinkType(mode)
        self.offset: int | None = offset
        self.area: int | None = area
        self.module: str | None = module
        self.symbol: str | None = symbol
        self.store_area_tag: int = mod.store_area
        self.store_offset: int = mod.store_offset
        mod.store_offset += 4
        if self.mode != LinkType.GCODE:
            assert self.offset is not None
        if self.mode in [LinkType.AREA, LinkType.LEN, LinkType.LAST]:
            assert self.area is not None
        if self.mode in [LinkType.SYMBOL, LinkType.GCODE]:
            assert self.module is not None
            assert self.symbol is not None

    @override
    def __repr__(self) -> str:
        return "{}({!r},{!r},{!r},{!r},{!r},{!r},{!r})".format(
            self.cls_name,
            self.store_area_tag,
            self.store_offset,
            self.mode,
            self.offset,
            self.area,
            self.module,
            self.symbol,
        )

    @override
    def __str__(self) -> str:
        return "{} area:{!r} offset:{!r} type:{!r}".format(
            self.cls_name, self.store_area_tag, self.store_offset, self.mode.name
        )

    @override
    def write(self, stream: BinaryStream) -> int:
        bytes_written: int = super().write(stream)
        bytes_written += stream.write_uint8(self.mode)
        if self.mode != LinkType.GCODE:
            assert self.offset is not None
            bytes_written += stream.write_sdisp(self.offset)
        if self.mode in [LinkType.AREA, LinkType.LEN, LinkType.LAST]:
            assert self.area is not None
            bytes_written += stream.write_udisp(self.area)
        if self.mode in [LinkType.SYMBOL, LinkType.GCODE]:
            assert self.module is not None
            assert self.symbol is not None
            bytes_written += stream.write_pstr(self.module)
            bytes_written += stream.write_pstr(self.symbol)
        return bytes_written

    @override
    @classmethod
    def parse(cls, mod: Module, stream: BinaryStream) -> Self:
        t: int = stream.read_uint8()
        assert t == cls.command
        mode: LinkType = LinkType(stream.read_uint8())
        offset: int | None = None
        if mode != LinkType.GCODE:
            offset = stream.read_sdisp()
        area: int | None = None
        if mode in [LinkType.AREA, LinkType.LEN, LinkType.LAST]:
            area = stream.read_udisp()
        module: str | None = None
        symbol: str | None = None
        if mode in [LinkType.SYMBOL, LinkType.GCODE]:
            module = stream.read_pstr()
            symbol = stream.read_pstr()
        return cls(mod, mode, offset, area, module, symbol)


class NopCmd(BaseCmd):
    command: Cmd = Cmd.NOP


class RepeatNopCmd(BaseCmd):
    command: Cmd = Cmd.REPEAT_NOP

    def __init__(self, mod: Module, data: bytes) -> None:
        super().__init__(mod)
        self.data: bytes = data

    @override
    def __repr__(self) -> str:
        return "{}({!r})".format(self.cls_name, self.data)

    @override
    def __str__(self) -> str:
        return "{} length:{!r}".format(self.cls_name, len(self.data))

    def get_len(self) -> int:
        return len(self.data)

    def get_data(self) -> bytes:
        return self.data

    @override
    def write(self, stream: BinaryStream) -> int:
        bytes_written: int = super().write(stream)
        bytes_written += stream.write_vdata(self.data)
        return bytes_written

    @override
    @classmethod
    def parse(cls, mod: Module, stream: BinaryStream) -> Self:
        t: int = stream.read_uint8()
        assert t == cls.command
        data: bytes = stream.read_vdata()
        return cls(mod, data)


class CommentCmd(BaseCmd):
    command: Cmd = Cmd.COMMENT

    def __init__(self, mod: Module, data: bytes) -> None:
        super().__init__(mod)
        self.data: bytes = data

    @override
    def __repr__(self) -> str:
        return "{}({!r})".format(self.cls_name, self.data)

    @override
    def __str__(self) -> str:
        return "{} comment:{!r}".format(self.cls_name, self.data)

    def get_len(self) -> int:
        return len(self.data)

    def get_data(self) -> bytes:
        return self.data

    @override
    def write(self, stream: BinaryStream) -> int:
        bytes_written: int = super().write(stream)
        bytes_written += stream.write_pdata(self.data)
        return bytes_written

    @override
    @classmethod
    def parse(cls, mod: Module, stream: BinaryStream) -> Self:
        t: int = stream.read_uint8()
        assert t == cls.command
        data: bytes = stream.read_pdata()
        return cls(mod, data)


class SBCmd(BaseCmd):
    command: Cmd = Cmd.SB

    def __init__(
        self,
        mod: Module,
        mode: SBType,
        area: int | None,
        offset: int,
        module: str | None,
        symbol: str | None,
    ) -> None:
        super().__init__(mod)
        self.mode: SBType = mode
        self.area: int | None = area
        self.offset: int = offset
        self.module: str | None = module
        self.symbol: str | None = symbol
        if self.mode == SBType.AREA:
            assert self.area is not None
        if self.mode == SBType.SYMBOL:
            assert self.module is not None
            assert self.symbol is not None

    @override
    def __repr__(self) -> str:
        return "{}({!r},{!r},{!r},{!r},{!r})".format(
            self.cls_name, self.mode, self.area, self.offset, self.module, self.symbol
        )

    @override
    def __str__(self) -> str:
        details: str = ""
        match self.mode:
            case SBType.CONSTANT:
                details = "offset:{!r}".format(self.offset)
            case SBType.AREA:
                details = "area:{!r} offset:{!r}".format(self.area, self.offset)
            case SBType.SYMBOL:
                details = "module:{!r} symbol:{!r} offset:{!r}".format(self.module, self.symbol, self.offset)
        return "{} type:{!r} {}".format(self.cls_name, self.mode.name, details)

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
    def parse(cls, mod: Module, stream: BinaryStream) -> Self:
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
        return cls(mod, mode, area, offset, module, symbol)


class EntryCmd(BaseCmd):
    command: Cmd = Cmd.ENTRY

    def __init__(self, mod: Module, offset: int) -> None:
        super().__init__(mod)
        self.offset: int = offset

    @override
    def __repr__(self) -> str:
        return "{}({!r})".format(self.cls_name, self.offset)

    @override
    def __str__(self) -> str:
        return "{} offset:{!r}".format(self.cls_name, self.offset)

    @override
    def write(self, stream: BinaryStream) -> int:
        bytes_written: int = super().write(stream)
        bytes_written += stream.write_udisp(self.offset)
        return bytes_written

    @override
    @classmethod
    def parse(cls, mod: Module, stream: BinaryStream) -> Self:
        t: int = stream.read_uint8()
        assert t == cls.command
        offset: int = stream.read_udisp()
        return cls(mod, offset)


class HandlerCmd(BaseCmd):
    command: Cmd = Cmd.HANDLER

    def __init__(self, mod: Module, offset: int) -> None:
        super().__init__(mod)
        self.offset: int = offset

    @override
    def __repr__(self) -> str:
        return "{}({!r})".format(self.cls_name, self.offset)

    @override
    def __str__(self) -> str:
        return "{} offset:{!r}".format(self.cls_name, self.offset)

    @override
    def write(self, stream: BinaryStream) -> int:
        bytes_written: int = super().write(stream)
        bytes_written += stream.write_udisp(self.offset)
        return bytes_written

    @override
    @classmethod
    def parse(cls, mod: Module, stream: BinaryStream) -> Self:
        t: int = stream.read_uint8()
        assert t == cls.command
        offset: int = stream.read_udisp()
        return cls(mod, offset)


class TypeDictCmd(BaseCmd):
    command: Cmd = Cmd.TYPE_DICT

    def __init__(self, mod: Module, data: bytes) -> None:
        super().__init__(mod)
        self.data: bytes = data

    @override
    def __repr__(self) -> str:
        return "{}({!r})".format(self.cls_name, self.data)

    @override
    def __str__(self) -> str:
        return "{} data:{!r}".format(self.cls_name, self.data)

    def get_len(self) -> int:
        return len(self.data)

    def get_data(self) -> bytes:
        return self.data

    @override
    def write(self, stream: BinaryStream) -> int:
        bytes_written: int = super().write(stream)
        bytes_written += stream.write_vdata(self.data)
        return bytes_written

    @override
    @classmethod
    def parse(cls, mod: Module, stream: BinaryStream) -> Self:
        t: int = stream.read_uint8()
        assert t == cls.command
        data: bytes = stream.read_vdata()
        return cls(mod, data)
