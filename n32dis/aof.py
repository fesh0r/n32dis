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
        self.modules: list[list[AOF.BaseCmd]] = []
        self.module_names: list[str] = []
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
        file_end_cmd: bool = False
        eof: bool = False
        while not eof and not file_end_cmd:
            cur_module: list[AOF.BaseCmd] = []
            cur_module_name: str = ""
            cur_area: int = 1
            store_area: int = 1
            store_offset: int = 0
            cmd = None  # type: ignore
            module_end_cmd: bool = False
            while (t := stream.peek(1)) and not file_end_cmd and not module_end_cmd:
                match t[0]:
                    case Cmd.MODULE_HEADER:
                        cmd = AOF.ModuleHeaderCmd.parse(stream)
                        cur_module_name = cmd.get_name()
                    case Cmd.MODULE_END:
                        cmd = AOF.ModuleEndCmd.parse(stream)
                        module_end_cmd = True
                    case Cmd.FILE_END:
                        cmd = AOF.FileEndCmd.parse(stream)
                        file_end_cmd = True
                    case Cmd.AREA:
                        cmd = AOF.AreaCmd.parse(stream, cur_area)
                        cur_area += 1
                    case Cmd.SYMBOL:
                        cmd = AOF.SymbolCmd.parse(stream)
                    case Cmd.POS:
                        cmd = AOF.PosCmd.parse(stream)
                        store_area = cmd.get_area_tag()
                        store_offset = cmd.get_offset()
                    case Cmd.STORE:
                        cmd = AOF.StoreCmd.parse(stream, store_area, store_offset)
                        store_offset += cmd.get_len()
                    case Cmd.REPEAT_STORE:
                        cmd = AOF.RepeatStoreCmd.parse(stream, store_area, store_offset)
                        store_offset += cmd.get_len()
                    case Cmd.LINK:
                        cmd = AOF.LinkCmd.parse(stream)
                    case Cmd.CHECK:
                        cmd = AOF.CheckCmd.parse(stream)
                    case Cmd.RELOC:
                        cmd = AOF.RelocCmd.parse(stream, store_area, store_offset)
                        store_offset += 4
                    case Cmd.NOP:
                        cmd = AOF.NopCmd.parse(stream)
                    case Cmd.REPEAT_NOP:
                        cmd = AOF.RepeatNopCmd.parse(stream)
                    case Cmd.COMMENT:
                        cmd = AOF.CommentCmd.parse(stream)
                    case Cmd.SB:
                        cmd = AOF.SBCmd.parse(stream)
                    case Cmd.ENTRY:
                        cmd = AOF.EntryCmd.parse(stream)
                    case Cmd.HANDLER:
                        cmd = AOF.HandlerCmd.parse(stream)
                    case Cmd.TYPE_DICT:
                        cmd = AOF.TypeDictCmd.parse(stream)
                    case _:
                        raise ValueError("Unhandled type {!r}".format(t[0]))
                assert cmd is not None
                cur_module.append(cmd)
            eof = t == b""
            self.modules.append(cur_module)
            self.module_names.append(cur_module_name)

    def write(self, filename: str | None = None) -> bytes:
        stream: BinaryStream = BinaryStream()
        for m in self.modules:
            for d in m:
                _ = d.write(stream)
        if filename is not None:
            filename = os.path.normpath(filename)
            _ = stream.write_file(filename)
        return stream.getvalue()

    class BaseCmd:
        def write(self, stream: BinaryStream) -> int:
            _ = self
            _ = stream
            return 0

    class ModuleHeaderCmd(BaseCmd):
        def __init__(
            self,
            type_flags: HeaderFlag | int = 0,
            length: int | None = None,
            name: str = "",
            time: str = "",
            source: str | None = None,
            info: str = "",
            language: int | None = None,
        ) -> None:
            self.type_flags: HeaderFlag = HeaderFlag(type_flags)
            self.length: int | None = length
            self.name: str = name
            self.time: str = time
            self.source: str | None = source
            self.info: str = info
            self.language: int | None = language

        @override
        def __repr__(self) -> str:
            return "ModuleHeaderCmd({!r},{!r},{!r},{!r},{!r},{!r},{!r})".format(
                self.type_flags, self.length, self.name, self.time, self.source, self.info, self.language
            )

        @override
        def __str__(self) -> str:
            return "ModuleHeaderCmd name:{!r}".format(self.name)

        def get_name(self) -> str:
            return self.name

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
            bytes_written: int = stream.write_uint8(Cmd.MODULE_HEADER)
            bytes_written += stream.write(AOF_SIG)
            bytes_written += stream.write_uint8(self.type_flags)
            if self.get_packed() and self.length is not None:
                bytes_written += stream.write_udisp(self.length, full=True)
            bytes_written += stream.write_pstr(self.name)
            bytes_written += stream.write_pstr(self.time)
            if self.get_has_source() and self.source is not None:
                bytes_written += stream.write_pstr(self.source)
            bytes_written += stream.write_pstr(self.info)
            if self.get_has_language() and self.language is not None:
                bytes_written += stream.write_udisp(self.language)
            return bytes_written

        @classmethod
        def parse(cls, stream: BinaryStream) -> Self:
            t: int = stream.read_uint8()
            assert t == Cmd.MODULE_HEADER
            sig: bytes = stream.read(4)
            assert sig == AOF_SIG
            type_flags: HeaderFlag = HeaderFlag(stream.read_uint8())
            length: int | None = None
            if type_flags & HeaderFlag.PACKED:
                length = stream.read_udisp()
            name: str = stream.read_pstr()
            time: str = stream.read_pstr()
            source: str | None = None
            if type_flags & HeaderFlag.SOURCE:
                source = stream.read_pstr()
            info: str = stream.read_pstr()
            language: int | None = None
            if type_flags & HeaderFlag.LANGUAGE:
                language = stream.read_udisp()
            return cls(type_flags, length, name, time, source, info, language)

    class ModuleEndCmd(BaseCmd):
        @override
        def __repr__(self) -> str:
            return "ModuleEndCmd()"

        @override
        def __str__(self) -> str:
            return "ModuleEndCmd"

        @override
        def write(self, stream: BinaryStream) -> int:
            bytes_written: int = stream.write_uint8(Cmd.MODULE_END)
            return bytes_written

        @classmethod
        def parse(cls, stream: BinaryStream) -> Self:
            t: int = stream.read_uint8()
            assert t == Cmd.MODULE_END
            return cls()

    class FileEndCmd(BaseCmd):
        @override
        def __repr__(self) -> str:
            return "FileEndCmd()"

        @override
        def __str__(self) -> str:
            return "FileEndCmd"

        @override
        def write(self, stream: BinaryStream) -> int:
            bytes_written: int = stream.write_uint8(Cmd.FILE_END)
            return bytes_written

        @classmethod
        def parse(cls, stream: BinaryStream) -> Self:
            t: int = stream.read_uint8()
            assert t == Cmd.FILE_END
            return cls()

    class AreaCmd(BaseCmd):
        def __init__(
            self, area_tag: int = 0, flags: AreaFlag | int = 0, align: int = 0, size: int = 0, name: str = ""
        ) -> None:
            self.area_tag: int = area_tag
            self.flags: AreaFlag = AreaFlag(flags)
            self.align: int = align
            self.size: int = size
            self.name: str = name

        @override
        def __repr__(self) -> str:
            return "AreaCmd({!r},{!r},{!r},{!r},{!r})".format(
                self.area_tag, self.flags, self.align, self.size, self.name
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
            return "AreaCmd tag:{!r} type:{!r} name:{!r} size:{!r}".format(
                self.area_tag, type_str, self.name, self.size
            )

        def get_name(self) -> str:
            return self.name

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
            bytes_written: int = stream.write_uint8(Cmd.AREA)
            bytes_written += stream.write_uint32(self.flags)
            bytes_written += stream.write_uint8(self.align)
            bytes_written += stream.write_udisp(self.size)
            bytes_written += stream.write_pstr(self.name)
            return bytes_written

        @classmethod
        def parse(cls, stream: BinaryStream, area_tag: int) -> Self:
            t: int = stream.read_uint8()
            assert t == Cmd.AREA
            flags: int = AreaFlag(stream.read_uint32())
            align: int = stream.read_uint8()
            size: int = stream.read_udisp()
            name: str = stream.read_pstr()
            return cls(area_tag, flags, align, size, name)

    class SymbolCmd(BaseCmd):
        def __init__(
            self,
            sym_type: SymbolType = SymbolType.ABS,
            offset: int = 0,
            area_tag: int | None = None,
            name: str = "",
            type_info: bytes | None = None,
        ) -> None:
            self.sym_type: SymbolType = sym_type
            self.offset: int = offset
            self.area_tag: int | None = area_tag
            self.name: str = name
            self.type_info: bytes | None = type_info

        @override
        def __repr__(self) -> str:
            return "SymbolCmd({!r},{!r},{!r},{!r})".format(self.sym_type, self.area_tag, self.name, self.type_info)

        @override
        def __str__(self) -> str:
            return "SymbolCmd type:{!r} name:{!r}".format(self.sym_type.name, self.name)

        def get_name(self) -> str:
            return self.name

        @override
        def write(self, stream: BinaryStream) -> int:
            bytes_written: int = stream.write_uint8(Cmd.SYMBOL)
            bytes_written += stream.write_uint8(self.sym_type)
            bytes_written += stream.write_sdisp(self.offset)
            if self.sym_type in [SymbolType.DATA, SymbolType.DATA_T]:
                assert self.area_tag is not None
                bytes_written += stream.write_udisp(self.area_tag)
            bytes_written += stream.write_pstr(self.name)
            if self.sym_type in [SymbolType.ABS_T, SymbolType.DATA_T, SymbolType.CODE_T]:
                assert self.type_info is not None
                bytes_written += stream.write_vdata(self.type_info)
            return bytes_written

        @classmethod
        def parse(cls, stream: BinaryStream) -> Self:
            t: int = stream.read_uint8()
            assert t == Cmd.SYMBOL
            sym_type: SymbolType = SymbolType(stream.read_uint8())
            offset: int = stream.read_sdisp()
            area_tag: int | None = None
            if sym_type in [SymbolType.DATA, SymbolType.DATA_T]:
                area_tag = stream.read_udisp()
            name: str = stream.read_pstr()
            type_info: bytes | None = None
            if sym_type in [SymbolType.ABS_T, SymbolType.DATA_T, SymbolType.CODE_T]:
                type_info = stream.read_vdata()
            return cls(sym_type, offset, area_tag, name, type_info)

    class PosCmd(BaseCmd):
        def __init__(self, area_tag: int = 0, offset: int = 0) -> None:
            self.area_tag: int = area_tag
            self.offset: int = offset

        @override
        def __repr__(self) -> str:
            return "PosCmd({!r},{!r})".format(self.area_tag, self.offset)

        @override
        def __str__(self) -> str:
            return "PosCmd area:{!r} offset:{!r}".format(self.area_tag, self.offset)

        def get_area_tag(self) -> int:
            return self.area_tag

        def get_offset(self) -> int:
            return self.offset

        @override
        def write(self, stream: BinaryStream) -> int:
            bytes_written: int = stream.write_uint8(Cmd.POS)
            bytes_written += stream.write_udisp(self.area_tag)
            bytes_written += stream.write_udisp(self.offset)
            return bytes_written

        @classmethod
        def parse(cls, stream: BinaryStream) -> Self:
            t: int = stream.read_uint8()
            assert t == Cmd.POS
            area_tag: int = stream.read_udisp()
            offset: int = stream.read_udisp()
            return cls(area_tag, offset)

    class StoreCmd(BaseCmd):
        def __init__(self, store_area_tag: int = 0, store_offset: int = 0, data: bytes = b"") -> None:
            self.store_area_tag: int = store_area_tag
            self.store_offset: int = store_offset
            self.data: bytes = data

        @override
        def __repr__(self) -> str:
            return "StoreCmd({!r},{!r},{!r})".format(self.store_area_tag, self.store_offset, self.data)

        @override
        def __str__(self) -> str:
            return "StoreCmd area:{!r} offset:{!r} length:{!r}".format(
                self.store_area_tag, self.store_offset, len(self.data)
            )

        def get_len(self) -> int:
            return len(self.data)

        def get_data(self) -> bytes:
            return self.data

        @override
        def write(self, stream: BinaryStream) -> int:
            bytes_written: int = stream.write_uint8(Cmd.STORE)
            bytes_written += stream.write_vdata(self.data)
            return bytes_written

        @classmethod
        def parse(cls, stream: BinaryStream, store_area_tag: int, store_offset: int) -> Self:
            t: int = stream.read_uint8()
            assert t == Cmd.STORE
            data: bytes = stream.read_vdata()
            return cls(store_area_tag, store_offset, data)

    class RepeatStoreCmd(BaseCmd):
        def __init__(self, store_area_tag: int = 0, store_offset: int = 0, count: int = 0, data: bytes = b"") -> None:
            self.store_area_tag: int = store_area_tag
            self.store_offset: int = store_offset
            self.count: int = count
            self.data: bytes = data

        @override
        def __repr__(self) -> str:
            return "RepeatStoreCmd({!r},{!r},{!r},{!r})".format(
                self.store_area_tag, self.store_offset, self.count, self.data
            )

        @override
        def __str__(self) -> str:
            return "RepeatStoreCmd area:{!r} offset:{!r} count:{!r} length:{!r}".format(
                self.store_area_tag, self.store_offset, self.count, len(self.data)
            )

        def get_len(self) -> int:
            return len(self.data) * self.count

        def get_data(self) -> bytes:
            return self.data * self.count

        @override
        def write(self, stream: BinaryStream) -> int:
            bytes_written: int = stream.write_uint8(Cmd.REPEAT_STORE)
            bytes_written += stream.write_udisp(self.count)
            bytes_written += stream.write_vdata(self.data)
            return bytes_written

        @classmethod
        def parse(cls, stream: BinaryStream, store_area_tag: int, store_offset: int) -> Self:
            t: int = stream.read_uint8()
            assert t == Cmd.REPEAT_STORE
            count: int = stream.read_udisp()
            data: bytes = stream.read_vdata()
            return cls(store_area_tag, store_offset, count, data)

    class LinkCmd(BaseCmd):
        def __init__(
            self,
            ext_no: int = 0,
            mode: LinkType = LinkType.CONST,
            offset: int | None = None,
            area: int | None = None,
            module: str | None = None,
            symbol: str | None = None,
        ) -> None:
            self.ext_no: int = ext_no
            self.mode: LinkType = LinkType(mode)
            self.offset: int | None = offset
            self.area: int | None = area
            self.module: str | None = module
            self.symbol: str | None = symbol

        @override
        def __repr__(self) -> str:
            return "LinkCmd({!r},{!r},{!r},{!r},{!r},{!r})".format(
                self.ext_no, self.mode, self.offset, self.area, self.module, self.symbol
            )

        @override
        def __str__(self) -> str:
            return "LinkCmd ext_no:{!r} type:{!r}".format(self.ext_no, self.mode.name)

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

        @classmethod
        def parse(cls, stream: BinaryStream) -> Self:
            t: int = stream.read_uint8()
            assert t == Cmd.LINK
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
            return cls(ext_no, mode, offset, area, module, symbol)

    class CheckCmd(BaseCmd):
        def __init__(
            self, check_type: SymbolType = SymbolType.ABS, module: str = "", symbol: str = "", type_info: bytes = b""
        ) -> None:
            self.check_type: SymbolType = SymbolType(check_type)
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

        @classmethod
        def parse(cls, stream: BinaryStream) -> Self:
            t: int = stream.read_uint8()
            assert t == Cmd.CHECK
            check_type: SymbolType = SymbolType(stream.read_uint8())
            module: str = stream.read_pstr()
            symbol: str = stream.read_pstr()
            type_info: bytes = stream.read_vdata()
            return cls(check_type, module, symbol, type_info)

    class RelocCmd(BaseCmd):
        def __init__(
            self,
            store_area_tag: int = 0,
            store_offset: int = 0,
            mode: LinkType = LinkType.CONST,
            offset: int | None = None,
            area: int | None = None,
            module: str | None = None,
            symbol: str | None = None,
        ) -> None:
            self.store_area_tag: int = store_area_tag
            self.store_offset: int = store_offset
            self.mode: LinkType = LinkType(mode)
            self.offset: int | None = offset
            self.area: int | None = area
            self.module: str | None = module
            self.symbol: str | None = symbol

        @override
        def __repr__(self) -> str:
            return "RelocCmd({!r},{!r},{!r},{!r},{!r},{!r},{!r})".format(
                self.store_area_tag, self.store_offset, self.mode, self.offset, self.area, self.module, self.symbol
            )

        @override
        def __str__(self) -> str:
            return "RelocCmd area:{!r} offset:{!r} type:{!r}".format(
                self.store_area_tag, self.store_offset, self.mode.name
            )

        @override
        def write(self, stream: BinaryStream) -> int:
            bytes_written: int = stream.write_uint8(Cmd.RELOC)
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

        @classmethod
        def parse(cls, stream: BinaryStream, store_area_tag: int, store_offset: int) -> Self:
            t: int = stream.read_uint8()
            assert t == Cmd.RELOC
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
            return cls(store_area_tag, store_offset, mode, offset, area, module, symbol)

    class NopCmd(BaseCmd):
        @override
        def __repr__(self) -> str:
            return "NopCmd()"

        @override
        def __str__(self) -> str:
            return "NopCmd"

        @override
        def write(self, stream: BinaryStream) -> int:
            bytes_written: int = stream.write_uint8(Cmd.NOP)
            return bytes_written

        @classmethod
        def parse(cls, stream: BinaryStream) -> Self:
            t: int = stream.read_uint8()
            assert t == Cmd.NOP
            return cls()

    class RepeatNopCmd(BaseCmd):
        def __init__(self, data: bytes = b"") -> None:
            self.data: bytes = data

        @override
        def __repr__(self) -> str:
            return "RepeatNopCmd({!r})".format(self.data)

        @override
        def __str__(self) -> str:
            return "RepeatNopCmd length:{!r}".format(len(self.data))

        @override
        def write(self, stream: BinaryStream) -> int:
            bytes_written: int = stream.write_uint8(Cmd.REPEAT_NOP)
            bytes_written += stream.write_vdata(self.data)
            return bytes_written

        @classmethod
        def parse(cls, stream: BinaryStream) -> Self:
            t: int = stream.read_uint8()
            assert t == Cmd.REPEAT_NOP
            data: bytes = stream.read_vdata()
            return cls(data)

    class CommentCmd(BaseCmd):
        def __init__(self, data: bytes = b"") -> None:
            self.data: bytes = data

        @override
        def __repr__(self) -> str:
            return "CommentCmd({!r})".format(self.data)

        @override
        def __str__(self) -> str:
            return "CommentCmd {!r}".format(self.data)

        @override
        def write(self, stream: BinaryStream) -> int:
            bytes_written: int = stream.write_uint8(Cmd.COMMENT)
            bytes_written += stream.write_pdata(self.data)
            return bytes_written

        @classmethod
        def parse(cls, stream: BinaryStream) -> Self:
            t: int = stream.read_uint8()
            assert t == Cmd.COMMENT
            data: bytes = stream.read_pdata()
            return cls(data)

    class SBCmd(BaseCmd):
        def __init__(
            self,
            mode: SBType = SBType.CONSTANT,
            area_tag: int | None = None,
            offset: int = 0,
            module: str | None = None,
            symbol: str | None = None,
        ) -> None:
            self.mode: SBType = mode
            self.area_tag: int | None = area_tag
            self.offset: int = offset
            self.module: str | None = module
            self.symbol: str | None = symbol

        @override
        def __repr__(self) -> str:
            return "SBCmd({!r},{!r},{!r},{!r},{!r})".format(
                self.mode, self.area_tag, self.offset, self.module, self.symbol
            )

        @override
        def __str__(self) -> str:
            match self.mode:
                case SBType.CONSTANT:
                    return "SBCmd type:{!r} offset:{!r}".format(self.mode.name, self.offset)
                case SBType.AREA:
                    return "SBCmd type:{!r} area_tag:{!r} offset:{!r}".format(
                        self.mode.name, self.area_tag, self.offset
                    )
                case SBType.SYMBOL:
                    return "SBCmd type:{!r} module:{!r} symbol:{!r} offset:{!r}".format(
                        self.mode.name, self.module, self.symbol, self.offset
                    )

        @override
        def write(self, stream: BinaryStream) -> int:
            bytes_written: int = stream.write_uint8(Cmd.SB)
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

        @classmethod
        def parse(cls, stream: BinaryStream) -> Self:
            t: int = stream.read_uint8()
            assert t == Cmd.SB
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

    class EntryCmd(BaseCmd):
        def __init__(self, offset: int = 0) -> None:
            self.offset: int = offset

        @override
        def __repr__(self) -> str:
            return "EntryCmd({!r})".format(self.offset)

        @override
        def __str__(self) -> str:
            return "EntryCmd {!r}".format(self.offset)

        @override
        def write(self, stream: BinaryStream) -> int:
            bytes_written: int = stream.write_uint8(Cmd.ENTRY)
            bytes_written += stream.write_udisp(self.offset)
            return bytes_written

        @classmethod
        def parse(cls, stream: BinaryStream) -> Self:
            t: int = stream.read_uint8()
            assert t == Cmd.ENTRY
            offset: int = stream.read_udisp()
            return cls(offset)

    class HandlerCmd(BaseCmd):
        def __init__(self, offset: int = 0) -> None:
            self.offset: int = offset

        @override
        def __repr__(self) -> str:
            return "HandlerCmd({!r})".format(self.offset)

        @override
        def __str__(self) -> str:
            return "HandlerCmd {!r}".format(self.offset)

        @override
        def write(self, stream: BinaryStream) -> int:
            bytes_written: int = stream.write_uint8(Cmd.HANDLER)
            bytes_written += stream.write_udisp(self.offset)
            return bytes_written

        @classmethod
        def parse(cls, stream: BinaryStream) -> Self:
            t: int = stream.read_uint8()
            assert t == Cmd.HANDLER
            offset: int = stream.read_udisp()
            return cls(offset)

    class TypeDictCmd(BaseCmd):
        def __init__(self, data: bytes = b"") -> None:
            self.data: bytes = data

        @override
        def __repr__(self) -> str:
            return "TypeDictCmd({!r})".format(self.data)

        @override
        def __str__(self) -> str:
            return "TypeDictCmd {!r}".format(self.data)

        @override
        def write(self, stream: BinaryStream) -> int:
            bytes_written: int = stream.write_uint8(Cmd.TYPE_DICT)
            bytes_written += stream.write_vdata(self.data)
            return bytes_written

        @classmethod
        def parse(cls, stream: BinaryStream) -> Self:
            t: int = stream.read_uint8()
            assert t == Cmd.TYPE_DICT
            data: bytes = stream.read_vdata()
            return cls(data)
