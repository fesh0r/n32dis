"""
N32 aof file parser
"""

import os.path
from enum import Enum
from typing import Self, override

from n32dis.binstream import BinaryStream

AOF_SIG: bytes = b"PbE2"
AOF_FULL_SIG: bytes = b"\x01PbE2"

HEADER_FLAG_PACKED: int = 0x01
HEADER_FLAG_CASE: int = 0x02
HEADER_FLAG_ALIGNED: int = 0x04
HEADER_FLAG_LANGUAGE: int = 0x08
HEADER_FLAG_SOURCE: int = 0x10


class Cmd(int, Enum):
    MODULE_HEADER = 1
    MODULE_END = 2
    FILE_END = 3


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
        return "AOF modules:{} commands:{}".format(modules, commands)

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
            module_end_cmd: bool = False
            while (t := stream.peek(1)) and not file_end_cmd and not module_end_cmd:
                match t[0]:
                    case Cmd.MODULE_HEADER:
                        cmd = AOF.ModuleHeaderCmd.parse(stream)
                        cur_module_name = cmd.name
                        cur_module.append(cmd)
                    case Cmd.MODULE_END:
                        cmd = AOF.ModuleEndCmd.parse(stream)
                        cur_module.append(cmd)
                        module_end_cmd = True
                    case Cmd.FILE_END:
                        cmd = AOF.FileEndCmd.parse(stream)
                        cur_module.append(cmd)
                        file_end_cmd = True
                    case _:
                        raise ValueError("Unhandled type {!r}".format(t[0]))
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
            return 0

    class ModuleHeaderCmd(BaseCmd):
        def __init__(
            self,
            type_flags: int = 0,
            length: int | None = None,
            name: str = "",
            time: str = "",
            source: str | None = None,
            info: str = "",
            language: int | None = None,
        ) -> None:
            self.type_flags: int = type_flags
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

        def get_packed(self) -> bool:
            return self.type_flags & HEADER_FLAG_PACKED != 0

        def get_case(self) -> bool:
            return self.type_flags & HEADER_FLAG_CASE != 0

        def get_aligned(self) -> bool:
            return self.type_flags & HEADER_FLAG_ALIGNED != 0

        def get_has_language(self) -> bool:
            return self.type_flags & HEADER_FLAG_LANGUAGE != 0

        def get_has_source(self) -> bool:
            return self.type_flags & HEADER_FLAG_SOURCE != 0

        @override
        def write(self, stream: BinaryStream) -> int:
            bytes_written: int = 0
            bytes_written += stream.write_uint8(Cmd.MODULE_HEADER)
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
            assert sig == b'PbE2'
            type_flags: int = stream.read_uint8()
            length: int | None = None
            if type_flags & HEADER_FLAG_PACKED:
                length = stream.read_udisp()
            name: str = stream.read_pstr()
            time: str = stream.read_pstr()
            source: str | None = None
            if type_flags & HEADER_FLAG_SOURCE:
                source = stream.read_pstr()
            info: str = stream.read_pstr()
            language: int | None = None
            if type_flags & HEADER_FLAG_LANGUAGE:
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
            bytes_written: int = 0
            bytes_written += stream.write_uint8(Cmd.MODULE_END)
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
            bytes_written: int = 0
            bytes_written += stream.write_uint8(Cmd.FILE_END)
            return bytes_written

        @classmethod
        def parse(cls, stream: BinaryStream) -> Self:
            t: int = stream.read_uint8()
            assert t == Cmd.FILE_END
            return cls()
