"""N32 binary reader/writer."""

from io import SEEK_END, BytesIO
from pathlib import Path
from struct import Struct
from typing import Any, ClassVar, cast

_TYPE_FMT: list[str] = ["Q", "q", "I", "i", "H", "h", "B", "b", "f", "d"]
_DISP_FMT: list[str] = ["B", "H", "I"]


def sign_extend(value: int, bits: int) -> int:
    sign_bit: int = 1 << (bits - 1)
    return (value & (sign_bit - 1)) - (value & sign_bit)


def sign_extend7(value: int) -> int:
    return (value & 0x3F) - (value & 0x40)


def sign_extend14(value: int) -> int:
    return (value & 0x1FFF) - (value & 0x2000)


def sign_extend29(value: int) -> int:
    return (value & 0x0FFF_FFFF) - (value & 0x1000_0000)


class BinaryStream(BytesIO):
    # standard little endian types
    _types: ClassVar[dict[str, Struct]] = {k: Struct("<" + k) for k in _TYPE_FMT}

    # big endian types used in sdisp and udisp
    _disp: ClassVar[dict[str, Struct]] = {k: Struct(">" + k) for k in _DISP_FMT}

    def __init__(self, data: bytes | None = None, file_path: Path | str | None = None) -> None:
        if file_path is not None:
            if isinstance(file_path, str):
                file_path = Path(file_path)
            assert isinstance(file_path, Path)
            with file_path.open("rb") as file_handle:
                data = file_handle.read()
        if data is None:
            data = b""
        assert data is not None
        super().__init__(initial_bytes=data)

    def eof(self) -> bool:
        return self.peek(1) == b""

    def peek(self, count: int) -> bytes:
        cur_pos: int = self.tell()
        value: bytes = self.read(count)
        _ = self.seek(cur_pos)
        return value

    def write_file(self, file_path: Path | str) -> int:
        if isinstance(file_path, str):
            file_path = Path(file_path)
        assert isinstance(file_path, Path)
        with file_path.open("wb") as file_handle:
            return file_handle.write(self.getvalue())

    def length(self) -> int:
        cur_pos: int = self.tell()
        cur_len: int = self.seek(0, SEEK_END)
        _ = self.seek(cur_pos)
        return cur_len

    def read_sdisp(self) -> int:
        t: int = self.peek(1)[0]
        value: int
        if t & 0x80 == 0:
            value = cast(int, BinaryStream._disp["B"].unpack(self.read(1))[0]) & 0x7F
            value = sign_extend7(value)
        elif t & 0x40 == 0:
            value = cast(int, BinaryStream._disp["H"].unpack(self.read(2))[0]) & 0x3FFF
            value = sign_extend14(value)
        elif t & 0x20 == 0:
            value = cast(int, BinaryStream._disp["I"].unpack(self.read(4))[0]) & 0x1FFF_FFFF
            value = sign_extend29(value)
        elif t & 0x1F == 0:
            _ = self.read_uint8()
            value = self.read_int32()
        else:
            msg = f"bad sdisp initial byte read: {t}"
            raise ValueError(msg)
        return value

    def write_sdisp(self, value: int, *, full: bool = False) -> int:
        if not full:
            if -0x40 <= value < 0x40:
                return self.write(BinaryStream._disp["B"].pack(value & 0x7F))
            if -0x2000 <= value < 0x2000:
                return self.write(BinaryStream._disp["H"].pack(value & 0x3FFF | 0x8000))
            if -0x1000_0000 <= value < 0x1000_0000:
                return self.write(BinaryStream._disp["I"].pack(value & 0x1FFF_FFFF | 0xC000_0000))
        bytes_written: int = self.write_uint8(0xE0)
        bytes_written += self.write_int32(value)
        return bytes_written

    def read_udisp(self) -> int:
        t: int = self.peek(1)[0]
        value: int
        if t & 0x80 == 0:
            value = cast(int, BinaryStream._disp["B"].unpack(self.read(1))[0]) & 0x7F
        elif t & 0x40 == 0:
            value = cast(int, BinaryStream._disp["H"].unpack(self.read(2))[0]) & 0x3FFF
        elif t & 0x20 == 0:
            value = cast(int, BinaryStream._disp["I"].unpack(self.read(4))[0]) & 0x1FFF_FFFF
        elif t & 0x1F == 0:
            _ = self.read_uint8()
            value = self.read_uint32()
        else:
            msg = f"bad udisp initial byte read: {t}"
            raise ValueError(msg)
        return value

    def write_udisp(self, value: int, *, full: bool = False) -> int:
        if value < 0:
            msg = f"bad udisp write: {value}"
            raise ValueError(msg)
        if not full:
            if value < 0x80:
                return self.write(BinaryStream._disp["B"].pack(value & 0x7F))
            if value < 0x4000:
                return self.write(BinaryStream._disp["H"].pack(value & 0x3FFF | 0x8000))
            if value < 0x2000_0000:
                return self.write(BinaryStream._disp["I"].pack(value & 0x1FFF_FFFF | 0xC000_0000))
        bytes_written: int = self.write_uint8(0xE0)
        bytes_written += self.write_uint32(value)
        return bytes_written

    def read_pstr(self) -> str:
        size: int = self.read_uint8()
        raw_value: bytes = self.read(size)
        return raw_value.decode("ascii")

    def write_pstr(self, value: str) -> int:
        raw_value: bytes = value.encode("ascii")
        bytes_written: int = self.write_uint8(len(raw_value))
        bytes_written += self.write(raw_value)
        return bytes_written

    def read_cstr(self) -> str:
        raw_value: bytearray = bytearray()
        cur_byte: bytes = self.read(1)
        while cur_byte not in {b"\x00", b""}:
            raw_value += cur_byte
            cur_byte = self.read(1)
        return raw_value.decode("ascii")

    def write_cstr(self, value: str) -> int:
        raw_value: bytes = value.encode("ascii")
        bytes_written: int = self.write(raw_value)
        bytes_written += self.write_uint8(0)
        return bytes_written

    def read_pdata(self) -> bytes:
        size: int = self.read_uint8()
        return self.read(size)

    def write_pdata(self, value: bytes) -> int:
        bytes_written: int = self.write_uint8(len(value))
        bytes_written += self.write(value)
        return bytes_written

    def read_vdata(self) -> bytes:
        size: int = self.read_udisp()
        return self.read(size)

    def write_vdata(self, value: bytes) -> int:
        bytes_written: int = self.write_udisp(len(value))
        bytes_written += self.write(value)
        return bytes_written

    def unpack(self, fmt: str) -> tuple[Any, ...]:  # pyright: ignore[reportExplicitAny]
        if fmt not in BinaryStream._types:
            BinaryStream._types[fmt] = Struct(fmt)
        return BinaryStream._types[fmt].unpack(self.read(BinaryStream._types[fmt].size))

    def pack(self, fmt: str, *values: tuple[Any, ...]) -> int:  # pyright: ignore[reportExplicitAny]
        if fmt not in BinaryStream._types:
            BinaryStream._types[fmt] = Struct(fmt)
        return self.write(self._types[fmt].pack(*values))

    @staticmethod
    def calc_size(fmt: str) -> int:
        if fmt not in BinaryStream._types:
            BinaryStream._types[fmt] = Struct(fmt)
        return BinaryStream._types[fmt].size

    def read_int8(self) -> int:
        return cast(int, BinaryStream._types["b"].unpack(self.read(1))[0])

    def write_int8(self, value: int) -> int:
        return self.write(BinaryStream._types["b"].pack(value))

    def read_uint8(self) -> int:
        return cast(int, BinaryStream._types["B"].unpack(self.read(1))[0])

    def write_uint8(self, value: int) -> int:
        return self.write(BinaryStream._types["B"].pack(value))

    def read_int16(self) -> int:
        return cast(int, BinaryStream._types["h"].unpack(self.read(2))[0])

    def write_int16(self, value: int) -> int:
        return self.write(BinaryStream._types["h"].pack(value))

    def read_uint16(self) -> int:
        return cast(int, BinaryStream._types["H"].unpack(self.read(2))[0])

    def write_uint16(self, value: int) -> int:
        return self.write(BinaryStream._types["H"].pack(value))

    def read_int32(self) -> int:
        return cast(int, BinaryStream._types["i"].unpack(self.read(4))[0])

    def write_int32(self, value: int) -> int:
        return self.write(BinaryStream._types["i"].pack(value))

    def read_uint32(self) -> int:
        return cast(int, BinaryStream._types["I"].unpack(self.read(4))[0])

    def write_uint32(self, value: int) -> int:
        return self.write(BinaryStream._types["I"].pack(value))

    def read_int64(self) -> int:
        return cast(int, BinaryStream._types["q"].unpack(self.read(8))[0])

    def write_int64(self, value: int) -> int:
        return self.write(BinaryStream._types["q"].pack(value))

    def read_uint64(self) -> int:
        return cast(int, BinaryStream._types["Q"].unpack(self.read(8))[0])

    def write_uint64(self, value: int) -> int:
        return self.write(BinaryStream._types["Q"].pack(value))

    def read_single(self) -> float:
        return cast(float, BinaryStream._types["f"].unpack(self.read(4))[0])

    def write_single(self, value: float) -> int:
        return self.write(BinaryStream._types["f"].pack(value))

    def read_double(self) -> float:
        return cast(float, BinaryStream._types["d"].unpack(self.read(8))[0])

    def write_double(self, value: float) -> int:
        return self.write(BinaryStream._types["d"].pack(value))
