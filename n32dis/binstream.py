"""N32 binary reader/writer."""

import io
from pathlib import Path
from struct import Struct
from typing import Any, ClassVar, cast

_TYPE_FMT: list[str] = ["Q", "q", "I", "i", "H", "h", "B", "b", "f", "d"]
"""Standard little-endian :class:`Struct` types."""
_DISP_FMT: list[str] = ["B", "H", "I"]
"""Big-endian :class:`Struct` types used in sdisp and udisp."""


def sign_extend(value: int, bits: int) -> int:
    """Return sign extended value of the given bit size.

    :param value: value to sign extend
    :type value: int
    :param bits: size of value in bits
    :type bits: int
    :return: sign extended value
    :rtype: int
    """
    sign_bit: int = 1 << (bits - 1)
    return (value & (sign_bit - 1)) - (value & sign_bit)


def sign_extend7(value: int) -> int:
    """Return sign extended 7 bit value.

    :param value: value to sign extend
    :type value: int
    :return: sign extended value
    :rtype: int
    """
    return (value & 0x3F) - (value & 0x40)


def sign_extend14(value: int) -> int:
    """Return sign extended 14 bit value.

    :param value: value to sign extend
    :type value: int
    :return: sign extended value
    :rtype: int
    """
    return (value & 0x1FFF) - (value & 0x2000)


def sign_extend29(value: int) -> int:
    """Return sign extended 29 bit value.

    :param value: value to sign extend
    :type value: int
    :return: sign extended value
    :rtype: int
    """
    return (value & 0x0FFF_FFFF) - (value & 0x1000_0000)


class BinaryStream(io.BytesIO):
    """Wrapper for :class:`io.BytesIO` allowing reading and writing of integers and other types."""

    _types: ClassVar[dict[str, Struct]] = {k: Struct("<" + k) for k in _TYPE_FMT}
    """Instances of standard little-endian :class:`Struct` types."""
    _disp: ClassVar[dict[str, Struct]] = {k: Struct(">" + k) for k in _DISP_FMT}
    """Instances of big-endian :class:`Struct` types used in sdisp and udisp."""

    def __init__(self, *, data: bytes | None = None, file_path: Path | str | None = None) -> None:
        """Initialise :class:`BinaryStream`, optionally providing initial data or file to read from.

        Either data or file_path should be provided, not both.

        :param data: initial stream content
        :type data: bytes, optional
        :param file_path: filename to read initial stream content from
        :type file_path: Path | str, optional
        """
        if data is not None and file_path is not None:
            msg: str = "data and file_path both provided"
            raise ValueError(msg)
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
        self.force_sdisp_write: bool = False
        """Force output of sdisp instead of udisp when True.

        This is used to allow round-tripping of Fortran object files, which seem to always use sdisp values, instead of
        udisp values.
        """
        self.oversize_disp_found: bool = False
        """When True oversized disp has been found in stream.

        This occurs in Fortran object files, which seem to always use sdisp values, instead of udisp values.
        """

    def eof(self) -> bool:
        """Check if at end of stream.

        :return: True if at end of stream
        :rtype: bool
        """
        return self.peek(1) == b""

    def peek(self, count: int) -> bytes:
        """Read bytes from stream without advancing file pointer.

        :param count: count of bytes to read
        :type count: int
        :return: bytes read
        :rtype: bytes
        """
        cur_pos: int = self.tell()
        value: bytes = self.read(count)
        _ = self.seek(cur_pos)
        return value

    def write_file(self, file_path: Path | str) -> int:
        """Write stream contents to file returning bytes written.

        :param file_path: filename to write to
        :type file_path: Path | str
        :return: count of bytes written to file
        :rtype: int
        """
        if isinstance(file_path, str):
            file_path = Path(file_path)
        assert isinstance(file_path, Path)
        with file_path.open("wb") as file_handle:
            return file_handle.write(self.getbuffer())

    def length(self) -> int:
        """Return current length of stream.

        :return: current length of stream
        :rtype: int
        """
        cur_pos: int = self.tell()
        cur_len: int = self.seek(0, io.SEEK_END)
        _ = self.seek(cur_pos)
        return cur_len

    def read_sdisp(self, *, allow_full: bool = False) -> int:
        """Read signed disp from stream.

        Disp format documented on page 2 of "Acorn Object File Format".
        Sets :attr:`BinaryStream.oversize_disp_found` if type is larger than required for value.
        This occurs in Fortran object files, which seem to always use sdisp values, instead of udisp values.

        :param allow_full: allow oversize 5 byte value without flagging
        :type allow_full: bool, optional
        :return: value read
        :rtype: int
        """
        t: int = self.peek(1)[0]
        value: int
        if t & 0x80 == 0:
            value = cast(int, BinaryStream._disp["B"].unpack(self.read(1))[0]) & 0x7F
            value = sign_extend7(value)
        elif t & 0x40 == 0:
            value = cast(int, BinaryStream._disp["H"].unpack(self.read(2))[0]) & 0x3FFF
            value = sign_extend14(value)
            if -0x40 <= value < 0x40:
                self.oversize_disp_found = True
        elif t & 0x20 == 0:
            value = cast(int, BinaryStream._disp["I"].unpack(self.read(4))[0]) & 0x1FFF_FFFF
            value = sign_extend29(value)
            if -0x2000 <= value < 0x2000:
                self.oversize_disp_found = True
        elif t & 0x1F == 0:
            _ = self.read_uint8()
            value = self.read_int32()
            if -0x1000_0000 <= value < 0x1000_0000 and not allow_full:
                self.oversize_disp_found = True
        else:
            msg = f"bad sdisp initial byte read: {t}"
            raise ValueError(msg)
        return value

    def write_sdisp(self, value: int, *, full: bool = False) -> int:
        """Write signed disp to stream, optionally writing full 5 bytes.

        Disp format documented on page 2 of "Acorn Object File Format".
        Ability to force full 5 bytes is used for packed format header length field.

        :param value: signed value to write
        :type value: int
        :param full: always use 5 byte disp
        :type full: bool, optional
        :return: count of bytes written
        :rtype: int
        """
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

    def read_udisp(self, *, allow_full: bool = False) -> int:
        """Read unsigned disp from stream.

        Disp format documented on page 2 of "Acorn Object File Format".
        Sets :attr:`BinaryStream.oversize_disp_found` if type is larger than required for value.
        This occurs in Fortran object files, which seem to always use sdisp values, instead of udisp values.

        :param allow_full: allow oversize 5 byte value without flagging
        :type allow_full: bool, optional
        :return: value read
        :rtype: int
        """
        t: int = self.peek(1)[0]
        value: int
        if t & 0x80 == 0:
            value = cast(int, BinaryStream._disp["B"].unpack(self.read(1))[0]) & 0x7F
        elif t & 0x40 == 0:
            value = cast(int, BinaryStream._disp["H"].unpack(self.read(2))[0]) & 0x3FFF
            if value < 0x80:
                self.oversize_disp_found = True
        elif t & 0x20 == 0:
            value = cast(int, BinaryStream._disp["I"].unpack(self.read(4))[0]) & 0x1FFF_FFFF
            if value < 0x4000:
                self.oversize_disp_found = True
        elif t & 0x1F == 0:
            _ = self.read_uint8()
            value = self.read_uint32()
            if value < 0x2000_0000 and not allow_full:
                self.oversize_disp_found = True
        else:
            msg = f"bad udisp initial byte read: {t}"
            raise ValueError(msg)
        return value

    def write_udisp(self, value: int, *, full: bool = False) -> int:
        """Write unsigned disp to stream, optionally writing full 5 bytes.

        Disp format documented on page 2 of "Acorn Object File Format".
        Ability to force full 5 bytes is used for packed format header length field.
        If :attr:`BinaryStream.force_sdisp_write` is set then will write sdisp instead. This is used to allow
        round-tripping of Fortran object files, which seem to always use sdisp values, instead of udisp values.

        :param value: unsigned value to write
        :type value: int
        :param full: always use 5 byte disp
        :type full: bool, optional
        :return: count of bytes written
        :rtype: int
        """
        if value < 0:
            msg = f"bad udisp write: {value}"
            raise ValueError(msg)
        if self.force_sdisp_write:
            return self.write_sdisp(value, full=full)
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
        """Read Pascal style string from stream.

        The string consists of an unsigned byte giving the string length, then the bytes of the string itself.

        :return: string read
        :rtype: str
        """
        size: int = self.read_uint8()
        raw_value: bytes = self.read(size)
        return raw_value.decode("ascii")

    def write_pstr(self, value: str) -> int:
        """Write Pascal style string to stream.

        The string consists of an unsigned byte giving the string length, then the bytes of the string itself.

        :param value: string to write
        :type value: str
        :return: count of bytes written
        :rtype: int
        """
        raw_value: bytes = value.encode("ascii")
        bytes_written: int = self.write_uint8(len(raw_value))
        bytes_written += self.write(raw_value)
        return bytes_written

    def read_cstr(self) -> str:
        """Read C style string from stream.

        The string consists of the bytes of the string itself terminated by a 0 byte or the end of file, with the
        terminating 0 byte not included in the returned value.

        :return: string read
        :rtype: str
        """
        raw_value: bytearray = bytearray()
        cur_byte: bytes = self.read(1)
        while cur_byte not in {b"\x00", b""}:
            raw_value += cur_byte
            cur_byte = self.read(1)
        return raw_value.decode("ascii")

    def write_cstr(self, value: str) -> int:
        """Write C style string to stream.

        The string consists of the bytes of the string itself terminated by a 0 byte, with the 0 byte not included in
        the provided value.

        :param value: string to write
        :type value: str
        :return: count of bytes written
        :rtype: int
        """
        raw_value: bytes = value.encode("ascii")
        bytes_written: int = self.write(raw_value)
        bytes_written += self.write_uint8(0)
        return bytes_written

    def read_pdata(self) -> bytes:
        """Read Pascal style data from stream.

        The data consists of an unsigned byte giving the data length, then the bytes of the data itself.
        This is used for comment commands as they can contain arbitrary bytes that cannot be converted to Unicode.

        :return: data read
        :rtype: bytes
        """
        size: int = self.read_uint8()
        return self.read(size)

    def write_pdata(self, value: bytes) -> int:
        """Write Pascal style data to stream.

        The data consists of an unsigned byte giving the data length, then the bytes of the data itself.
        This is used for comment commands as they can contain arbitrary bytes that cannot be converted to Unicode.

        :param value: data to write
        :type value: bytes
        :return: count of bytes written
        :rtype: int
        """
        bytes_written: int = self.write_uint8(len(value))
        bytes_written += self.write(value)
        return bytes_written

    def read_vdata(self) -> bytes:
        """Read disp style data from stream.

        The data consists of an unsigned disp giving the data length, then the bytes of the data itself.

        :return: data read
        :rtype: bytes
        """
        size: int = self.read_udisp()
        return self.read(size)

    def write_vdata(self, value: bytes) -> int:
        """Write disp style data to stream.

        The data consists of an unsigned disp giving the data length, then the bytes of the data itself.

        :param value: data to write
        :type value: bytes
        :return: count of bytes written
        :rtype: int
        """
        bytes_written: int = self.write_udisp(len(value))
        bytes_written += self.write(value)
        return bytes_written

    def unpack(self, fmt: str) -> tuple[Any, ...]:  # pyright: ignore[reportExplicitAny]
        """Read :class:`Struct` format data from stream.

        :param fmt: :class:`Struct` format string
        :type fmt: str
        :return: tuple of data read
        :rtype: tuple
        """
        if fmt not in BinaryStream._types:
            BinaryStream._types[fmt] = Struct(fmt)
        return BinaryStream._types[fmt].unpack(self.read(BinaryStream._types[fmt].size))

    def pack(self, fmt: str, *values: tuple[Any, ...]) -> int:  # pyright: ignore[reportExplicitAny]
        """Write :class:`Struct` format data to stream.

        :param fmt: :class:`Struct` format string
        :type fmt: str
        :param values: tuple of data to write
        :type values: tuple
        :return: count of bytes written
        :rtype: int
        """
        if fmt not in BinaryStream._types:
            BinaryStream._types[fmt] = Struct(fmt)
        return self.write(self._types[fmt].pack(*values))

    @staticmethod
    def calc_size(fmt: str) -> int:
        """Return size of :class:`Struct` format.

        :param fmt: :class:`Struct` format string
        :type fmt: str
        :return: size of :class:`Struct` format in bytes
        :rtype: int
        """
        if fmt not in BinaryStream._types:
            BinaryStream._types[fmt] = Struct(fmt)
        return BinaryStream._types[fmt].size

    def read_int8(self) -> int:
        """Read signed 8-bit value from stream.

        :return: value read
        :rtype: int
        """
        return cast(int, BinaryStream._types["b"].unpack(self.read(1))[0])

    def write_int8(self, value: int) -> int:
        """Write signed 8-bit value to stream.

        :param value: value to write
        :type value: int
        :return: count of bytes written
        :rtype: int
        """
        return self.write(BinaryStream._types["b"].pack(value))

    def read_uint8(self) -> int:
        """Read unsigned 8-bit value from stream.

        :return: value read
        :rtype: int
        """
        return cast(int, BinaryStream._types["B"].unpack(self.read(1))[0])

    def write_uint8(self, value: int) -> int:
        """Write unsigned 8-bit value to stream.

        :param value: value to write
        :type value: int
        :return: count of bytes written
        :rtype: int
        """
        return self.write(BinaryStream._types["B"].pack(value))

    def read_int16(self) -> int:
        """Read signed 16-bit little-endian value from stream.

        :return: value read
        :rtype: int
        """
        return cast(int, BinaryStream._types["h"].unpack(self.read(2))[0])

    def write_int16(self, value: int) -> int:
        """Write signed 16-bit little-endian value to stream.

        :param value: value to write
        :type value: int
        :return: count of bytes written
        :rtype: int
        """
        return self.write(BinaryStream._types["h"].pack(value))

    def read_uint16(self) -> int:
        """Read unsigned 16-bit little-endian value from stream.

        :return: value read
        :rtype: int
        """
        return cast(int, BinaryStream._types["H"].unpack(self.read(2))[0])

    def write_uint16(self, value: int) -> int:
        """Write unsigned 16-bit little-endian value to stream.

        :param value: value to write
        :type value: int
        :return: count of bytes written
        :rtype: int
        """
        return self.write(BinaryStream._types["H"].pack(value))

    def read_int32(self) -> int:
        """Read signed 32-bit little-endian value from stream.

        :return: value read
        :rtype: int
        """
        return cast(int, BinaryStream._types["i"].unpack(self.read(4))[0])

    def write_int32(self, value: int) -> int:
        """Write signed 32-bit little-endian value to stream.

        :param value: value to write
        :type value: int
        :return: count of bytes written
        :rtype: int
        """
        return self.write(BinaryStream._types["i"].pack(value))

    def read_uint32(self) -> int:
        """Read unsigned 32-bit little-endian value from stream.

        :return: value read
        :rtype: int
        """
        return cast(int, BinaryStream._types["I"].unpack(self.read(4))[0])

    def write_uint32(self, value: int) -> int:
        """Write unsigned 32-bit little-endian value to stream.

        :param value: value to write
        :type value: int
        :return: count of bytes written
        :rtype: int
        """
        return self.write(BinaryStream._types["I"].pack(value))

    def read_int64(self) -> int:
        """Read signed 64-bit little-endian value from stream.

        :return: value read
        :rtype: int
        """
        return cast(int, BinaryStream._types["q"].unpack(self.read(8))[0])

    def write_int64(self, value: int) -> int:
        """Write signed 64-bit little-endian value to stream.

        :param value: value to write
        :type value: int
        :return: count of bytes written
        :rtype: int
        """
        return self.write(BinaryStream._types["q"].pack(value))

    def read_uint64(self) -> int:
        """Read unsigned 64-bit little-endian value from stream.

        :return: value read
        :rtype: int
        """
        return cast(int, BinaryStream._types["Q"].unpack(self.read(8))[0])

    def write_uint64(self, value: int) -> int:
        """Write unsigned 64-bit little-endian value to stream.

        :param value: value to write
        :type value: int
        :return: count of bytes written
        :rtype: int
        """
        return self.write(BinaryStream._types["Q"].pack(value))

    def read_single(self) -> float:
        """Read 32-bit little-endian float value from stream.

        :return: value read
        :rtype: float
        """
        return cast(float, BinaryStream._types["f"].unpack(self.read(4))[0])

    def write_single(self, value: float) -> int:
        """Write 32-bit little-endian float value to stream.

        :param value: value to write
        :type value: float
        :return: count of bytes written
        :rtype int
        """
        return self.write(BinaryStream._types["f"].pack(value))

    def read_double(self) -> float:
        """Read 64-bit little-endian float value from stream.

        :return: value read
        :rtype: float
        """
        return cast(float, BinaryStream._types["d"].unpack(self.read(8))[0])

    def write_double(self, value: float) -> int:
        """Write 64-bit little-endian float value to stream.

        :param value: value to write
        :type value: float
        :return: count of bytes written
        :rtype: int
        """
        return self.write(BinaryStream._types["d"].pack(value))
