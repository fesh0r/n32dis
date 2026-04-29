"""Absolute/plain binary file."""

from pathlib import Path
from typing import override

from n32dis.dis.dis import DisDataABC


class Error(Exception):
    """Base class for abs exceptions."""


class ABSError(Error):
    """Exception for abs file format errors."""


class ABSFile(DisDataABC):
    """Absolute/plain binary file class."""

    def __init__(
        self, base: int, entry: int, *, data: bytes | None = None, file_path: Path | str | None = None
    ) -> None:
        """Initialise ABSFile, providing initial data or file to read from.

        Either data or file_path should be provided, not both.

        :param base: load offset of data
        :type base: int
        :param entry: entry point
        :type entry:int
        :param data: bytes to use as data
        :type data: bytes, optional
        :param file_path: filename to read data from
        :type file_path: Path | str, optional
        """
        msg: str
        if data is not None and file_path is not None:
            msg = "data and file_path both provided"
            raise ValueError(msg)
        if data is None and file_path is None:
            msg = "neither data or file_path provided"
            raise ValueError(msg)
        if file_path is not None:
            if isinstance(file_path, str):
                file_path = Path(file_path)
            assert isinstance(file_path, Path)
            with file_path.open("rb") as file_handle:
                data = file_handle.read()
        assert data is not None
        if base < 0 or base + len(data) >= 0x1_0000_0000:
            msg = "Invalid base"
            raise ABSError(msg)
        if entry - base < 0 or entry - base >= len(data):
            msg = "Invalid entry point"
            raise ABSError(msg)
        self.data: bytes = data
        self.base: int = base
        self.entry: int = entry

    @override
    def get_base(self) -> int:
        """Get base address of data.

        :return: base address
        :rtype: int
        """
        return self.base

    @override
    def get_length(self) -> int:
        """Get length of data.

        :return: data length
        :rtype: int
        """
        return len(self.data)

    @override
    def get_entry_points(self) -> list[int]:
        """Get list of entry points.

        :return: list of entry points
        :rtype: list[int]
        """
        return [self.entry]

    @override
    def get_labels(self) -> dict[int, list[str]]:
        """Get dict of labels.

        :return: dict of labels
        :rtpe: dict[int, list[str]]
        """
        return {self.entry: ["entry_"]}

    @override
    def get_byte(self, addr: int) -> int:
        """Get single byte of data.

        :param addr: addr to read
        :type addr: int
        :return: data at address
        :rtype: int
        """
        offset: int = addr - self.base
        return self.data[offset]

    @override
    def get_bytes(self, addr: int, count: int) -> bytes:
        """Get range of bytes of data.

        :param addr: addr to start read
        :type addr: int
        :param count: count of bytes to read
        :type count: int
        :return: data at address
        :rtype: bytes
        """
        offset: int = addr - self.base
        return self.data[offset : offset + count]
