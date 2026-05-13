"""Absolute/plain binary file."""

from pathlib import Path
from typing import override

from n32dis.dis.dis import DisDataABC, MemTypeFlag, ProcessorType, RelocABC
from n32dis.util import emit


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
            msg = "Data and file_path both provided"
            raise ValueError(msg)
        if data is None and file_path is None:
            msg = "Neither data or file_path provided"
            raise ValueError(msg)
        if file_path is not None:
            if isinstance(file_path, str):
                file_path = Path(file_path)
            assert isinstance(file_path, Path)
            with file_path.open("rb") as file_handle:
                data = file_handle.read()
        assert data is not None
        if base < 0 or base + len(data) >= 0x1_0000_0000:
            msg = f"Invalid base: {base}"
            raise ABSError(msg)
        if entry - base < 0 or entry - base >= len(data):
            msg = f"Invalid entry point: {entry}"
            raise ABSError(msg)
        self.data: bytes = data
        self._base: int = base
        self.entry: int = entry
        self.name: str | None = None
        if file_path is not None:
            self.name = file_path.name

    @property
    @override
    def processor(self) -> ProcessorType:
        """Get processor type for data.

        :return: processor
        :rtype: ProcessorType
        """
        return ProcessorType.N32

    @property
    @override
    def base(self) -> int:
        """Get base address of data.

        :return: base address
        :rtype: int
        """
        return self._base

    @property
    @override
    def length(self) -> int:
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
        :rtype: dict[int, list[str]]
        """
        return {self.entry: ["entry_"]}

    @override
    def get_relocs(self) -> dict[int, RelocABC]:
        """Get relocs.

        :return: dict of relocs
        :rtype: dict[int, RelocABC]
        """
        return {}

    @override
    def get_byte(self, address: int) -> int:
        """Get single byte of data.

        :param address: address to read
        :type address: int
        :return: data at address
        :rtype: int
        """
        offset: int = address - self._base
        return self.data[offset]

    @override
    def get_bytes(self, address: int, count: int) -> bytes:
        """Get range of bytes of data.

        :param address: address to start read
        :type address: int
        :param count: count of bytes to read
        :type count: int
        :return: data at address
        :rtype: bytes
        """
        offset: int = address - self._base
        return self.data[offset : offset + count]

    @override
    def get_memtype(self, address: int) -> MemTypeFlag:
        """Get memory type for address.

        :param address: address
        :type address: int
        :return: memory type
        :rtype: MemTypeFlag
        """
        _ = address
        return MemTypeFlag.INIT

    @override
    def header_lines(self, *, debug: bool = False) -> list[str]:
        """Get header lines.

        :param debug: include debug info
        :type debug: bool, optional
        :return: list of header lines
        :rtype: list[str]
        """
        out: list[str] = []
        if self.name:
            out.append(f"; {self.name}")
        out.append(emit("ABSORG", f":{self._base:04X}"))
        return out

    @override
    def footer_lines(self, *, debug: bool = False) -> list[str]:
        """Get footer lines.

        :param debug: include debug info
        :type debug: bool, optional
        :return list of footer lines
        :rtype: list[str]
        """
        return [emit("END")]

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
        return []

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
        out: list[str] = []
        if address == self.entry:
            # code entry
            out.append(emit("ENTRY"))
        return out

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
        return []
