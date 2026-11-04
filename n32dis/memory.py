"""Memory space classes."""

from abc import ABC
from pathlib import Path
from typing import override

from n32dis.base import DisError, MemorySpaceABC, MemTypeFlag


class MemError(DisError):
    """Exception for memory space errors."""


class MemorySpaceBase(MemorySpaceABC, ABC):
    """Base memory space class."""

    def __init__(self, address_bits: int) -> None:
        """Initialise MemorySpaceBase.

        :param address_bits: size of address space in bits
        :type address_bits: int
        """
        self._address_bits: int = address_bits
        """Size of address space in bits."""
        self._address_space: int = 1 << address_bits
        """Size of address space."""
        self._address_mask: int = (1 << address_bits) - 1
        """Bit mask of address space."""
        self._read_only: bool = False
        """Memory space is read-only."""
        self._regions: list[tuple[int, int]] = []
        """List of data regions."""
        self._label_regions: list[tuple[int, int]] = []
        """List of valid label regions."""

    @property
    @override
    def address_bits(self) -> int:
        """Get size of address space in bits.

        :return: address space bits
        :rtype: int
        """
        return self._address_bits

    @property
    @override
    def address_space(self) -> int:
        """Get full address space for memory space.

        :return: address space
        :rtype: int
        """
        return self._address_space

    @override
    def set_read_only(self) -> None:
        """Set read-only flag for memory space, disallowing further add_data calls."""
        self._read_only = True

    @override
    def mask_address(self, address: int) -> int:
        """Mask address to address space size.

        :param address: address
        :type address: int
        :return: masked address
        :rtype: int
        """
        return address & self._address_mask

    @override
    def address_valid(self, address: int, *, force: bool = False) -> bool:
        """Check if address is valid for memory space.

        :param address: address to check
        :type address: int
        :param force: ignore address space limit
        :type force: bool, optional
        :return: address is valid
        :rtype: bool
        """
        if force:
            return address >= 0
        return 0 <= address < self._address_space

    @override
    def data_valid(self, address: int) -> bool:
        """Check if address is valid for data.

        :param address: address
        :type address: int
        :return: address is valid
        :rtype: bool
        """
        return any(start <= address < end for start, end in self._regions)

    @override
    def label_valid(self, address: int) -> bool:
        """Check if address is valid for label.

        :param address: address to check
        :type address: int
        :return: address is valid
        :rtype: bool
        """
        return any(start <= address < end for start, end in self._label_regions)

    @override
    def check_address_valid(self, address: int, *, force: bool = False) -> None:
        """Throw MemError if address is invalid.

        :param address: start address
        :type address: int
        :param force: ignore address space limit
        :type force: bool, optional
        """
        msg: str
        if not self.address_valid(address, force=force):
            msg = f"Address invalid: 0x{address:04X}"
            raise MemError(msg)

    @override
    def check_data_valid(self, address: int) -> None:
        """Throw MemError if address is invalid for data.

        :param address: start address
        :type address: int
        """
        msg: str
        if not self.data_valid(address):
            msg = f"Address outside data: 0x{address:04X}"
            raise MemError(msg)

    @override
    def check_range_valid(self, address: int, count: int, *, force: bool = False) -> int:
        """Throw MemError if address range is invalid.

        :param address: start address
        :type address: int
        :param count: length of range
        :type count: int
        :param force: ignore address space limit
        :type force: bool, optional
        :return: end address of range
        :rtype: int
        """
        msg: str
        if count <= 0:
            msg = f"Bad count: {count}"
            raise IndexError(msg)
        end: int = address + count
        if not self.address_valid(address, force=force) or not self.address_valid(end - 1, force=force):
            msg = f"Address range invalid: 0x{address:04X}:0x{end - 1:04X}"
            raise MemError(msg)
        return end

    @override
    def check_data_range_valid(self, address: int, count: int) -> int:
        """Throw MemError if address range is invalid for data.

        :param address: start address
        :type address: int
        :param count: length of range
        :type count:
        :return: end address of range
        :rtype: int
        """
        msg: str
        if count <= 0:
            msg = f"Bad count: {count}"
            raise IndexError(msg)
        end: int = address + count
        if any(not self.data_valid(a) for a in range(address, end)):
            msg = f"Address range outside data: 0x{address:04X}:0x{end - 1:04X}"
            raise MemError(msg)
        return end

    @override
    def get_regions(self) -> list[tuple[int, int]]:
        """Get copy of non-overlapping list of regions to disassemble.

        :return: list of regions
        :rtype: list[tuple[int,int]]
        """
        return list(self._regions)

    def _add_region(self, address: int, count: int) -> None:
        """Add disassembly region.

        :param address: start address
        :type address: int
        :param count: length of region
        :type count: int
        """
        msg: str
        if self._read_only:
            msg = "Memory is read-only"
            raise MemError(msg)
        end: int = self.check_range_valid(address, count)
        self._regions = _merge_regions([*self._regions, (address, end)])
        self.add_label_region(address, count)

    @override
    def add_label_region(self, address: int, count: int, *, force: bool = False) -> None:
        """Add valid label region.

        :param address: start address
        :type address: int
        :param count: length of region
        :type count: int
        :param force: ignore address space limit
        :type force: bool, optional
        """
        end: int = self.check_range_valid(address, count, force=force)
        self._label_regions = _merge_regions([*self._label_regions, (address, end)])


class MemorySpaceFull(MemorySpaceBase):
    """Full memory space class."""

    def __init__(self, address_bits: int) -> None:
        """Initialise MemorySpaceFull.

        :param address_bits: size of address space in bits
        :type address_bits: int
        """
        super().__init__(address_bits)
        self._data: bytearray = bytearray(self._address_space)
        """Entire memory data."""
        self._data_type: bytearray = bytearray(self._address_space)
        """bytearray of memory data type."""

    @override
    def add_data(
        self,
        address: int,
        *,
        data: bytes | None = None,
        file_path: Path | str | None = None,
        has_code: bool = True,
        data_type: bytes | None = None,
    ) -> tuple[int, int]:
        """Add a data file to memory.

        Either data or file_path should be provided, not both.

        :param address: load offset of data
        :type address: int
        :param data: bytes to use as data
        :type data: bytes, optional
        :param file_path: filename to read data from
        :type file_path: Path|str, optional
        :param has_code: data file contains code
        :type has_code: bool, optional
        :param data_type: bytes array of memory type
        :type data_type: bytes, optional
        :return: tuple of address range loaded
        :rtype: tuple[int,int]
        """
        msg: str
        if self._read_only:
            msg = "Memory is read-only"
            raise MemError(msg)
        data = _load_file(data=data, file_path=file_path)
        count: int = len(data)
        end: int = self.check_range_valid(address, count)
        self._data[address:end] = data
        if data_type is not None:
            if len(data_type) != len(data):
                msg = "data_type length does not match data length"
                raise ValueError(msg)
            self._data_type[address:end] = data_type
        else:
            data_type_flag: MemTypeFlag = MemTypeFlag(0)
            if has_code:
                data_type_flag = MemTypeFlag.CODE
            a: int
            for a in range(address, end):
                self._data_type[a] |= MemTypeFlag.INIT | data_type_flag
        self._add_region(address, count)
        return address, end

    @override
    def add_uninit_data(self, address: int, count: int) -> tuple[int, int]:
        """Add uninit data range to memory.

        Will zero existing data in range, and set to UNINIT.

        :param address: load offset of data
        :type address: int
        :param count: size of uninit data
        :return: tuple of address range loaded
        :rtype: tuple[int,int]
        """
        msg: str
        if self._read_only:
            msg = "Memory is read-only"
            raise MemError(msg)
        end: int = self.check_range_valid(address, count)
        self._data[address:end] = bytes(count)
        self._data_type[address:end] = bytes(count)
        self._add_region(address, count)
        return address, end

    @override
    def get_byte(self, address: int) -> int:
        """Get single byte of data.

        :param address: address to read
        :type address: int
        :return: data at address
        :rtype: int
        """
        self.check_data_valid(address)
        return self._data[address]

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
        end: int = self.check_data_range_valid(address, count)
        return bytes(self._data[address:end])

    @override
    def get_memtype(self, address: int) -> MemTypeFlag:
        """Get memory type for address.

        :param address: address
        :type address: int
        :return: memory type
        :rtype: MemTypeFlag
        """
        self.check_data_valid(address)
        return MemTypeFlag(self._data_type[address])


class MemorySpaceSparse(MemorySpaceBase):
    """Sparse memory space class."""

    def __init__(self, address_bits: int) -> None:
        """Initialise MemorySpaceSparse class.

        :param address_bits: size of address space in bits
        :type address_bits: int
        """
        super().__init__(address_bits)
        self._data: dict[int, int] = {}
        """Loaded data."""
        self._data_type: dict[int, int] = {}
        """Memory data type."""

    @override
    def add_data(
        self,
        address: int,
        *,
        data: bytes | None = None,
        file_path: Path | str | None = None,
        has_code: bool = True,
        data_type: bytes | None = None,
    ) -> tuple[int, int]:
        """Add a data file to memory.

        Either data or file_path should be provided, not both.

        :param address: load offset of data
        :type address: int
        :param data: bytes to use as data
        :type data: bytes, optional
        :param file_path: filename to read data from
        :type file_path: Path|str, optional
        :param has_code: data file contains code
        :type has_code: bool, optional
        :param data_type: bytes array of memory type
        :type data_type: bytes, optional
        :return: tuple of address range loaded
        :rtype: tuple[int,int]
        """
        msg: str
        if self._read_only:
            msg = "Memory is read-only"
            raise MemError(msg)
        data = _load_file(data=data, file_path=file_path)
        count: int = len(data)
        end: int = self.check_range_valid(address, count)
        self._data.update(enumerate(data, start=address))
        if data_type is not None:
            if len(data_type) != count:
                msg = "data_type length does not match data length"
                raise ValueError(msg)
            self._data_type.update(enumerate(data_type, start=address))
        else:
            data_type_flag: MemTypeFlag = MemTypeFlag.INIT
            if has_code:
                data_type_flag |= MemTypeFlag.CODE
            self._data_type.update((a, data_type_flag) for a in range(address, end))
        self._add_region(address, count)
        return address, end

    @override
    def add_uninit_data(self, address: int, count: int) -> tuple[int, int]:
        """Add uninit data range to memory.

        Will zero existing data in range, and set to UNINIT.

        :param address: load offset of data
        :type address: int
        :param count: size of uninit data
        :return: tuple of address range loaded
        :rtype: tuple[int,int]
        """
        msg: str
        if self._read_only:
            msg = "Memory is read-only."
            raise MemError(msg)
        end: int = self.check_range_valid(address, count)
        self._data.update(enumerate(bytes(count), start=address))
        self._data_type.update(enumerate(bytes(count), start=address))
        self._add_region(address, count)
        return address, end

    @override
    def get_byte(self, address: int) -> int:
        """Get single byte of data.

        :param address: address to read
        :type address: int
        :return: data at address
        :rtype: int
        """
        self.check_data_valid(address)
        return self._data[address]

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
        end: int = self.check_data_range_valid(address, count)
        return bytes(self._data[a] for a in range(address, end))

    @override
    def get_memtype(self, address: int) -> MemTypeFlag:
        """Get memory type for address.

        :param address: address
        :type address: int
        :return: memory type
        :rtype: MemTypeFlag
        """
        self.check_data_valid(address)
        return MemTypeFlag(self._data_type[address])


def _load_file(*, data: bytes | None = None, file_path: Path | str | None = None) -> bytes:
    """Load bytes from argument or file.

    :param data: bytes to use as data
    :type data: bytes, optional
    :param file_path: filename to read data from
    :type file_path: Path|str, optional
    :return: file bytes
    :rtype: bytes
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
        with file_path.open("rb") as file_handle:
            data = file_handle.read()
    assert data is not None
    if not data:
        msg = "Data empty"
        raise ValueError(msg)
    return data


def _merge_regions(regions: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Sort and merge list of regions.

    Each region is a tuple consisting of an inclusive start address, and exclusive end address.

    :param regions: list of regions
    :type regions: list[tuple[int, int]]
    :return: sorted and merged list of regions
    :rtype: list[tuple[int, int]]
    """
    m: list[tuple[int, int]] = []
    start: int
    end: int
    for start, end in sorted(regions):
        if m and start <= m[-1][1] + 1:
            m[-1] = (m[-1][0], max(m[-1][1], end))
        else:
            m.append((start, end))
    return m
