"""Plain binary file, with 16 bit address space."""

from collections import defaultdict
from pathlib import Path
from typing import override

from n32dis.dis.base import DisDataABC, DisDataError, DisRefABC, MemTypeFlag, ProcessorType, RefType
from n32dis.util import emit, merge_regions, offset_label, offset_sign


class Bin64KError(DisDataError):
    """Exception for bin file format errors."""


class Bin64KFile(DisDataABC):
    """Plain binary file class, with 16 bit address space."""

    def __init__(
        self,
        base: int | None,
        *,
        data: bytes | None = None,
        file_path: Path | str | None = None,
        name: str | None = None,
    ) -> None:
        """Initialise Bin64KFile, optionally providing initial data or file to read from.

        Either data or file_path should be provided, not both.

        :param base: load offset of data
        :type base: int, optional
        :param data: bytes to use as data
        :type data: bytes, optional
        :param file_path: filename to read data from
        :type file_path: Path|str, optional
        :param name: binary name
        :type name: str, optional
        """
        self.data: bytearray = bytearray(0x1_0000)
        """Entire memory data."""
        self.data_type: bytearray = bytearray(0x1_0000)
        """List of type of data."""
        self.name: str | None = None
        """File name."""
        self._has_data: bool = False
        """Does this file have data?"""
        self.constants: dict[str, str] = {}
        """Dict of constants in module, keyed by name."""
        self.offset_constants: dict[int, set[int]] = defaultdict(set)
        """Dict of offset constants keyed by address."""
        self.regions: list[tuple[int, int]] = []
        """List of data regions."""
        self.label_regions: list[tuple[int, int]] = []
        """List of valid label regions."""
        self.add_label_region(0, 0x1_0000)
        if base is not None and (data is not None or file_path is not None):
            self.add_data(base, data=data, file_path=file_path, name=name)

    @property
    @override
    def processors(self) -> list[ProcessorType]:
        """Get supported processors for data.

        :return: list of processors
        :rtype: list[ProcessorType]
        """
        return [ProcessorType.M6502]

    @override
    def has_data(self) -> bool:
        """Return if this file has data present.

        :return: file has data
        :rtype: bool
        """
        return self._has_data

    @override
    def add_data(
        self, base: int, *, data: bytes | None = None, file_path: Path | str | None = None, name: str | None = None
    ) -> None:
        """Add a data file to memory.

        Either data or file_path should be provided, not both.

        :param base: load offset of data
        :type base: int
        :param data: bytes to use as data
        :type data: bytes, optional
        :param file_path: filename to read data from
        :type file_path: Path|str, optional
        :param name: binary name
        :type name: str, optional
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
        if not data:
            msg = "Data empty"
            raise ValueError(msg)
        end: int = base + len(data)
        if base < 0 or end >= 0x1_0000:
            msg = f"Invalid base: 0x{base:04X}"
            raise Bin64KError(msg)
        self.data[base:end] = data
        address: int
        for address in range(base, end):
            self.data_type[address] |= MemTypeFlag.INIT | MemTypeFlag.CODE
        self._add_region(base, len(data))
        if self.name is None:
            if name is not None:
                self.name = name
            elif file_path is not None:
                self.name = file_path.name
        self._has_data = True

    @override
    def get_regions(self) -> list[tuple[int, int]]:
        """Get non-overlapping list of regions to disassemble.

        :return: list of regions
        :rtype: list[tuple[int,int]]
        """
        return self.regions

    def _add_region(self, address: int, count: int) -> None:
        """Add disassembly region.

        :param address: start address
        :type address: int
        :param count: length of region
        :type count: int
        """
        msg: str
        if count <= 0:
            msg = f"Bad count: {count}"
            raise IndexError(msg)
        if not self.address_valid(address):
            msg = f"Address invalid: 0x{address:04X}"
            raise IndexError(msg)
        end: int = address + count
        if not self.address_valid(end - 1):
            msg = f"Address invalid: 0x{end - 1:04X}"
            raise IndexError(msg)
        self.regions = merge_regions(merge_regions([*self.regions, (address, end)]))
        self.add_label_region(address, count)

    @override
    def add_label_region(self, address: int, count: int) -> None:
        """Add valid label region.

        :param address: start address
        :type address: int
        :param count: length of region
        :type count: int
        """
        msg: str
        if count <= 0:
            msg = f"Bad count: {count}"
            raise IndexError(msg)
        if not self.address_valid(address):
            msg = f"Address invalid: 0x{address:04X}"
            raise IndexError(msg)
        end: int = address + count
        if not self.address_valid(end - 1):
            msg = f"Address invalid: 0x{end - 1:04X}"
            raise IndexError(msg)
        self.label_regions = merge_regions([*self.label_regions, (address, end)])

    @override
    def update_references(self, d: DisRefABC) -> None:
        """Update references.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        return

    @override
    def generate_label(self, address: int, ref_type: RefType) -> str:
        """Generate name for label.

        :param address: address for label
        :type address: int
        :param ref_type: type of label
        :type ref_type: RefType
        :return: label name
        :rtype: str
        """
        msg: str
        match ref_type:
            case RefType.JSR:
                return f"s_{address:04X}"
            case RefType.JUMP:
                return f"j_{address:04X}"
            case RefType.DATA:
                if address < 0x100:
                    return f"z_{address:02X}"
                return f"l_{address:04X}"
            case _:
                msg = f"Unhandled RefType: {ref_type}"
                raise DisDataError(msg)

    @override
    def make_constant(self, d: DisRefABC, value: int, *, name: str | None = None) -> str:
        """Make a constant with given value.

        :param d: disassembler instance
        :type d: DisRefABC
        :param value: constant value
        :type value: int
        :param name: constant name or None to generate name
        :type name: str, optional
        :return: new constant
        :rtype: str
        """
        if name is None:
            name = f"const{offset_label(value, include_zero=True)}"
        v: str = str(value)
        if name in self.constants and self.constants[name] == v:
            return name
        d.add_name(name)
        self.constants[name] = v
        return name

    @override
    def make_offset_constant(self, address: int, offset: int) -> None:
        """Make an offset constant for given address.

        :param address: base address
        :type address: int
        :param offset: offset
        :type offset: int
        """
        msg: str
        if not self.data_address_valid(address):
            msg = f"Address outside data: 0x{address:04X}"
            raise IndexError(msg)
        target: int = address + offset
        if not self.data_address_valid(target):
            msg = f"Address outside data: 0x{target:04X}"
            raise IndexError(msg)
        self.offset_constants[address].add(offset)

    @override
    def address_valid(self, address: int) -> bool:
        """Check if address is valid for processor.

        :param address: address to check
        :type address: int
        :return: address is valid
        :rtype: bool
        """
        return 0 <= address < 0x1_0000

    @override
    def data_address_valid(self, address: int) -> bool:
        """Check if address is valid for data.

        :param address: address
        :type address: int
        :return: address is valid
        :rtype: bool
        """
        return any(start <= address < end for start, end in self.regions)

    @override
    def label_address_valid(self, address: int) -> bool:
        """Check if address is valid for label.

        :param address: address to check
        :type address: int
        :return: address is valid
        :rtype: bool
        """
        return any(start <= address < end for start, end in self.label_regions)

    @override
    def get_byte(self, address: int) -> int:
        """Get single byte of data.

        :param address: address to read
        :type address: int
        :return: data at address
        :rtype: int
        """
        if not self.data_address_valid(address):
            msg = f"Address outside data: 0x{address:04X}"
            raise IndexError(msg)
        return self.data[address]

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
        if not self.data_address_valid(address):
            msg = f"Address outside data: 0x{address:04X}"
            raise IndexError(msg)
        if count <= 0:
            msg = f"Bad count: {count}"
            raise IndexError(msg)
        return bytes(self.data[address : address + count])

    @override
    def get_memtype(self, address: int) -> MemTypeFlag:
        """Get memory type for address.

        :param address: address
        :type address: int
        :return: memory type
        :rtype: MemTypeFlag
        """
        msg: str
        if not self.address_valid(address):
            msg = f"Address invalid: 0x{address:04X}"
            raise IndexError(msg)
        return MemTypeFlag(self.data_type[address])

    @override
    def header_lines(self, d: DisRefABC) -> list[str]:
        """Get header lines.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: list of header lines
        :rtype: list[str]
        """
        out: list[str] = []
        line: str
        if self.name:
            out.append(f"; {self.name}")
        if self.constants:
            out.append(";")
            k: str
            v: str
            for k, v in self.constants.items():
                line = self.emit_constant(d, k, v)
                out.append(d.format_header(line))
        out.append(";")
        # line = emit("ORG", f"&{self._base:04X}")
        # out.append(d.format_header(line))
        # out.append(";")
        return out

    @override
    def footer_lines(self, d: DisRefABC) -> list[str]:
        """Get footer lines.

        :param d: disassembler instance
        :type d: DisRefABC
        :return list of footer lines
        :rtype: list[str]
        """
        return []

    @override
    def pre_lines(self, address: int, d: DisRefABC) -> list[str]:
        """Get before label lines for given address.

        :param address: address
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: list of before label lines
        :rtype: list[str]
        """
        return []

    @override
    def mid_lines(self, address: int, d: DisRefABC) -> list[str]:
        """Get after label lines for given address.

        :param address: address
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: list of after label lines
        :rtype: list[str]
        """
        return []

    @override
    def post_lines(self, address: int, d: DisRefABC) -> list[str]:
        """Get postfix lines for given address.

        :param address: address
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: list of postfix lines
        :rtype: list[str]
        """
        out: list[str] = []
        line: str
        if address in self.offset_constants:
            offset: int
            for offset in sorted(self.offset_constants[address]):
                line = self.emit_offset_constant(d, address, offset)
                out.append(d.format_header(line))
        return out

    @override
    def emit_constant(self, d: DisRefABC, name: str, value: str) -> str:
        """Emit constant.

        :param d: disassembler instance
        :type d: DisRefABC
        :param name: constant name
        :type name: str
        :param value: constant value
        :type value: str
        :return: constant string
        :rtype: str
        """
        _ = d
        return emit("=", value, name)

    @override
    def emit_offset_constant(self, d: DisRefABC, address: int, offset: int) -> str:
        """Emit offset constant.

        :param d: disassembler instance
        :type d: DisRefABC
        :param address: base address
        :type address: int
        :param offset: constant offset
        :type offset: int
        :return: constant string
        :rtype: str
        """
        base_label: str | None = d.get_label(address)
        label: str | None = d.get_label(address + offset)
        assert base_label is not None
        assert label is not None
        return emit("=", f"{base_label}{offset_sign(offset)}", label)

    @override
    def emit_label_constant(self, d: DisRefABC, name: str, address: int) -> str:
        """Emit constant.

        :param d: disassembler instance
        :type d: DisRefABC
        :param name: constant name
        :type name: str
        :param address: constant value
        :type address: int
        :return: constant string
        :rtype: str
        """
        _ = d
        value: str
        if address < 0x100:
            value = f"&{address:02X}"
        else:
            value = f"&{address:04X}"
        return emit("=", value, name)
