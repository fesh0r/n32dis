"""Absolute/plain binary file."""

from collections import defaultdict
from pathlib import Path
from typing import override

from n32dis.dis.base import DisDataError, DisRefABC, MemTypeFlag, ProcessorType, RefType
from n32dis.dis.n32.base import N32DisDataABC
from n32dis.util import emit, merge_regions, offset_label, offset_sign


class ABSError(DisDataError):
    """Exception for abs file format errors."""


class ABSFile(N32DisDataABC):
    """Absolute/plain binary file class."""

    def __init__(
        self,
        base: int,
        entry: int,
        *,
        data: bytes | None = None,
        file_path: Path | str | None = None,
        extra_size: int = 0,
    ) -> None:
        """Initialise ABSFile, providing initial data or file to read from.

        Either data or file_path should be provided, not both.

        :param base: load offset of data
        :type base: int
        :param entry: entry point
        :type entry: int
        :param data: bytes to use as data
        :type data: bytes, optional
        :param file_path: filename to read data from
        :type file_path: Path|str, optional
        :param extra_size: extra trailing bytes
        :type extra_size: int, optional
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
        if base < 0 or base + len(data) >= 0x1_0000_0000:
            msg = f"Invalid base: 0x{base:04X}"
            raise ABSError(msg)
        if entry - base < 0 or entry - base >= len(data):
            msg = f"Invalid entry point: 0x{entry:04X}"
            raise ABSError(msg)
        self.orig_size: int = len(data)
        """Size of provided data."""
        if extra_size > 0:
            data += bytes(extra_size)
        self.data: bytes = data
        """Data bytes."""
        self._base: int = base
        """Base of data."""
        self.entry: int = entry
        """Entry point."""
        self.name: str | None = None
        """File name."""
        if file_path is not None:
            self.name = file_path.name
        self.constants: dict[str, str] = {}
        """Dict of constants in module, keyed by name."""
        self.offset_constants: dict[int, set[int]] = defaultdict(set)
        """Dict of offset constants keyed by address."""
        self._abs_address: dict[int, list[str]] = defaultdict(list)
        """Dict of absolute address constants, keyed by address, used for lookup."""
        self.regions: list[tuple[int, int]] = []
        """List of data regions."""
        self.label_regions: list[tuple[int, int]] = []
        """List of valid label regions."""
        self._add_region(base, len(data))

    @property
    @override
    def processor(self) -> ProcessorType:
        """Get processor type for data.

        :return: processor
        :rtype: ProcessorType
        """
        return ProcessorType.N32

    @override
    def has_data(self) -> bool:
        """Return if this file has data present.

        :return: file has data
        :rtype: bool
        """
        return True

    @override
    def add_data(self, base: int, *, data: bytes | None = None, file_path: Path | str | None = None) -> None:
        """Add a data file to memory.

        Either data or file_path should be provided, not both.

        :param base: load offset of data
        :type base: int
        :param data: bytes to use as data
        :type data: bytes, optional
        :param file_path: filename to read data from
        :type file_path: Path|str, optional
        """
        msg: str = "add_data not supported for ABS files."
        raise NotImplementedError(msg)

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
        r: list[tuple[int, int]] = merge_regions([*self.regions, (address, end)])
        if len(r) > 1:
            msg = "Multiple disassembly regions not supported for ABS files"
            raise DisDataError(msg)
        self.regions = r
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
        self.label_regions = merge_regions(merge_regions([*self.label_regions, (address, end)]))

    @override
    def update_references(self, d: DisRefABC) -> None:
        """Update references.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        address: int = self.entry
        d.add_label(address, name="entry_", auto=True)
        d.add_reference(address, RefType.JSR)
        d.add_entry(address)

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
    def make_abs_constant(self, d: DisRefABC, address: int, *, name: str | None = None) -> str:
        """Make an absolute address constant.

        :param d: disassembler instance
        :type d: DisRefABC
        :param address: constant address
        :type address: int
        :param name: constant name or None to generate name
        :type name: str, optional
        :return: new constant
        :rtype: str
        """
        if name is None:
            name = f"abs_{address:04X}"
        v: str = f":{address:04X}"
        if name in self.constants and self.constants[name] == v:
            return name
        d.add_name(name)
        self.constants[name] = v
        self._abs_address[address].append(name)
        return name

    @override
    def get_abs_constant(self, address: int) -> str | None:
        """Get absolute address constant for given address.

        :param address: address
        :type address: int
        :return: constant for address
        :rtype: str|None
        """
        if address in self._abs_address:
            if len(self._abs_address[address]):
                return self._abs_address[address][0]
        return None

    def _data_offset(self, address: int) -> int:
        """Return offset of address in data.

        :param address: absolute address
        :type address: int
        :return: data offset
        :rtype: int
        """
        msg: str
        offset: int = address - self._base
        if offset < 0 or offset >= len(self.data):
            msg = f"Address outside data: 0x{address:04X}"
            raise IndexError(msg)
        return offset

    @override
    def address_valid(self, address: int) -> bool:
        """Check if address is valid for processor.

        :param address: address to check
        :type address: int
        :return: address is valid
        :rtype: bool
        """
        return 0 <= address < 0x1_0000_0000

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
        offset: int = self._data_offset(address)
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
        offset: int = self._data_offset(address)
        if count <= 0:
            msg = f"Bad count: {count}"
            raise IndexError(msg)
        return self.data[offset : offset + count]

    @override
    def get_memtype(self, address: int) -> MemTypeFlag:
        """Get memory type for address.

        :param address: address
        :type address: int
        :return: memory type
        :rtype: MemTypeFlag
        """
        offset: int = self._data_offset(address)
        if offset >= self.orig_size:
            return MemTypeFlag(0)
        return MemTypeFlag.INIT | MemTypeFlag.CODE

    @override
    def get_ext_address(self, ext_no: int, address: int, d: DisRefABC, offset: int = 0) -> int | None:
        """Get address for given ext_no and offset.

        :param ext_no: ext_no
        :type ext_no: int
        :param address: source address
        :type address: int
        :param d: disassembler reference
        :type d: DisRefABC
        :param offset: ext_no offset
        :type offset: int, optional
        :return: address
        :rtype: int|None
        """
        return None

    @override
    def get_ext_label(self, ext_no: int, address: int, d: DisRefABC) -> str | None:
        """Get label for given ext_no.

        :param ext_no: ext_no
        :type ext_no: int
        :param address: source address
        :type address: int
        :param d: disassembler reference
        :type d: DisRefABC
        :return: label
        :rtype: str|None
        """
        return None

    @override
    def get_sb_address(self, offset: int, address: int, d: DisRefABC) -> int | None:
        """Get address for given SB offset.

        :param offset: SB offset
        :type offset: int
        :param address: source address
        :type address: int
        :param d: disassembler reference
        :type d: DisRefABC
        :return: address
        :rtype: int|None
        """
        return None

    @override
    def get_sb_label(self, address: int, d: DisRefABC) -> str | None:
        """Get label for SB.

        :param address: source address
        :type address: int
        :param d: disassembler reference
        :type d: DisRefABC
        :return: label
        :rtype: str|None
        """
        return None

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
        line = emit("ABSORG", f":{self._base:04X}")
        out.append(d.format_header(line))
        if self.constants:
            out.append(";")
            for k, v in self.constants.items():
                line = self.emit_constant(d, k, v)
                out.append(d.format_header(line))
        out.append(";")
        return out

    @override
    def footer_lines(self, d: DisRefABC) -> list[str]:
        """Get footer lines.

        :param d: disassembler instance
        :type d: DisRefABC
        :return list of footer lines
        :rtype: list[str]
        """
        out: list[str] = []
        line: str
        out.append(";")
        line = emit("END")
        out.append(d.format_header(line))
        return out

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
        out: list[str] = []
        line: str
        if address == self.entry:
            # code entry
            line = emit("ENTRY")
            out.append(d.format_header(line))
        return out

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
            for offset in sorted(self.offset_constants[address]):
                line = self.emit_offset_constant(d, address, offset)
                out.append(d.format_header(line))
        return out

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
        return emit("EQU", value, name)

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
        return emit("EQU", f"{base_label}{offset_sign(offset)}", label)
