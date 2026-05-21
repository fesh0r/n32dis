"""Absolute/plain binary file."""

from collections import defaultdict
from pathlib import Path
from typing import override

from n32dis.dis.dis import DisDataError, MemTypeFlag, ProcessorType, RelocABC
from n32dis.dis.dis_n32 import N32DisDataABC
from n32dis.util import emit

from .aof.util import offset_label, offset_sign


class ABSError(DisDataError):
    """Exception for abs file format errors."""


class ABSFile(N32DisDataABC):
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
        """Data bytes."""
        self._base: int = base
        """Base of data."""
        self.entry: int = entry
        """Entry point."""
        self.name: str | None = None
        """File name."""
        if file_path is not None:
            self.name = file_path.name
        self.labels: dict[int, list[str]] = defaultdict(list)
        """Dict of lists of labels in area, keyed by offset."""
        self.constants: dict[str, str] = {}
        """Dict of constants in module, keyed by name."""
        self._label_address: dict[str, int] = {}
        """Dict of label addresses keyed by name, used for exact duplicate check and label lookup."""
        self._all_names: set[str] = set()
        """Set of all names in use, used for duplicate detection."""
        _ = self.make_label(entry, name="entry_", code_label=True)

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

    def name_exists(self, name: str) -> bool:
        """Check if name exists in module.

        :param name: name to check
        :type name: str
        :return: does name already exist
        :rtype: bool
        """
        return name in self._all_names

    def add_name(self, name: str, *, force: bool = False) -> None:
        """Add name to use list.

        :param name: name to add
        :type name: str
        :param force: allow already exists
        :type force: bool, optional
        """
        msg: str
        if name in self._all_names:
            if force:
                return
            msg = f"Duplicate name: {name!r}"
            raise ABSError(msg)
        self._all_names.add(name)

    @override
    def has_label(self, address: int) -> bool:
        """Check if label exists for address.

        :param address: label address
        :type address: int
        :return: label exists
        :rtype: bool
        """
        if not self.address_valid(address):
            return False
        return address in self.labels

    @override
    def get_label(self, address: int) -> str | None:
        """Get first label for address.

        :param address: label address
        :type address: int
        :return: first label at address
        :rtype: str|None
        """
        if not self.address_valid(address):
            return None
        if address in self.labels:
            return self.labels[address][0]
        return None

    @override
    def get_all_labels(self, address: int) -> list[str]:
        """Get all labels for address.

        :param address: label address
        :type address: int
        :return: list of labels at address
        :rtype: list[str]
        """
        if not self.address_valid(address):
            return []
        return self.labels.get(address, [])

    @override
    def make_label(self, address: int, *, name: str | None = None, code_label: bool = False) -> str:
        """Get or create label for address.

        :param address: label address
        :type address: int
        :param name: label name or None to generate name
        :type name: str, optional
        :param code_label: is this a code label
        :type code_label: bool, optional
        :return: new label
        :rtype: str
        """
        msg: str
        if not self.address_valid(address):
            msg = f"Invalid label address: {address:04X}"
            raise IndexError(msg)
        if name is None:
            if address in self.labels:
                return self.labels[address][0]
            name = self.label_name(address, code_label=code_label)
        if name == "":
            msg = "Empty name for label"
            raise ABSError(msg)
        old_address: int | None = self._label_address.get(name)
        if old_address is not None and old_address != address:
            msg = f"Duplicate label name: {name!r}"
            raise ABSError(msg)
        if name not in self.labels[address]:
            self._label_address[name] = address
            self.add_name(name)
            self.labels[address].append(name)
        return name

    @override
    def get_label_address(self, label: int | str, *, name: str | None = None) -> int:
        """Get address for label or address.

        If no label exists for address and name is provided will create one.

        :param label: address or label
        :type label: int|str
        :param name: new label name
        :type name: str, optional
        :return: address
        :rtype: int
        """
        msg: str
        address: int
        if isinstance(label, str):
            if label not in self._label_address:
                msg = f"Invalid label: {label!r}"
                raise ABSError(msg)
            address = self._label_address[label]
        else:
            address = label
        if name is not None:
            _ = self.make_label(address, name=name)
        return address

    def label_name(self, address: int, *, code_label: bool = False) -> str:
        """Generate label name for address.

        :param address: label address
        :type address: int
        :param code_label: is this a code label
        :type code_label: bool, optional
        :return: label name
        :rtype: str
        """
        if code_label:
            return f"j_{address:04X}"
        return f"l_{address:04X}"

    @override
    def make_constant(self, value: int, *, name: str | None = None, force: bool = False) -> str:
        """Make a constant with given value.

        :param value: constant value
        :type value: int
        :param name: constant name or None to generate name
        :type name: str, optional
        :param force: force creation of constant
        :type force: bool, optional
        :return: new constant
        :rtype: str
        """
        if name is None:
            name = f"const{offset_label(value, include_zero=True)}"
        if name not in self.constants:
            self.add_name(name, force=force)
            self.constants[name] = str(value)
        return name

    @override
    def make_offset(self, base: str, offset: int, *, name: str | None = None, force: bool = False) -> str:
        """Make a offset constant with given value.

        :param base: constant base
        :type base: str
        :param offset: constant offset
        :type offset: int
        :param name: constant name or None to generate name
        :type name: str, optional
        :param force: force creation of constant
        :type force: bool, optional
        :return: new constant
        :rtype: str
        """
        _ = self.get_label_address(base)
        if name is None:
            name = f"off_{base}{offset_label(offset, include_zero=True)}"
        if name not in self.constants:
            self.add_name(name, force=force)
            self.constants[name] = f"{base}{offset_sign(offset)}"
        return name

    @override
    def get_entry_points(self) -> list[int]:
        """Get list of entry points.

        :return: list of entry points
        :rtype: list[int]
        """
        return [self.entry]

    @override
    def get_relocs(self) -> dict[int, RelocABC]:
        """Get relocs.

        :return: dict of relocs
        :rtype: dict[int, RelocABC]
        """
        return {}

    @override
    def data_offset(self, address: int) -> int:
        """Return offset of address in data.

        :param address: absolute address
        :type address: int
        :return: data offset
        :rtype: int
        """
        msg: str
        offset: int = address - self.base
        if offset < 0 or offset >= len(self.data):
            msg = f"Address outside data: {address}"
            raise IndexError(msg)
        return offset

    @override
    def address_valid(self, address: int) -> bool:
        """Check if address is valid.

        :param address: address
        :type address: int
        :return: address is valid
        :rtype: bool
        """
        try:
            _ = self.data_offset(address)
        except IndexError:
            return False
        return True

    @override
    def get_byte(self, address: int) -> int:
        """Get single byte of data.

        :param address: address to read
        :type address: int
        :return: data at address
        :rtype: int
        """
        offset: int = self.data_offset(address)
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
        offset: int = self.data_offset(address)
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
        _ = self.data_offset(address)
        return MemTypeFlag.INIT | MemTypeFlag.CODE

    @override
    def get_ext_address(self, ext_no: int, offset: int) -> int | None:
        """Get address for given ext_no and offset.

        :param ext_no: ext_no
        :type ext_no: int
        :param offset: ext_no offset
        :type offset: int
        :return: address
        :rtype: int|None
        """
        return None

    @override
    def get_ext_label(self, ext_no: int) -> str | None:
        """Get label for given ext_no.

        :param ext_no: ext_no
        :type ext_no: int
        :return: label
        :rtype: str|None
        """
        return None

    @override
    def get_sb_address(self, offset: int) -> int | None:
        """Get address for given SB offset.

        :param offset: SB offset
        :type offset: int
        :return: address
        :rtype: int|None
        """
        _ = offset
        return None

    @override
    def get_sb_label(self) -> str | None:
        """Get label for SB.

        :return: label
        :rtype: str|None
        """
        return None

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
        out.append(emit("ABSORG", f":{self.base:04X}"))
        if self.constants:
            out.append(";")
            for k, v in self.constants.items():
                out.append(emit("EQU", v, k))
        out.append(";")
        return out

    @override
    def footer_lines(self, *, debug: bool = False) -> list[str]:
        """Get footer lines.

        :param debug: include debug info
        :type debug: bool, optional
        :return list of footer lines
        :rtype: list[str]
        """
        return [
            ";",
            emit("END"),
        ]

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
