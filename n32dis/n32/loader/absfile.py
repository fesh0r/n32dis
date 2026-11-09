"""N32 absolute/plain binary file."""

from typing import TYPE_CHECKING, override

from n32dis.base import DisDataError, ProcessorType, RefType
from n32dis.memory import MemorySpaceSparse
from n32dis.n32.base import N32DisDataABC
from n32dis.n32.cpu import ADDRESS_BITS
from n32dis.util import emit

if TYPE_CHECKING:
    from pathlib import Path

    from n32dis.base import DisRefABC, MemorySpaceABC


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
        self._mem: MemorySpaceABC = MemorySpaceSparse(ADDRESS_BITS)
        end: int
        _, end = self._mem.add_data(address=base, data=data, file_path=file_path)
        if not self._mem.data_valid(entry):
            msg = f"Invalid entry point: 0x{entry:04X}"
            raise ABSError(msg)
        if extra_size > 0:
            _, end = self._mem.add_uninit_data(end, extra_size)
        self._mem.set_read_only()
        self._base: int = base
        """Base of data."""
        self.entry: int = entry
        """Entry point."""

    @property
    @override
    def processors(self) -> list[ProcessorType]:
        """Get supported processors for data.

        :return: list of processors
        :rtype: list[ProcessorType]
        """
        return [ProcessorType.N32]

    @property
    @override
    def mem(self) -> MemorySpaceABC | None:
        """Get memory space for data, if used.

        :return: memory space instance
        :rtype: MemorySpaceABC|None
        """
        return self._mem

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
    def header_lines(self, d: DisRefABC) -> list[str]:
        """Get header lines.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: list of header lines
        :rtype: list[str]
        """
        out: list[str] = []
        line: str
        line = emit("ABSORG", f":{self._base:04X}")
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
        return []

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
