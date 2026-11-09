"""M6502 plain binary file, with 16 bit address space."""

from typing import TYPE_CHECKING, override

from n32dis.base import DisDataABC, DisDataError, ProcessorType, RefType

if TYPE_CHECKING:
    from n32dis.base import DisRefABC, MemorySpaceABC


class Bin64KError(DisDataError):
    """Exception for bin file format errors."""


class Bin64KFile(DisDataABC):
    """Plain binary file class, with 16 bit address space."""

    def __init__(self) -> None:
        """Initialise Bin64KFile class."""

    @property
    @override
    def processors(self) -> list[ProcessorType]:
        """Get supported processors for data.

        :return: list of processors
        :rtype: list[ProcessorType]
        """
        return [ProcessorType.M6502]

    @property
    @override
    def mem(self) -> MemorySpaceABC | None:
        """Get memory space for data, if used.

        :return: memory space instance
        :rtype: MemorySpaceABC|None
        """
        return None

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
    def header_lines(self, d: DisRefABC) -> list[str]:
        """Get header lines.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: list of header lines
        :rtype: list[str]
        """
        return []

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
        return []
