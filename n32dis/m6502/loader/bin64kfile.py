"""M6502 plain binary file, with 16 bit address space."""

from typing import TYPE_CHECKING, override

from n32dis.base import DisDataABC, DisDataError, ProcessorType, RefType

if TYPE_CHECKING:
    pass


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
