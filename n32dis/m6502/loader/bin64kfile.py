"""M6502 plain binary file, with 16 bit address space."""

from typing import override

from n32dis.base import LoaderABC, LoaderError, ProcessorType


class Bin64KError(LoaderError):
    """Exception for bin file format errors."""


class Bin64KFile(LoaderABC):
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
