"""Module symbol classes."""

from typing import TYPE_CHECKING, override

from n32dis.base import RefType
from n32dis.constant import Constant
from n32dis.util import cn, emit

if TYPE_CHECKING:
    from n32dis.base import ConstantABC, DisRefABC
    from n32dis.formats.n32.aof.area import Area, CodeArea


class BaseSymbol:
    """Base class of symbol."""

    def __init__(self, offset: int, name: str, *, type_info: bytes | None = None) -> None:
        """Initialise new :class:`BaseSymbol`.

        :param offset: symbol offset/value
        :type offset: int
        :param name: symbol name
        :type name: str
        :param type_info: type description
        :type type_info: bytes, optional
        """
        self.offset: int = offset
        """Symbol offset."""
        self.name: str = name
        """Symbol name."""
        self.type_info: bytes | None = type_info
        """Type description."""
        self.constant: ConstantABC | None = None
        """Symbol required constant."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(offset={self.offset},name={self.name!r},type_info={self.type_info!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} name:{self.name!r} offset:{self.offset}"

    def get_address(self) -> int | None:
        """Get address for symbol.

        :return: symbol address
        :rtype: int|None
        """
        return None

    def emit(self, d: DisRefABC) -> str:
        """Emit string for symbol.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: symbol line
        :rtype: str
        """
        line: str = emit("EXPORT", self.name)
        return d.format_header(line, self)

    def update_references(self, d: DisRefABC) -> None:
        """Update references for symbol.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        _ = d


class AbsoluteSymbol(BaseSymbol):
    """Class implementing :class:`AbsoluteSymbol`."""

    def __init__(self, offset: int, name: str, *, type_info: bytes | None = None) -> None:
        """Initialise new :class:`AbsoluteSymbol`.

        :param offset: symbol offset/value
        :type offset: int
        :param name: symbol name
        :type name: str
        :param type_info: type description
        :type type_info: bytes, optional
        """
        super().__init__(offset, name, type_info=type_info)
        self.constant: ConstantABC | None = Constant(offset, label=name)
        """Symbol required constant."""


class DataSymbol(BaseSymbol):
    """Class implementing :class:`DataSymbol`."""

    def __init__(self, offset: int, name: str, *, area: Area, type_info: bytes | None = None) -> None:
        """Initialise new :class:`DataSymbol`.

        :param offset: symbol offset/value
        :type offset: int
        :param name: symbol name
        :type name: str
        :param area: symbol area
        :type area: Area
        :param type_info: type description
        :type type_info: bytes, optional
        """
        super().__init__(offset, name, type_info=type_info)
        self.area: Area = area
        """Symbol :class:`Area`."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(offset={self.offset},name={self.name!r},area={self.area!r},type_info={self.type_info!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} name:{self.name!r} offset:{self.offset} area:{self.area.label!r}"

    @override
    def get_address(self) -> int | None:
        """Get address for symbol.

        :return: symbol address
        :rtype: int|None
        """
        try:
            return self.area.address(self.offset)
        except IndexError:
            return None

    @override
    def update_references(self, d: DisRefABC) -> None:
        """Update references for symbol.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        super().update_references(d)
        address: int | None = self.get_address()
        if address is not None:
            d.add_label(address, self.name)
            d.add_reference(address, RefType.DATA)


class CodeSymbol(BaseSymbol):
    """Class implementing :class:`CodeSymbol`."""

    def __init__(
        self, offset: int, name: str, *, area: CodeArea, type_info: bytes | None = None, skip_entry: bool = False
    ) -> None:
        """Initialise new :class:`CodeSymbol`.

        :param offset: symbol offset/value
        :type offset: int
        :param name: symbol name
        :type name: str
        :param area: symbol area
        :type area: CodeArea
        :param type_info: type description
        :type type_info: bytes, optional
        :param skip_entry: skip entry point for symbol
        :type skip_entry: bool, optional
        """
        super().__init__(offset, name, type_info=type_info)
        self.area: CodeArea = area
        """Symbol :class:`CodeArea`."""
        self.skip_entry: bool = skip_entry

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(offset={self.offset},name={self.name!r},area={self.area!r},type_info={self.type_info!r})"

    @override
    def get_address(self) -> int | None:
        """Get address for symbol.

        :return: symbol address
        :rtype: int|None
        """
        return self.area.address(self.offset)

    @override
    def emit(self, d: DisRefABC) -> str:
        """Emit string for symbol.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: symbol line
        :rtype: str
        """
        line: str = emit("EXPORTC", self.name)
        return d.format_header(line, self)

    @override
    def update_references(self, d: DisRefABC) -> None:
        """Update references for symbol.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        super().update_references(d)
        address: int | None = self.get_address()
        assert address is not None
        d.add_label(address, self.name)
        if not self.skip_entry:
            d.add_reference(address, RefType.JSR)
            d.add_entry(address)
