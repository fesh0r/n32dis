"""Module symbol classes."""

from typing import TYPE_CHECKING, override

from n32dis.base import RefType
from n32dis.constant import Constant
from n32dis.util import cn, emit

if TYPE_CHECKING:
    from n32dis.base import AsmABC, ConstantABC, DisRefABC
    from n32dis.n32.loader.aof.area import Area, CodeArea


class SymbolBase:
    """Base class of symbol."""

    def __init__(
        self,
        offset: int,
        name: str,
        *,
        type_info: bytes | None = None,
        constant: ConstantABC | None = None,
        case_sensitive: bool = True,
    ) -> None:
        """Initialise new :class:`SymbolBase`.

        :param offset: symbol offset/value
        :type offset: int
        :param name: symbol name
        :type name: str
        :param type_info: type description
        :type type_info: bytes, optional
        :param constant: required constant
        :type constant: ConstantABC, optional
        :param case_sensitive: is name case sensitive?
        :type case_sensitive: bool, optional
        """
        self.offset: int = offset
        """Symbol offset."""
        self.name: str = name
        """Symbol name."""
        self.match_name: str = name
        """Symbol name, case folded if module is not case sensitive."""
        if not case_sensitive:
            self.match_name = self.match_name.upper()
        self.type_info: bytes | None = type_info
        """Type description."""
        self.constant: ConstantABC | None = constant
        """Symbol required constant."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(offset={self.offset},name={self.name!r},type_info={self.type_info!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} name:{self.name!r} offset:{self.offset}"

    @property
    def target(self) -> int | None:
        """Get address for symbol.

        :return: symbol address
        :rtype: int|None
        """
        return None

    @property
    def value(self) -> str:
        """Get value for symbol.

        :return: value
        :rtype: str
        """
        return self.name

    @property
    def directive(self) -> str:
        """Get output directive for symbol.

        :return: directive
        :rtype: str
        """
        return "EXPORT"

    def update_references(self, d: DisRefABC) -> None:
        """Update references for symbol.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        _ = d

    def emit(self, d: AsmABC) -> str:
        """Emit string for symbol.

        :param d: assembler instance
        :type d: AsmABC
        :return: symbol line
        :rtype: str
        """
        line: str = emit(self.directive, self.value)
        return d.format_header(line, self)


class AbsoluteSymbol(SymbolBase):
    """Class implementing :class:`AbsoluteSymbol`."""

    def __init__(self, offset: int, name: str, *, type_info: bytes | None = None, case_sensitive: bool = True) -> None:
        """Initialise new :class:`AbsoluteSymbol`.

        :param offset: symbol offset/value
        :type offset: int
        :param name: symbol name
        :type name: str
        :param type_info: type description
        :type type_info: bytes, optional
        :param case_sensitive: is name case sensitive?
        :type case_sensitive: bool, optional
        """
        constant: ConstantABC = Constant(offset, label=name)
        super().__init__(offset, name, type_info=type_info, constant=constant, case_sensitive=case_sensitive)


class DataSymbol(SymbolBase):
    """Class implementing :class:`DataSymbol`."""

    def __init__(
        self, offset: int, name: str, *, area: Area, type_info: bytes | None = None, case_sensitive: bool = True
    ) -> None:
        """Initialise new :class:`DataSymbol`.

        :param offset: symbol offset/value
        :type offset: int
        :param name: symbol name
        :type name: str
        :param area: symbol area
        :type area: Area
        :param type_info: type description
        :type type_info: bytes, optional
        :param case_sensitive: is name case sensitive?
        :type case_sensitive: bool, optional
        """
        super().__init__(offset, name, type_info=type_info, case_sensitive=case_sensitive)
        self.area: Area = area
        """Symbol :class:`Area`."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(offset={self.offset},name={self.name!r},area={self.area!r},type_info={self.type_info!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} name:{self.name!r} offset:{self.offset} area:{self.area.label!r}"

    @property
    @override
    def target(self) -> int | None:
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
        address: int | None = self.target
        if address is not None:
            d.add_label(address, self.name)
            d.add_reference(address, RefType.DATA)


class CodeSymbol(SymbolBase):
    """Class implementing :class:`CodeSymbol`."""

    def __init__(
        self,
        offset: int,
        name: str,
        *,
        area: CodeArea,
        type_info: bytes | None = None,
        skip_entry: bool = False,
        case_sensitive: bool = True,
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
        :param case_sensitive: is name case sensitive?
        :type case_sensitive: bool, optional
        """
        super().__init__(offset, name, type_info=type_info, case_sensitive=case_sensitive)
        self.area: CodeArea = area
        """Symbol :class:`CodeArea`."""
        self.skip_entry: bool = skip_entry
        """Skip entry point for symbol?"""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(offset={self.offset},name={self.name!r},area={self.area!r},type_info={self.type_info!r})"

    @property
    @override
    def target(self) -> int | None:
        """Get address for symbol.

        :return: symbol address
        :rtype: int|None
        """
        return self.area.address(self.offset)

    @property
    @override
    def directive(self) -> str:
        """Get output directive for symbol.

        :return: directive
        :rtype: str
        """
        return "EXPORTC"

    @override
    def update_references(self, d: DisRefABC) -> None:
        """Update references for symbol.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        super().update_references(d)
        address: int | None = self.target
        assert address is not None
        d.add_label(address, self.name)
        if not self.skip_entry:
            d.add_reference(address, RefType.JSR)
            d.add_entry(address)
