"""Module link classes."""

from typing import TYPE_CHECKING, override

from n32dis.base import RefType
from n32dis.constant import Constant
from n32dis.n32.loader.aof.area import (
    AreaEndConstant,
    AreaLenConstant,
    CodeImport,
    Import,
    ImportOffsetConstant,
    OffsetConstant,
)
from n32dis.n32.loader.aof.util import full_sym
from n32dis.util import cn, emit

if TYPE_CHECKING:
    from n32dis.base import ConstantABC, DisRefABC
    from n32dis.n32.loader.aof.area import Area, CodeArea


class LinkBase:
    """Base class of link."""

    def __init__(
        self, ext_no: int, offset: int, *, import_: Import | None = None, constant: ConstantABC | None = None
    ) -> None:
        """Initialise new :class:`LinkBase`.

        :param ext_no: link index
        :type ext_no: int
        :param offset: entry offset
        :type offset: int
        :param import_: required import
        :type import_: Import, optional
        :param constant: required constant
        :type constant: ConstantABC, optional
        """
        self.ext_no: int = ext_no
        """Link index."""
        self.offset: int = offset
        """Entry offset."""
        self.import_: Import | None = import_
        """Link required import."""
        self.constant: ConstantABC | None = constant
        """Link required constant."""
        self._finalised: bool = False
        """Has link been finalised?"""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(ext_no={self.ext_no},offset={self.offset})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} ext_no:{self.ext_no} offset:{self.offset}"

    @property
    def label(self) -> str | None:
        """Get label for Link.

        :return: label
        :rtype: str|None
        """
        raise NotImplementedError

    @property
    def directive(self) -> str:
        """Get output directive for Link.

        :return: directive
        :rtype: str|None
        """
        return f"EXT({self.ext_no})"

    @property
    def value(self) -> str:
        """Get value for Reloc.

        :return: directive
        :rtype: str
        """
        assert self._finalised
        label: str | None = self.label
        assert label is not None
        return label

    def get_address(self, offset: int = 0) -> int | None:
        """Get target address of link with offset.

        :param offset: offset from link
        :type offset: int, optional
        :return: address of link with offset
        :rtype: int|None
        """
        _ = offset
        return None

    def update_references(self, d: DisRefABC) -> None:
        """Update references for link.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        _ = d

    def finalise(self, d: DisRefABC) -> None:
        """Finalise label for link.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        _ = d
        self._finalised = True

    def emit(self, d: DisRefABC) -> str:
        """Emit string for link.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: link string
        :rtype: str
        """
        assert self._finalised
        line: str = emit(self.directive, self.value, n=";")
        return d.format_header(line, self)


class ConstLink(LinkBase):
    """Class implementing :class:`ConstLink`."""

    def __init__(self, ext_no: int, offset: int) -> None:
        """Initialise new :class:`ConstLink`.

        :param ext_no: link index
        :type ext_no: int
        :param offset: entry offset
        :type offset: int
        """
        constant: ConstantABC = Constant(offset)
        super().__init__(ext_no, offset, constant=constant)

    @property
    @override
    def label(self) -> str | None:
        """Get label for Link.

        :return: label
        :rtype: str|None
        """
        assert self.constant is not None
        return self.constant.label


class AreaLink(LinkBase):
    """Class implementing :class:`AreaLink`."""

    def __init__(self, ext_no: int, offset: int, *, area: Area) -> None:
        """Initialise new :class:`AreaLink`.

        :param ext_no: link index
        :type ext_no: int
        :param offset: entry offset
        :type offset: int
        :param area: entry area
        :type area: Area
        """
        constant: ConstantABC | None = None
        if not area.offset_valid(offset):
            constant = OffsetConstant(offset, base=area.label)
        super().__init__(ext_no, offset, constant=constant)
        self.area: Area = area
        """Entry :class:`Area`."""
        self._label: str | None = None
        """Finalised label for link."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(ext_no={self.ext_no},offset={self.offset},area={self.area!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} ext_no:{self.ext_no} offset:{self.offset} area:{self.area.label!r}"

    @property
    @override
    def label(self) -> str | None:
        """Get label for Link.

        :return: label
        :rtype: str|None
        """
        if self.constant is not None:
            return self.constant.label
        if self.offset == 0:
            return self.area.label
        assert self._finalised
        # Before label is finalised can get here via CxpOpcode->update_references -> get_ext_label for sub_callback
        # Can probably just return None in that case
        return self._label

    @override
    def get_address(self, offset: int = 0) -> int | None:
        """Get target address of link with offset.

        :param offset: offset from link
        :type offset: int, optional
        :return: address of link with offset
        :rtype: int|None
        """
        return self.area.address(self.offset + offset, allow_outside=True)

    @override
    def update_references(self, d: DisRefABC) -> None:
        """Update references for link.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        super().update_references(d)
        address: int | None = self.get_address()
        if address is not None:
            if self.offset == 0:
                d.add_reference(address, RefType.UNNAMED)
            else:
                d.add_reference(address, RefType.DATA)

    @override
    def finalise(self, d: DisRefABC) -> None:
        """Finalise label for link.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        super().finalise(d)
        if self.constant is not None:
            return
        if self.offset == 0:
            return
        address: int | None = self.get_address()
        if address is not None:
            self._label = d.get_label(address)


class SymbolLink(LinkBase):
    """Class implementing :class:`SymbolLink`."""

    def __init__(self, ext_no: int, offset: int, *, module: str, symbol: str) -> None:
        """Initialise new :class:`SymbolLink`.

        :param ext_no: link index
        :type ext_no: int
        :param offset: entry offset
        :type offset: int
        :param module: symbol module
        :type module: str
        :param symbol: symbol name
        :type symbol: str
        """
        import_: Import = Import(symbol, module)
        constant: ConstantABC | None = None
        if offset != 0:
            constant = ImportOffsetConstant(offset, import_=import_)
        super().__init__(ext_no, offset, import_=import_, constant=constant)
        self.module: str = module
        """Symbol module."""
        self.symbol: str = symbol
        """Symbol name."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(ext_no={self.ext_no},offset={self.offset},module={self.module!r},symbol={self.symbol!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} ext_no:{self.ext_no} offset:{self.offset} symbol:{full_sym(self.module, self.symbol)}"

    @property
    @override
    def label(self) -> str | None:
        """Get label for Link.

        :return: label
        :rtype: str|None
        """
        if self.constant is not None:
            return self.constant.label
        assert self.import_ is not None
        return self.import_.label


class GlobalCodeLink(LinkBase):
    """Class implementing :class:`GlobalCodeLink`."""

    def __init__(self, ext_no: int, offset: int, *, module: str, symbol: str) -> None:
        """Initialise new :class:`GlobalCodeLink`.

        :param ext_no: link index
        :type ext_no: int
        :param offset: entry offset
        :type offset: int
        :param module: symbol module
        :type module: str
        :param symbol: symbol name
        :type symbol: str
        """
        assert offset == 0
        import_: Import = CodeImport(symbol, module)
        super().__init__(ext_no, offset, import_=import_)
        self.module: str = module
        """Symbol module."""
        self.symbol: str = symbol
        """Symbol name."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(ext_no={self.ext_no},offset={self.offset},module={self.module!r},symbol={self.symbol!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} ext_no:{self.ext_no} offset:{self.offset} symbol:{full_sym(self.module, self.symbol)}"

    @property
    @override
    def label(self) -> str | None:
        """Get label for Link.

        :return: label
        :rtype: str|None
        """
        assert self.import_ is not None
        return self.import_.label


class LocalCodeLink(LinkBase):
    """Class implementing :class:`LocalCodeLink`."""

    def __init__(self, ext_no: int, offset: int, *, area: CodeArea) -> None:
        """Initialise new :class:`LocalCodeLink`.

        :param ext_no: link index
        :type ext_no: int
        :param offset: entry offset
        :type offset: int
        :param area: link area
        :type area: CodeArea
        """
        super().__init__(ext_no, offset)
        self.area: CodeArea = area
        """Link :class:`CodeArea`."""
        self._label: str | None = None
        """Finalised label for link."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(ext_no={self.ext_no},offset={self.offset},area={self.area!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} ext_no:{self.ext_no} offset:{self.offset}"

    @property
    @override
    def label(self) -> str | None:
        """Get label for Link.

        :return: label
        :rtype: str|None
        """
        assert self._finalised
        # Before label is finalised can get here via CxpOpcode->update_references -> get_ext_label for sub_callback
        # Can probably just return None in that case
        return self._label

    @override
    def get_address(self, offset: int = 0) -> int | None:
        """Get target address of link with offset.

        :param offset: offset from link
        :type offset: int, optional
        :return: address of link with offset
        :rtype: int|None
        """
        return self.area.address(self.offset + offset)

    @override
    def update_references(self, d: DisRefABC) -> None:
        """Update references for link.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        super().update_references(d)
        address: int | None = self.get_address()
        assert address is not None
        d.add_reference(address, RefType.JSR)
        d.add_entry(address)

    @override
    def finalise(self, d: DisRefABC) -> None:
        """Finalise label for link.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        super().finalise(d)
        address: int | None = self.get_address()
        assert address is not None
        self._label = d.get_label(address)


class AreaLenLink(LinkBase):
    """Class implementing :class:`AreaLenLink`."""

    def __init__(self, ext_no: int, offset: int, *, area: Area) -> None:
        """Initialise new :class:`AreaLenLink`.

        :param ext_no: link index
        :type ext_no: int
        :param offset: entry offset
        :type offset: int
        :param area: link area
        :type area: Area
        """
        constant: ConstantABC = AreaLenConstant(offset, area=area)
        super().__init__(ext_no, offset, constant=constant)
        self.area: Area = area
        """Link :class:`Area`."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(ext_no={self.ext_no},offset={self.offset},area={self.area!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} ext_no:{self.ext_no} area:{self.area.label!r} offset:{self.offset}"

    @property
    @override
    def label(self) -> str | None:
        """Get label for Link.

        :return: label
        :rtype: str|None
        """
        assert self.constant is not None
        return self.constant.label


class AreaEndLink(LinkBase):
    """Class implementing :class:`AreaEndLink`."""

    def __init__(self, ext_no: int, offset: int, *, area: Area) -> None:
        """Initialise new :class:`AreaEndLink`.

        :param ext_no: link index
        :type ext_no: int
        :param offset: entry offset
        :type offset: int
        :param area: link area
        :type area: Area
        """
        constant: ConstantABC = AreaEndConstant(offset, area=area)
        super().__init__(ext_no, offset, constant=constant)
        self.area: Area = area
        """Link :class:`Area`."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(ext_no={self.ext_no},offset={self.offset},area={self.area!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} ext_no:{self.ext_no} area:{self.area.label!r} offset:{self.offset}"

    @property
    @override
    def label(self) -> str | None:
        """Get label for Link.

        :return: label
        :rtype: str|None
        """
        assert self.constant is not None
        return self.constant.label
