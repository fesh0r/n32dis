"""Module link classes."""

from typing import TYPE_CHECKING, override

from n32dis.base import RefType
from n32dis.constant import Constant
from n32dis.formats.n32.aof.area import (
    AreaEndConstant,
    AreaLenConstant,
    CodeImport,
    Import,
    ImportOffsetConstant,
    OffsetConstant,
)
from n32dis.formats.n32.aof.util import full_sym
from n32dis.util import cn

if TYPE_CHECKING:
    from n32dis.base import ConstantABC, DisRefABC
    from n32dis.formats.n32.aof.area import Area, CodeArea


class BaseLink:
    """Base class of link."""

    def __init__(self, ext_no: int, offset: int) -> None:
        """Initialise new :class:`BaseLink`.

        :param ext_no: link index
        :type ext_no: int
        :param offset: entry offset
        :type offset: int
        """
        self.ext_no: int = ext_no
        """Link index."""
        self.offset: int = offset
        """Entry offset."""
        self.import_: Import | None = None
        """Link required import."""
        self.constant: ConstantABC | None = None
        """Link required constant."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(ext_no={self.ext_no},offset={self.offset})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} ext_no:{self.ext_no} offset:{self.offset}"

    def get_label(self, d: DisRefABC) -> str | None:
        """Get label for Link.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: label
        :rtype: str|None
        """
        _ = d
        raise NotImplementedError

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

    def emit(self, d: DisRefABC) -> str:
        """Emit string for link.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: link string
        :rtype: str
        """
        label: str | None = self.get_label(d)
        assert label is not None
        line: str = f"; EXT({self.ext_no}) {label}"
        return d.format_header(line, self)


class ConstLink(BaseLink):
    """Class implementing :class:`ConstLink`."""

    def __init__(self, ext_no: int, offset: int) -> None:
        """Initialise new :class:`ConstLink`.

        :param ext_no: link index
        :type ext_no: int
        :param offset: entry offset
        :type offset: int
        """
        super().__init__(ext_no, offset)
        self.constant: ConstantABC | None = Constant(offset)
        """Link required constant."""

    @override
    def get_label(self, d: DisRefABC) -> str | None:
        """Get label for Link.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: label
        :rtype: str|None
        """
        assert self.constant is not None
        return self.constant.label


class AreaLink(BaseLink):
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
        super().__init__(ext_no, offset)
        self.area: Area = area
        """Entry :class:`Area`."""
        if not self.area.offset_valid(offset):
            self.constant: ConstantABC | None = OffsetConstant(offset, base=self.area.label)
            """Link required constant."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(ext_no={self.ext_no},offset={self.offset},area={self.area!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} ext_no:{self.ext_no} offset:{self.offset} area:{self.area.label!r}"

    @override
    def get_label(self, d: DisRefABC) -> str | None:
        """Get label for Link.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: label
        :rtype: str|None
        """
        if self.constant is not None:
            return self.constant.label
        if self.offset == 0:
            return self.area.label
        address: int | None = self.get_address()
        if address is not None:
            return d.get_label(address)
        return None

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


class SymbolLink(BaseLink):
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
        super().__init__(ext_no, offset)
        self.module: str = module
        """Symbol module."""
        self.symbol: str = symbol
        """Symbol name."""
        self.import_: Import | None = Import(self.symbol, self.module)
        """Link required import."""
        if offset != 0:
            assert self.import_ is not None
            self.constant: ConstantABC | None = ImportOffsetConstant(offset, import_=self.import_)
            """Link required constant."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(ext_no={self.ext_no},offset={self.offset},module={self.module!r},symbol={self.symbol!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} ext_no:{self.ext_no} offset:{self.offset} symbol:{full_sym(self.module, self.symbol)}"

    @override
    def get_label(self, d: DisRefABC) -> str | None:
        """Get label for Link.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: label
        :rtype: str|None
        """
        if self.constant is not None:
            return self.constant.label
        assert self.import_ is not None
        return self.import_.label


class GlobalCodeLink(BaseLink):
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
        super().__init__(ext_no, offset)
        self.module: str = module
        """Symbol module."""
        self.symbol: str = symbol
        """Symbol name."""
        self.import_: Import | None = CodeImport(self.symbol, self.module)
        """Link required import."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(ext_no={self.ext_no},offset={self.offset},module={self.module!r},symbol={self.symbol!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} ext_no:{self.ext_no} offset:{self.offset} symbol:{full_sym(self.module, self.symbol)}"

    @override
    def get_label(self, d: DisRefABC) -> str | None:
        """Get label for Link.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: label
        :rtype: str|None
        """
        assert self.import_ is not None
        return self.import_.label


class LocalCodeLink(BaseLink):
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

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(ext_no={self.ext_no},offset={self.offset},area={self.area!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} ext_no:{self.ext_no} offset:{self.offset}"

    @override
    def get_label(self, d: DisRefABC) -> str | None:
        """Get label for Link.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: label
        :rtype: str|None
        """
        address: int | None = self.get_address()
        assert address is not None
        label: str | None = d.get_label(address)
        return label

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


class AreaLenLink(BaseLink):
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
        super().__init__(ext_no, offset)
        self.area: Area = area
        """Link :class:`Area`."""
        self.constant: ConstantABC | None = AreaLenConstant(self.offset, area=self.area)
        """Link required constant."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(ext_no={self.ext_no},offset={self.offset},area={self.area!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} ext_no:{self.ext_no} area:{self.area.label!r} offset:{self.offset}"

    @override
    def get_label(self, d: DisRefABC) -> str | None:
        """Get label for Link.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: label
        :rtype: str|None
        """
        assert self.constant is not None
        return self.constant.label


class AreaEndLink(BaseLink):
    """Class implementing :class:`AreaLastLink`."""

    def __init__(self, ext_no: int, offset: int, *, area: Area) -> None:
        """Initialise new :class:`AreaLastLink`.

        :param ext_no: link index
        :type ext_no: int
        :param offset: entry offset
        :type offset: int
        :param area: link area
        :type area: Area
        """
        super().__init__(ext_no, offset)
        self.area: Area = area
        """Link :class:`Area`."""
        self.constant: ConstantABC | None = AreaEndConstant(self.offset, area=self.area)
        """Link required constant."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(ext_no={self.ext_no},offset={self.offset},area={self.area!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} ext_no:{self.ext_no} area:{self.area.label!r} offset:{self.offset}"

    @override
    def get_label(self, d: DisRefABC) -> str | None:
        """Get label for Link.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: label
        :rtype: str|None
        """
        assert self.constant is not None
        return self.constant.label
