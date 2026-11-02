"""Module reloc classes."""

from typing import TYPE_CHECKING, override

from n32dis.base import RefType, RelocABC
from n32dis.formats.n32.aof.area import AreaEndConstant, AreaLenConstant, CodeImport, Import
from n32dis.formats.n32.aof.util import full_sym
from n32dis.util import cn, emit, offset_sign

if TYPE_CHECKING:
    from n32dis.base import ConstantABC, DisRefABC
    from n32dis.formats.n32.aof.area import Area, CodeArea


class BaseReloc(RelocABC):
    """Base class of reloc."""

    def __init__(self, r_area: Area, r_offset: int, offset: int) -> None:
        """Initialise new :class:`BaseReloc`.

        :param r_area: :class:`Area` containing reloc
        :type r_area: Area
        :param r_offset: offset of reloc within area
        :type r_offset: int
        :param offset: entry offset
        :type offset: int
        """
        self.r_area: Area = r_area
        """:class:`Area` containing reloc."""
        self.r_offset: int = r_offset
        """offset of reloc within area."""
        self.offset: int = offset
        """Entry offset."""
        self.import_: Import | None = None
        """Reloc required import."""
        self.constant: ConstantABC | None = None
        """Reloc required constant."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(r_area={self.r_area!r},r_offset={self.r_offset},offset={self.offset})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} offset:{self.offset}"

    @property
    @override
    def width(self) -> int:
        """Get Reloc width in bytes.

        :return: reloc width
        :rtype: int
        """
        return 4

    def get_label(self) -> str:
        """Get label for Reloc.

        :return: label
        :rtype: str
        """
        raise NotImplementedError

    @override
    def get_address(self) -> int | None:
        """Get target address of reloc.

        :return: address of reloc
        :rtype: int|None
        """
        return None

    @override
    def emit(self, address: int, d: DisRefABC) -> str:
        """Emit string for reloc.

        :param address: address
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: reloc string
        :rtype: str
        """
        operand: str = f"{self.get_label()}{offset_sign(self.offset)}"
        return emit("ADDRESS", operand)


class ConstReloc(BaseReloc):
    """Class implementing :class:`ConstReloc`."""

    @override
    def emit(self, address: int, d: DisRefABC) -> str:
        """Emit string for reloc.

        :param address: address
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: reloc string
        :rtype: str
        """
        return emit("ADDRESS", str(self.offset))


class AreaReloc(BaseReloc):
    """Class implementing :class:`AreaReloc`."""

    def __init__(self, r_area: Area, r_offset: int, offset: int, *, area: Area) -> None:
        """Initialise new :class:`AreaReloc`.

        :param r_area: :class:`Area` containing reloc
        :type r_area: Area
        :param r_offset: offset of reloc within area
        :type r_offset: int
        :param offset: entry offset
        :type offset: int
        :param area: entry area
        :type area: Area
        """
        super().__init__(r_area, r_offset, offset)
        self.area: Area = area
        """Entry :class:`Area`."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(r_area={self.r_area!r},r_offset={self.r_offset},offset={self.offset},area={self.area!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} offset:{self.offset} area:{self.area.label!r}"

    @override
    def get_address(self) -> int | None:
        """Get target address of reloc.

        :return: address of reloc
        :rtype: int|None
        """
        try:
            return self.area.address(self.offset)
        except IndexError:
            return None

    @override
    def emit(self, address: int, d: DisRefABC) -> str:
        """Emit string for reloc.

        :param address: address
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: reloc string
        :rtype: str
        """
        operand: str
        target: int | None = self.get_address()
        if target is not None:
            label: str | None = d.get_label(target)
            assert label is not None
            operand = label
        else:
            operand = f"{self.area.label}{offset_sign(self.offset)}"
        return emit("ADDRESS", operand)

    @override
    def update_references(self, address: int, d: DisRefABC) -> None:
        """Update references for reloc.

        :param address: address of classification
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        """
        target: int | None = self.get_address()
        if target is not None:
            d.add_reference(target, RefType.DATA, address)


class SymbolReloc(BaseReloc):
    """Class implementing :class:`SymbolReloc`."""

    def __init__(self, r_area: Area, r_offset: int, offset: int, *, module: str, symbol: str) -> None:
        """Initialise new :class:`SymbolReloc`.

        :param r_area: :class:`Area` containing reloc
        :type r_area: Area
        :param r_offset: offset of reloc within area
        :type r_offset: int
        :param offset: entry offset
        :type offset: int
        :param module: symbol module
        :type module: str
        :param symbol: symbol name
        :type symbol: str
        """
        super().__init__(r_area, r_offset, offset)
        self.module: str = module
        """Symbol module."""
        self.symbol: str = symbol
        """Symbol name."""
        self.import_: Import | None = Import(symbol, module)
        """Reloc required import."""

    @override
    def __repr__(self) -> str:
        return (
            f"{cn(self)}(r_area={self.r_area!r},r_offset={self.r_offset},offset={self.offset},"
            f"module={self.module!r},symbol={self.symbol!r})"
        )

    @override
    def __str__(self) -> str:
        return f"{cn(self)} offset:{self.offset} symbol:{full_sym(self.module, self.symbol)}"

    @override
    def get_label(self) -> str:
        """Get label for Reloc.

        :return: label
        :rtype: str
        """
        assert self.import_ is not None
        return self.import_.label


class GlobalCodeReloc(BaseReloc):
    """Class implementing :class:`GlobalCodeReloc`."""

    def __init__(self, r_area: Area, r_offset: int, offset: int, *, module: str, symbol: str) -> None:
        """Initialise new :class:`GlobalCodeReloc`.

        :param r_area: :class:`Area` containing reloc
        :type r_area: Area
        :param r_offset: offset of reloc within area
        :type r_offset: int
        :param offset: entry offset
        :type offset: int
        :param module: symbol module
        :type module: str
        :param symbol: symbol name
        :type symbol: str
        """
        assert offset == 0
        super().__init__(r_area, r_offset, offset)
        self.module: str = module
        """Symbol module."""
        self.symbol: str = symbol
        """Symbol name."""
        self.import_: Import | None = CodeImport(symbol, module)
        """Reloc required import."""

    @override
    def __repr__(self) -> str:
        return (
            f"{cn(self)}(r_area={self.r_area!r},r_offset={self.r_offset},offset={self.offset},"
            f"module={self.module!r},symbol={self.symbol!r})"
        )

    @override
    def __str__(self) -> str:
        return f"{cn(self)} symbol:{full_sym(self.module, self.symbol)}"

    @override
    def get_label(self) -> str:
        """Get label for Reloc.

        :return: label
        :rtype: str
        """
        assert self.import_ is not None
        return self.import_.label

    @override
    def emit(self, address: int, d: DisRefABC) -> str:
        """Emit string for reloc.

        :param address: address
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: reloc string
        :rtype: str
        """
        return emit("CDESC", self.get_label())


class LocalCodeReloc(BaseReloc):
    """Class implementing :class:`LocalCodeReloc`."""

    def __init__(self, r_area: Area, r_offset: int, offset: int, *, area: CodeArea) -> None:
        """Initialise new :class:`LocalCodeReloc`.

        :param r_area: :class:`Area` containing reloc
        :type r_area: Area
        :param r_offset: offset of reloc within area
        :type r_offset: int
        :param offset: entry offset
        :type offset: int
        :param area: link area
        :type area: CodeArea
        """
        super().__init__(r_area, r_offset, offset)
        self.area: CodeArea = area
        """Link :class:`CodeArea`."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(r_area={self.r_area!r},r_offset={self.r_offset},offset={self.offset},area={self.area!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} offset:{self.offset}"

    @override
    def get_address(self) -> int | None:
        """Get target address of reloc.

        :return: address of reloc
        :rtype: int|None
        """
        return self.area.address(self.offset)

    @override
    def emit(self, address: int, d: DisRefABC) -> str:
        """Emit string for reloc.

        :param address: address
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: reloc string
        :rtype: str
        """
        target: int | None = self.get_address()
        assert target is not None
        label: str | None = d.get_label(target)
        assert label is not None
        return emit("CDESC", label)

    @override
    def update_references(self, address: int, d: DisRefABC) -> None:
        """Update references for reloc.

        :param address: address of classification
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        """
        target: int | None = self.get_address()
        assert target is not None
        d.add_reference(target, RefType.JSR, address)
        d.add_entry(target)


class AreaLenReloc(BaseReloc):
    """Class implementing :class:`AreaLenReloc`."""

    def __init__(self, r_area: Area, r_offset: int, offset: int, *, area: Area) -> None:
        """Initialise new :class:`AreaLenReloc`.

        :param r_area: :class:`Area` containing reloc
        :type r_area: Area
        :param r_offset: offset of reloc within area
        :type r_offset: int
        :param offset: entry offset
        :type offset: int
        :param area: link area
        :type area: Area
        """
        super().__init__(r_area, r_offset, offset)
        self.area: Area = area
        """Link :class:`Area`."""
        self.constant: ConstantABC | None = AreaLenConstant(value=0, area=area)
        """Reloc required constant."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(r_area={self.r_area!r},r_offset={self.r_offset},offset={self.offset},area={self.area!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} offset:{self.offset} area:{self.area.label!r}"

    @override
    def get_label(self) -> str:
        """Get label for Reloc.

        :return: label
        :rtype: str
        """
        assert self.constant is not None
        label: str | None = self.constant.label
        assert label is not None
        return label


class AreaEndReloc(BaseReloc):
    """Class implementing :class:`AreaEndReloc`."""

    def __init__(self, r_area: Area, r_offset: int, offset: int, *, area: Area) -> None:
        """Initialise new :class:`AreaEndReloc`.

        :param r_area: :class:`Area` containing reloc
        :type r_area: Area
        :param r_offset: offset of reloc within area
        :type r_offset: int
        :param offset: entry offset
        :type offset: int
        :param area: link area
        :type area: Area
        """
        super().__init__(r_area, r_offset, offset)
        self.area: Area = area
        """Link :class:`Area`."""
        self.constant: ConstantABC | None = AreaEndConstant(value=0, area=area)
        """Reloc required constant."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(r_area={self.r_area!r},r_offset={self.r_offset},offset={self.offset},area={self.area!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} offset:{self.offset} area:{self.area.label!r}"

    @override
    def get_label(self) -> str:
        """Get label for Reloc.

        :return: label
        :rtype: str
        """
        assert self.constant is not None
        label: str | None = self.constant.label
        assert label is not None
        return label
