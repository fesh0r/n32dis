"""Module reloc classes."""

from typing import TYPE_CHECKING, override

from n32dis.base import RefType, RelocABC
from n32dis.n32.loader.aof.area import AreaEndConstant, AreaLenConstant, CodeImport, Import
from n32dis.n32.loader.aof.util import full_sym
from n32dis.util import cn, emit, offset_sign

if TYPE_CHECKING:
    from n32dis.base import ConstantABC, DisRefABC
    from n32dis.n32.loader.aof.area import Area, CodeArea


class RelocBase(RelocABC):
    """Base class of reloc."""

    def __init__(
        self,
        r_area: Area,
        r_offset: int,
        offset: int,
        *,
        import_: Import | None = None,
        constant: ConstantABC | None = None,
    ) -> None:
        """Initialise new :class:`RelocBase`.

        :param r_area: :class:`Area` containing reloc
        :type r_area: Area
        :param r_offset: offset of reloc within area
        :type r_offset: int
        :param offset: entry offset
        :type offset: int
        :param import_: required import
        :type import_: Import, optional
        :param constant: required constant
        :type constant: ConstantABC, optional
        """
        self.r_area: Area = r_area
        """:class:`Area` containing reloc."""
        self.r_offset: int = r_offset
        """offset of reloc within area."""
        self.offset: int = offset
        """Entry offset."""
        self.import_: Import | None = import_
        """Reloc required import."""
        self.constant: ConstantABC | None = constant
        """Reloc required constant."""
        self._finalised: bool = False
        """Has reloc been finalised?"""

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

    @property
    @override
    def target(self) -> int | None:
        """Get target address of reloc.

        :return: address of reloc
        :rtype: int|None
        """
        return None

    @property
    @override
    def ref_type(self) -> RefType | None:
        """Get reference type of reloc.

        :return: reference type
        :rtype: RefType|None
        """
        return None

    @property
    def base(self) -> str:
        """Get base label for Reloc.

        :return: label
        :rtype: str
        """
        raise NotImplementedError

    @property
    def directive(self) -> str:
        """Get output directive for Reloc.

        :return: directive
        :rtype: str|None
        """
        return "ADDRESS"

    @property
    def value(self) -> str:
        """Get value for Reloc.

        :return: directive
        :rtype: str
        """
        assert self._finalised
        return f"{self.base}{offset_sign(self.offset)}"

    @override
    def finalise(self, d: DisRefABC) -> None:
        """Finalise value for reloc.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        self._finalised = True

    @override
    def emit(self, d: DisRefABC) -> str:
        """Emit string for reloc.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: reloc string
        :rtype: str
        """
        assert self._finalised
        return emit(self.directive, self.value)


class ConstReloc(RelocBase):
    """Class implementing :class:`ConstReloc`."""

    @property
    @override
    def value(self) -> str:
        """Get value for Reloc.

        :return: directive
        :rtype: str
        """
        assert self._finalised
        return str(self.offset)


class AreaReloc(RelocBase):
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
        self._label: str | None = None
        """Finalised label for reloc."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(r_area={self.r_area!r},r_offset={self.r_offset},offset={self.offset},area={self.area!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} offset:{self.offset} area:{self.area.label!r}"

    @property
    @override
    def target(self) -> int | None:
        """Get target address of reloc.

        :return: address of reloc
        :rtype: int|None
        """
        try:
            return self.area.address(self.offset)
        except IndexError:
            return None

    @property
    @override
    def ref_type(self) -> RefType | None:
        """Get reference type of reloc.

        :return: reference type
        :rtype: RefType|None
        """
        return RefType.DATA

    @property
    @override
    def value(self) -> str:
        """Get value for Reloc.

        :return: directive
        :rtype: str
        """
        assert self._finalised
        if self._label is not None:
            return self._label
        return f"{self.area.label}{offset_sign(self.offset)}"

    @override
    def finalise(self, d: DisRefABC) -> None:
        """Finalise value for reloc.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        super().finalise(d)
        target: int | None = self.target
        if target is not None:
            self._label = d.get_label(target)
            assert self._label is not None


class SymbolReloc(RelocBase):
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
        import_: Import = Import(symbol, module)
        super().__init__(r_area, r_offset, offset, import_=import_)
        self.module: str = module
        """Symbol module."""
        self.symbol: str = symbol
        """Symbol name."""

    @override
    def __repr__(self) -> str:
        return (
            f"{cn(self)}(r_area={self.r_area!r},r_offset={self.r_offset},offset={self.offset},"
            f"module={self.module!r},symbol={self.symbol!r})"
        )

    @override
    def __str__(self) -> str:
        return f"{cn(self)} offset:{self.offset} symbol:{full_sym(self.module, self.symbol)}"

    @property
    @override
    def base(self) -> str:
        """Get base label for Reloc.

        :return: label
        :rtype: str
        """
        assert self.import_ is not None
        return self.import_.label


class GlobalCodeReloc(RelocBase):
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
        import_: Import = CodeImport(symbol, module)
        super().__init__(r_area, r_offset, offset, import_=import_)
        self.module: str = module
        """Symbol module."""
        self.symbol: str = symbol
        """Symbol name."""

    @override
    def __repr__(self) -> str:
        return (
            f"{cn(self)}(r_area={self.r_area!r},r_offset={self.r_offset},offset={self.offset},"
            f"module={self.module!r},symbol={self.symbol!r})"
        )

    @override
    def __str__(self) -> str:
        return f"{cn(self)} symbol:{full_sym(self.module, self.symbol)}"

    @property
    @override
    def base(self) -> str:
        """Get base label for Reloc.

        :return: label
        :rtype: str
        """
        assert self.import_ is not None
        return self.import_.label

    @property
    @override
    def directive(self) -> str:
        """Get output directive for Reloc.

        :return: directive
        :rtype: str|None
        """
        return "CDESC"

    @property
    @override
    def value(self) -> str:
        """Get value for Reloc.

        :return: directive
        :rtype: str
        """
        assert self._finalised
        return self.base


class LocalCodeReloc(RelocBase):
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
        self._label: str | None = None
        """Finalised label for reloc."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(r_area={self.r_area!r},r_offset={self.r_offset},offset={self.offset},area={self.area!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} offset:{self.offset}"

    @property
    @override
    def target(self) -> int | None:
        """Get target address of reloc.

        :return: address of reloc
        :rtype: int|None
        """
        return self.area.address(self.offset)

    @property
    @override
    def ref_type(self) -> RefType | None:
        """Get reference type of reloc.

        :return: reference type
        :rtype: RefType|None
        """
        return RefType.JSR

    @property
    @override
    def directive(self) -> str:
        """Get output directive for Reloc.

        :return: directive
        :rtype: str|None
        """
        return "CDESC"

    @property
    @override
    def value(self) -> str:
        """Get value for Reloc.

        :return: directive
        :rtype: str
        """
        assert self._finalised
        assert self._label is not None
        return self._label

    @override
    def finalise(self, d: DisRefABC) -> None:
        """Finalise value for reloc.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        super().finalise(d)
        target: int | None = self.target
        assert target is not None
        self._label = d.get_label(target)
        assert self._label is not None


class AreaLenReloc(RelocBase):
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
        constant: ConstantABC = AreaLenConstant(value=0, area=area)
        super().__init__(r_area, r_offset, offset, constant=constant)
        self.area: Area = area
        """Link :class:`Area`."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(r_area={self.r_area!r},r_offset={self.r_offset},offset={self.offset},area={self.area!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} offset:{self.offset} area:{self.area.label!r}"

    @property
    @override
    def base(self) -> str:
        """Get base label for Reloc.

        :return: label
        :rtype: str
        """
        assert self.constant is not None
        label: str | None = self.constant.label
        assert label is not None
        return label


class AreaEndReloc(RelocBase):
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
        constant: ConstantABC = AreaEndConstant(value=0, area=area)
        super().__init__(r_area, r_offset, offset, constant=constant)
        self.area: Area = area
        """Link :class:`Area`."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(r_area={self.r_area!r},r_offset={self.r_offset},offset={self.offset},area={self.area!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} offset:{self.offset} area:{self.area.label!r}"

    @property
    @override
    def base(self) -> str:
        """Get base label for Reloc.

        :return: label
        :rtype: str
        """
        assert self.constant is not None
        label: str | None = self.constant.label
        assert label is not None
        return label
