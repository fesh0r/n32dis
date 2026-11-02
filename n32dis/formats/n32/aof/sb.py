"""Module SB classes."""

from typing import TYPE_CHECKING, override

from n32dis.base import RefType
from n32dis.constant import Constant
from n32dis.formats.n32.aof.area import Import
from n32dis.formats.n32.aof.util import full_sym
from n32dis.util import cn, emit, offset_sign

if TYPE_CHECKING:
    from n32dis.base import ConstantABC, DisRefABC
    from n32dis.formats.n32.aof.area import Area


class BaseSB:
    """Base class of defsb."""

    def __init__(self, offset: int) -> None:
        """Initialise new :class:`BaseSB`.

        :param offset: SB offset
        :type offset: int
        """
        self.offset: int = offset
        """SB offset."""
        self.import_: Import | None = None
        """SB required import."""
        self.constant: ConstantABC | None = None
        """SB required constant."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(offset={self.offset})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} offset:{self.offset} label:{self.get_label()!r}"

    def get_label(self) -> str:
        """Get label for SB.

        :return: label
        :rtype: str
        """
        raise NotImplementedError

    def get_address(self, offset: int) -> int | None:
        """Get address for given SB offset.

        :param offset: SB offset
        :type offset: int
        :return: address
        :rtype: int|None
        """
        _ = offset
        return None

    def emit(self, d: DisRefABC) -> str:
        """Emit string for DEFSB.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: DEFSB string
        :rtype: str
        """
        line: str = emit("DEFSB", f"{self.get_label()}{offset_sign(self.offset)}")
        return d.format_header(line, self)

    def update_references(self, d: DisRefABC) -> None:
        """Update references for symbol.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        _ = d


class AbsoluteSB(BaseSB):
    """Class implementing :class:`AbsoluteSB`."""

    def __init__(self, offset: int) -> None:
        """Initialise new :class:`AbsoluteSB`.

        :param offset: SB offset
        :type offset: int
        """
        super().__init__(offset)
        self.constant: ConstantABC | None = Constant(offset)
        """SB required constant."""

    @override
    def get_label(self) -> str:
        """Get label for SB.

        :return: label
        :rtype: str
        """
        assert self.constant is not None
        label: str | None = self.constant.label
        assert label is not None
        return label

    @override
    def get_address(self, offset: int) -> int | None:
        """Get address for given SB offset.

        :param offset: SB offset
        :type offset: int
        :return: address
        :rtype: int|None
        """
        return self.offset + offset

    @override
    def emit(self, d: DisRefABC) -> str:
        """Emit string for DEFSB.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: DEFSB string
        :rtype: str
        """
        line: str = emit("DEFSB", self.get_label())
        return d.format_header(line, self)


class AreaSB(BaseSB):
    """Class implementing :class:`AreaSB`."""

    def __init__(self, offset: int, *, area: Area) -> None:
        """Initialise new :class:`AreaSB`.

        :param offset: SB offset
        :type offset: int
        :param area: SB area
        :type area: Area
        """
        super().__init__(offset)
        self.area: Area = area
        """SB area."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(offset={self.offset},area={self.area!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} area:{self.area.label!r} offset:{self.offset}"

    @override
    def get_label(self) -> str:
        """Get label for SB.

        :return: label
        :rtype: str
        """
        return self.area.label

    @override
    def get_address(self, offset: int) -> int | None:
        """Get address for given SB offset.

        :param offset: SB offset
        :type offset: int
        :return: address
        :rtype: int|None
        """
        try:
            return self.area.address(self.offset + offset)
        except IndexError:
            return None

    @override
    def update_references(self, d: DisRefABC) -> None:
        """Update references for symbol.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        super().update_references(d)
        address: int | None = self.get_address(0)
        if address is not None:
            if self.offset == 0:
                d.add_reference(address, RefType.UNNAMED)
            else:
                d.add_reference(address, RefType.DATA)


class SymbolSB(BaseSB):
    """Class implementing :class:`SymbolSB`."""

    def __init__(self, offset: int, *, module: str, symbol: str) -> None:
        """Initialise new :class:`SymbolSB`.

        :param offset: SB offset
        :type offset: int
        :param module: SB module
        :type module: str
        :param symbol: SB symbol
        :type symbol: str
        """
        super().__init__(offset)
        self.module: str = module
        """SB module."""
        self.symbol: str = symbol
        """SB symbol."""
        self.import_: Import | None = Import(symbol, module)
        """SB required import."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(offset={self.offset},module={self.module!r},symbol={self.symbol!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} symbol:{full_sym(self.module, self.symbol)} offset:{self.offset} "

    @override
    def get_label(self) -> str:
        """Get label for SB.

        :return: label
        :rtype: str
        """
        assert self.import_ is not None
        return self.import_.label
