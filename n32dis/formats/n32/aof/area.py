"""Module area classes."""

from collections import defaultdict
from operator import attrgetter
from typing import override

from n32dis.dis.base import DisDataError, DisRefABC, RefType
from n32dis.dis.n32.base import ALIGN_STR
from n32dis.util import cn, emit, offset_label, offset_sign

from .commands import AreaFlag
from .util import AOFError, full_sym


class Area:
    """Class implementing :class:`Area` in aof module."""

    order: int = 1
    """Sort order of area in memory."""

    def __init__(self, area_tag: int, flags: AreaFlag, name: str, align: int, size: int) -> None:
        """Initialise new :class:`Area`.

        :param area_tag: tag for area
        :type area_tag: int
        :param flags: :class:`AreaFlag` bitfield of flags
        :type flags: AreaFlag
        :param name: name of area. Normally only set for :attr:`AreaFlag.COMMON` areas
        :type name: str
        :param align: alignment of area content
        :type align: int
        :param size: total size of area
        :type size: int
        """
        self.area_tag: int = area_tag
        """Tag of area."""
        self.flags: AreaFlag = flags
        """AreaFlag bitfield of flags.

        Flags :attr:`AreaFlag.NO_INIT`, :attr:`AreaFlag.NO_RELOC` or :attr:`AreaFlag.CONTIG` should not be set.
        """
        self.name: str = name
        """Name of area.

        Normally only set for :attr:`AreaFlag.COMMON` areas.
        """
        self.align: int = 2**align
        """Alignment of area content."""
        self.size: int = size
        """Size of area."""
        self._base: int | None = None
        """Base address of area."""
        self.offset_constants: dict[int, list[BaseConstant]] = defaultdict(list)
        """Dict of offset constants keyed by offset."""

    @override
    def __repr__(self) -> str:
        return (
            f"{cn(self)}(area_tag={self.area_tag},flags={self.flags!r},name={self.name!r},"
            f"align={self.align},size={self.size})"
        )

    @override
    def __str__(self) -> str:
        details: str
        if AreaFlag.COMDEF in self.flags:
            details = "COMDEF"
        elif AreaFlag.COMMON in self.flags:
            details = "COMMON"
        elif AreaFlag.CODE in self.flags:
            details = "CODE"
        else:
            details = "DATA"
        return f"{cn(self)} type:{details} label:{self.label!r} size:{self.size}"

    @property
    def label(self) -> str:
        """Get Area label.

        :return: label
        :rtype: str
        """
        return f"DATA{self.area_tag}"

    def set_base(self, address: int) -> None:
        """Set base address of area.

        :param address: absolute address
        :type address: int
        """
        assert address >= 0
        self._base = address

    def offset(self, address: int) -> int | None:
        """Get area offset for address, if possible.

        :param address: absolute address
        :type address: int
        :return: area offset or None if outside area
        :rtype int|None
        """
        if self.size == 0:
            return None
        assert self._base is not None
        offset: int = address - self._base
        if self.offset_valid(offset):
            return offset
        return None

    def offset_valid(self, offset: int) -> bool:
        """Check if offset is valid.

        :param offset: offset
        :type offset: int
        :return: address is valid
        :rtype: bool
        """
        return 0 <= offset < self.size

    def address(self, offset: int) -> int:
        """Get absolute address for area offset.

        :param offset: area offset
        :type offset: int
        :return: absolute address
        :rtype: int
        """
        msg: str
        if not self.size or not self.offset_valid(offset):
            msg = f"Offset outside area: {offset}"
            raise IndexError(msg)
        assert self._base is not None
        return offset + self._base

    def generate_label(self, offset: int, ref_type: RefType) -> str:
        """Generate name for label.

        :param offset: offset for label
        :type offset: int
        :param ref_type: type of label
        :type ref_type: RefType
        :return: label name
        :rtype: str
        """
        msg: str
        match ref_type:
            case RefType.JSR | RefType.JUMP | RefType.DATA:
                return f"l_{self.label}{offset_label(offset, include_zero=True)}"
            case _:
                msg = f"Unhandled RefType: {ref_type}"
                raise DisDataError(msg)

    def make_offset_constant(self, base: int, offset: int) -> None:
        """Make an offset constant for given address.

        :param base: base offset
        :type base: int
        :param offset: offset
        :type offset: int
        """
        constant: BaseConstant = AddressOffsetConstant(offset, base=base, area=self)
        self.offset_constants[base].append(constant)

    def update_references(self, d: DisRefABC) -> None:
        """Update references for area.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        try:
            address: int = self.address(0)
            d.add_reference(address, RefType.UNNAMED)
            d.add_name(self.label)
        except IndexError:
            pass

    def emit(self, d: DisRefABC) -> str:
        """Emit AREADEF for area.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: AREADEF string
        :rtype: str
        """
        name: str = self.label
        if self.name:
            name += f"='{self.name}'"
        flags: list[str] = []
        if AreaFlag.CODE in self.flags:
            flags.append("CODE")
        elif AreaFlag.COMDEF in self.flags:
            flags.append("COMDEF")
        elif AreaFlag.COMMON in self.flags:
            flags.append("COMMON")
        else:
            flags.append("DATA")
        if AreaFlag.READONLY in self.flags:
            flags.append("READ")
        else:
            flags.append("WRITE")
        if AreaFlag.PIC in self.flags:
            flags.append("PIC")
        if AreaFlag.SHARED in self.flags:
            flags.append("SHARED")
        align: str = ALIGN_STR.get(self.align, str(self.align))
        params: str = name + ",[" + ",".join(flags) + "]," + align
        line: str = emit("AREADEF", params)
        return d.format_header(line, self)

    def pre_lines(self, offset: int, d: DisRefABC) -> list[str]:
        """Get before label lines for given area offset.

        :param offset: offset
        :type offset: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: list of before label lines
        :rtype: list[str]
        """
        _ = d
        out: list[str] = []
        if offset == 0:
            # start of area
            out.append(";")
            line: str = emit("AREA", self.label)
            out.append(d.format_header(line))
        return out

    def mid_lines(self, offset: int, d: DisRefABC) -> list[str]:
        """Get after label lines for given area offset.

        :param offset: offset
        :type offset: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: list of after label lines
        :rtype: list[str]
        """
        _ = offset
        _ = d
        return []

    def post_lines(self, offset: int, d: DisRefABC) -> list[str]:
        """Get postfix lines for given area offset.

        :param offset: offset
        :type offset: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: list of postfix lines
        :rtype: list[str]
        """
        out: list[str] = []
        if offset in self.offset_constants:
            out.extend(c.emit(d) for c in sorted(self.offset_constants[offset], key=attrgetter("offset")))
        return out


class CodeArea(Area):
    """Class implementing :class:`CodeArea` in aof module."""

    order: int = 0
    """Sort order of area in memory."""

    def __init__(self, area_tag: int, flags: AreaFlag, name: str, align: int, size: int) -> None:
        """Initialise new :class:`CodeArea`.

        :param area_tag: tag for area
        :type area_tag: int
        :param flags: :class:`AreaFlag` bitfield of flags
        :type flags: AreaFlag
        :param name: name of area. Normally only set for :attr:`AreaFlag.COMMON` areas
        :type name: str
        :param align: alignment of area content
        :type align: int
        :param size: total size of area
        :type size: int
        """
        msg: str
        super().__init__(area_tag, flags, name, align, size)
        self.entry: int | None = None
        """Offset of code entry if present in area."""
        self.handler: int | None = None
        """Offset of handler entry if present in area."""
        if AreaFlag.CODE not in self.flags:
            msg = "CodeArea without CODE flag"
            raise AOFError(msg)

    @property
    @override
    def label(self) -> str:
        """Get Area label.

        :return: label
        :rtype: str
        """
        return f"CODE{self.area_tag}"

    def set_entry(self, offset: int) -> None:
        """Set entry offset for :class:`CodeArea`.

        :param offset: entry offset
        :type offset: int
        """
        msg: str
        if not self.offset_valid(offset):
            msg = f"Entry outside code area: {offset}"
            raise AOFError(msg)
        self.entry = offset

    def set_handler(self, offset: int) -> None:
        """Set handler offset for :class:`CodeArea`.

        :param offset: handler offset
        :type offset: int
        """
        msg: str
        if not self.offset_valid(offset):
            msg = f"Handler outside code area: {offset}"
            raise AOFError(msg)
        self.handler = offset

    @override
    def mid_lines(self, offset: int, d: DisRefABC) -> list[str]:
        """Get after label lines for given area offset.

        :param offset: offset
        :type offset: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: list of after label lines
        :rtype: list[str]
        """
        out: list[str] = super().mid_lines(offset, d)
        line: str
        if offset == self.entry:
            line = emit("ENTRY")
            out.append(d.format_header(line))
        if offset == self.handler:
            line = emit("HANDLER")
            out.append(d.format_header(line))
        return out

    @override
    def generate_label(self, offset: int, ref_type: RefType) -> str:
        """Generate name for label.

        :param offset: offset for label
        :type offset: int
        :param ref_type: type of label
        :type ref_type: RefType
        :return: label name
        :rtype: str
        """
        msg: str
        match ref_type:
            case RefType.JSR:
                return f"s_{offset}"
            case RefType.JUMP:
                return f"j_{offset}"
            case RefType.DATA:
                return f"l_{self.label}{offset_label(offset, include_zero=True)}"
            case _:
                msg = f"Unhandled RefType: {ref_type}"
                raise DisDataError(msg)

    @override
    def update_references(self, d: DisRefABC) -> None:
        """Update references for area.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        super().update_references(d)
        address: int
        if self.handler is not None:
            address = self.address(self.handler)
            d.add_label(address, name="handler_", auto=True)
            d.add_reference(address, RefType.JSR)
            d.add_entry(address)
        if self.entry is not None:
            address = self.address(self.entry)
            d.add_label(address, name="entry_", auto=True)
            d.add_reference(address, RefType.JSR)
            d.add_entry(address)


class CommonArea(Area):
    """Class implementing :class:`CommonArea` in aof module."""

    order: int = 2
    """Sort order of area in memory."""

    def __init__(self, area_tag: int, flags: AreaFlag, name: str, align: int, size: int) -> None:
        """Initialise new :class:`ComonArea`.

        :param area_tag: tag for area
        :type area_tag: int
        :param flags: :class:`AreaFlag` bitfield of flags
        :type flags: AreaFlag
        :param name: name of area. Normally only set for :attr:`AreaFlag.COMMON` areas
        :type name: str
        :param align: alignment of area content
        :type align: int
        :param size: total size of area
        :type size: int
        """
        msg: str
        super().__init__(area_tag, flags, name, align, size)
        if AreaFlag.COMMON not in self.flags:
            msg = "CommonArea without COMMON flag"
            raise AOFError(msg)

    @property
    @override
    def label(self) -> str:
        """Get Area label.

        :return: label
        :rtype: str
        """
        if self.name and self.name != "F_BLANK":
            return f"C_{self.name}"
        return f"COMN{self.area_tag}"


class Import:
    """Import class."""

    def __init__(self, symbol: str, module: str = "") -> None:
        """Initialise new :class:`Import`.

        :param symbol: external symbol
        :type symbol: str
        :param module: external module
        :type module: str
        """
        self.symbol: str = symbol
        """Import symbol."""
        self.module: str = module
        """Import module."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(symbol={self.symbol!r},module={self.module!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} symbol:{full_sym(self.module, self.symbol)}"

    @property
    def label(self) -> str:
        """Get label for Import.

        :return: label
        :rtype: str
        """
        return f"{self.symbol}_"

    def emit(self, d: DisRefABC) -> str:
        """Emit string for import.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: import line
        :rtype: str
        """
        line: str = emit("IMPORT", f"{self.label}={full_sym(self.module, self.symbol)}")
        return d.format_header(line, self)


class CodeImport(Import):
    """CodeImport class."""

    @property
    @override
    def label(self) -> str:
        """Get label for Import.

        :return: label
        :rtype: str
        """
        return f"_{self.symbol}"

    @override
    def emit(self, d: DisRefABC) -> str:
        """Emit string for import.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: import line
        :rtype: str
        """
        line: str = emit("IMPORTC", f"{self.label}={full_sym(self.module, self.symbol)}")
        return d.format_header(line, self)


class BaseConstant:
    """BaseConstant class."""

    def __init__(self, offset: int, *, label: str | None = None) -> None:
        """Initialise new :class:`BaseConstant`.

        :param offset: constant offset/value
        :type offset: int
        :param label: constant label
        :type label: str, optional
        """
        self.offset: int = offset
        """Constant value."""
        self._label: str | None = label
        """Constant label."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(offset={self.offset},label={self._label!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} offset:{self.offset} label:{self.label!r}"

    @property
    def label(self) -> str | None:
        """Get label for Constant.

        :return: label
        :rtype: str|None
        """
        return self._label

    def emit(self, d: DisRefABC) -> str:
        """Emit string for constant.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: constant line
        :rtype: str
        """
        _ = d
        raise NotImplementedError


class ValueConstant(BaseConstant):
    """ValueConstant class."""

    @property
    @override
    def label(self) -> str | None:
        """Get label for Constant.

        :return: label
        :rtype: str|None
        """
        if self._label:
            return self._label
        return f"const{offset_label(self.offset, include_zero=True)}"

    @override
    def emit(self, d: DisRefABC) -> str:
        """Emit string for constant.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: constant line
        :rtype: str
        """
        label: str | None = self.label
        assert label is not None
        line: str = emit("EQU", str(self.offset), label)
        return d.format_header(line, self)


class OffsetConstant(BaseConstant):
    """OffsetConstant class."""

    def __init__(self, offset: int, *, base: str, label: str | None = None) -> None:
        """Initialise new :class:`OffsetConstant`.

        :param offset: constant offset/value
        :type offset: int
        :param base: constant base
        :type base: str
        :param label: constant label
        :type label: str, optional
        """
        super().__init__(offset, label=label)
        self.base: str = base
        """Constant base."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(offset={self.offset},base={self.base!r},label={self._label!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} offset:{self.offset} base:{self.base!r} label:{self.label!r}"

    @property
    @override
    def label(self) -> str | None:
        """Get label for Constant.

        :return: label
        :rtype: str|None
        """
        if self._label:
            return self._label
        return f"off_{self.base}{offset_label(self.offset, include_zero=True)}"

    @override
    def emit(self, d: DisRefABC) -> str:
        """Emit string for constant.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: constant line
        :rtype: str
        """
        label: str | None = self.label
        assert label is not None
        line: str = emit("EQU", f"{self.base}{offset_sign(self.offset)}", label)
        return d.format_header(line, self)


class ImportOffsetConstant(BaseConstant):
    """ImportOffsetConstant class."""

    def __init__(self, offset: int, *, import_: Import, label: str | None = None) -> None:
        """Initialise new :class:`ImportOffsetConstant`.

        :param offset: constant offset/value
        :type offset: int
        :param import_: constant import
        :type import_: str
        :param label: constant label
        :type label: str, optional
        """
        msg: str
        super().__init__(offset, label=label)
        self.import_: Import = import_
        """Constant import."""
        if isinstance(import_, CodeImport):
            msg = f"Can't offset CodeImport: {import_.label}"
            raise AOFError(msg)

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(offset={self.offset},import_={self.import_!r},label={self._label!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} offset:{self.offset} import:{self.import_.label} label:{self.label!r}"

    @property
    @override
    def label(self) -> str | None:
        """Get label for Constant.

        :return: label
        :rtype: str|None
        """
        if self._label:
            return self._label
        return f"off_{self.import_.symbol}{offset_label(self.offset, include_zero=True)}"

    @override
    def emit(self, d: DisRefABC) -> str:
        """Emit string for constant.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: constant line
        :rtype: str
        """
        label: str | None = self.label
        assert label is not None
        line: str = emit("EQU", f"{self.import_.label}{offset_sign(self.offset)}", label)
        return d.format_header(line, self)


class AreaLenConstant(BaseConstant):
    """AreaLenConstant class."""

    def __init__(self, offset: int, *, area: Area, label: str | None = None) -> None:
        """Initialise new :class:`AreaLenConstant`.

        :param offset: constant offset/value
        :type offset: int
        :param area: constant area
        :type area: Area
        :param label: constant label
        :type label: str, optional
        """
        super().__init__(offset, label=label)
        self.area: Area = area
        """Constant area."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(offset={self.offset},area={self.area!r},label={self._label!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} offset:{self.offset} area:{self.area.label!r} label:{self.label!r}"

    @property
    @override
    def label(self) -> str | None:
        """Get label for Constant.

        :return: label
        :rtype: str|None
        """
        if self._label:
            return self._label
        return f"arealen_{self.area.label}{offset_label(self.offset)}"

    @override
    def emit(self, d: DisRefABC) -> str:
        """Emit string for constant.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: constant line
        :rtype: str
        """
        label: str | None = self.label
        assert label is not None
        line: str = emit("AREALEN", f"{self.area.label}{offset_sign(self.offset)}", label)
        return d.format_header(line, self)


class AreaEndConstant(BaseConstant):
    """AreaEndConstant class."""

    def __init__(self, offset: int, *, area: Area, label: str | None = None) -> None:
        """Initialise new :class:`AreaEndConstant`.

        :param offset: constant offset/value
        :type offset: int
        :param area: constant area
        :type area: Area
        :param label: constant label
        :type label: str, optional
        """
        super().__init__(offset, label=label)
        self.area: Area = area
        """Constant area."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(offset={self.offset},area={self.area!r},label={self._label!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} offset:{self.offset} area:{self.area.label!r} label:{self.label!r}"

    @property
    @override
    def label(self) -> str | None:
        """Get label for Constant.

        :return: label
        :rtype: str|None
        """
        if self._label:
            return self._label
        return f"areaend_{self.area.label}{offset_label(self.offset)}"

    @override
    def emit(self, d: DisRefABC) -> str:
        """Emit string for constant.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: constant line
        :rtype: str
        """
        label: str | None = self.label
        assert label is not None
        line: str = emit("AREAEND", f"{self.area.label}{offset_sign(self.offset)}", label)
        return d.format_header(line, self)


class AddressOffsetConstant(BaseConstant):
    """AddressOffsetConstant class."""

    def __init__(self, offset: int, *, base: int, area: Area, label: str | None = None) -> None:
        """Initialise new :class:`AddressOffsetConstant`.

        :param offset: constant offset/value
        :type offset: int
        :param base: constant base address
        :type base: int
        :param area: constant area
        :type area: Area
        :param label: constant label
        :type label: str, optional
        """
        super().__init__(offset, label=label)
        self.base: int = base
        """Constant base address."""
        self.area: Area = area
        """Constant area."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(offset={self.offset},area={self.area!r},base={self.base},label={self._label!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} offset:{self.offset} area:{self.area.label!r} base:{self.base} label:{self.label!r}"

    @override
    def emit(self, d: DisRefABC) -> str:
        """Emit string for constant.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: constant line
        :rtype: str
        """
        base_address: int = self.area.address(self.base)
        base_label: str | None = d.get_label(base_address)
        address: int = self.area.address(self.base + self.offset)
        label: str | None = self._label
        if label is None:
            label = d.get_label(address)
        assert base_label is not None
        assert label is not None
        line: str = emit("EQU", f"{base_label}{offset_sign(self.offset)}", label)
        return d.format_header(line, self)
