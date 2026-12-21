"""Classification classes."""

from abc import ABC
from typing import TYPE_CHECKING, override

from n32dis.base import CfABC, DataDir, DisError, RefType
from n32dis.classification import CfError
from n32dis.formatter import flt_fmt
from n32dis.util import chunk_bytes, cn, emit, int_from_bytes, round_down

if TYPE_CHECKING:
    from n32dis.base import AsmABC, DisRefABC, Fmt, RelocABC


class CfBase(CfABC, ABC):
    """Cf base class."""

    def __init__(self, l: int) -> None:
        """Initialise CfBase.

        :param l: length of classification in bytes
        :type l: int
        """
        if l <= 0:
            msg = f"Invalid classification length: {l}"
            raise CfError(msg)
        self._length: int = l
        """Length of classification in bytes."""
        self._address: int | None = None
        """Address of classification."""
        self._finalised: bool = False
        """Has classification been finalised?"""

    @property
    @override
    def length(self) -> int:
        """Get length of classification.

        :return: length in bytes of classification
        :rtype: int
        """
        return self._length

    @override
    def set_address(self, address: int) -> None:
        """Set address of classification.

        :param address: address of classification
        :type address: int
        """
        self._address = address

    @override
    def update_references(self, d: DisRefABC) -> None:
        """Update references for classification.

        :param d: disassembler instance
        :type d: DisRefABC
        """

    @override
    def finalise(self, d: DisRefABC) -> None:
        """Finalise target and label.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        self._finalised = True

    @property
    def default_fmt(self) -> Fmt | None:
        """Get default data formatter for Cf.

        :return: formatter
        :rtype: Fmt|None
        """
        return None

    def fmt(self, b: bytes, d: AsmABC, *, padded: bool = False) -> str:
        """Call formatter for data.

        :param b: value bytes
        :type b: bytes
        :param d: assembler instance
        :type d: AsmABC
        :param padded: pad output
        :type padded: bool, optional
        :return: formatted data
        :rtype: str
        """
        assert self._address is not None
        fmt: Fmt = d.get_fmt(self._address, default=self.default_fmt)
        return fmt(b, d, padded=padded)


class DataCfBase(CfBase):
    """Data Cf base class."""

    def __init__(self, l: int, w: int) -> None:
        """Initialise DataCf.

        :param l: length of data in bytes
        :type l: int
        :param w: width of data element in bytes
        :type w: int
        """
        msg: str
        if w not in {1, 2, 4, 8}:
            msg = f"Invalid data width: {w}"
            raise CfError(msg)
        if l <= 0:
            msg = f"Invalid data length: {l}"
            raise CfError(msg)
        if l % w != 0:
            msg = f"Data length not multiple of width: {l}"
            raise CfError(msg)
        super().__init__(l)
        self.width: int = w
        """Width of classification element in bytes."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self.length},w={self.width})"

    @override
    def __eq__(self, value: object, /) -> bool:
        if type(self) is not type(value):
            return NotImplemented
        if not isinstance(value, DataCfBase):
            return NotImplemented
        return (self.width, self.length) == (value.width, value.length)

    @override
    def __hash__(self) -> int:
        return hash((type(self), self.width, self.length))

    @override
    def emit(self, d: AsmABC) -> list[str]:
        """Get string lines for classification.

        :param d: assembler instance
        :type d: AsmABC
        :return: list of lines of classification
        :rtype: list[str]
        """
        assert self._address is not None
        assert self._finalised
        msg: str
        directive: str | None
        b: bytes
        line: str
        out: list[str] = []
        cnt: int = self.length // self.width
        t: int | None = d.config.repeat_data_threshold
        if t is not None and cnt >= t:
            b = d.get_bytes(self._address, self.length)
            if directive := d.get_data_directive(DataDir.REPEATD, self.width):
                v: bytes = b[: self.width]
                if b.count(v) == cnt:
                    val: str = self.fmt(v, d)
                    line = emit(directive, f"{cnt}, {val}")
                    out.extend(d.format_line(self._address, line, b, cf=self))
                    return out
            if directive := d.get_data_directive(DataDir.REPEAT, self.width):
                if b.count(0) == self.length:
                    line = emit(directive, f"{cnt}")
                    out.extend(d.format_line(self._address, line, b, cf=self))
                    return out
        directive = d.get_data_directive(DataDir.DATA, self.width)
        if directive is None:
            msg = "Invalid data directive"
            raise DisError(msg)
        bytes_per_line: int = round_down(d.config.bytes_per_line, self.width)
        i: int
        for i, b in enumerate(chunk_bytes(d.get_bytes(self._address, self.length), bytes_per_line)):
            address: int = self._address + i * bytes_per_line
            vals: list[str] = [self.fmt(v, d, padded=True) for v in chunk_bytes(b, self.width)]
            line = emit(directive, ", ".join(vals))
            if i == 0:
                out.extend(d.format_line(address, line, b, cf=self))
            else:
                out.extend(d.format_line(address, line, b))
        return out


class ByteCf(DataCfBase):
    """Byte Cf class."""

    def __init__(self, l: int) -> None:
        """Initialise ByteCf.

        :param l: length of data in bytes
        :type l: int
        """
        super().__init__(l, w=1)

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self.length})"


class WordCf(DataCfBase):
    """Word Cf class."""

    def __init__(self, l: int) -> None:
        """Initialise WordCf.

        :param l: length of data in bytes
        :type l: int
        """
        super().__init__(l, w=2)

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self.length})"


class DWordCf(DataCfBase):
    """DWord Cf class."""

    def __init__(self, l: int) -> None:
        """Initialise DWordCf.

        :param l: length of data in bytes
        :type l: int
        """
        super().__init__(l, w=4)

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self.length})"


class FloatCfBase(DataCfBase):
    """Base of Float Cf classes."""

    @property
    @override
    def default_fmt(self) -> Fmt | None:
        """Get default data formatter for Cf.

        :return: formatter
        :rtype: Fmt|None
        """
        return flt_fmt

    @override
    def emit(self, d: AsmABC) -> list[str]:
        """Get string lines for classification.

        :param d: assembler instance
        :type d: AsmABC
        :return: list of lines of classification
        :rtype: list[str]
        """
        assert self._address is not None
        assert self._finalised
        msg: str
        out: list[str] = []
        directive: str | None = d.get_data_directive(DataDir.FLOAT, self.width)
        if directive is None:
            msg = "Invalid data directive"
            raise DisError(msg)
        bytes_per_line: int = round_down(d.config.bytes_per_line, self.width)
        i: int
        b: bytes
        for i, b in enumerate(chunk_bytes(d.get_bytes(self._address, self.length), bytes_per_line)):
            address: int = self._address + i * bytes_per_line
            vals: list[str] = [self.fmt(v, d) for v in chunk_bytes(b, self.width)]
            line: str = emit(directive, ", ".join(vals))
            if i == 0:
                out.extend(d.format_line(address, line, b, cf=self))
            else:
                out.extend(d.format_line(address, line, b))
        return out


class FloatCf(FloatCfBase):
    """Float Cf class."""

    def __init__(self, l: int) -> None:
        """Initialise FloatCf.

        :param l: length of data in bytes
        :type l: int
        """
        super().__init__(l, w=4)

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self.length})"


class DoubleCf(FloatCfBase):
    """Double Cf class."""

    def __init__(self, l: int) -> None:
        """Initialise DoubleCf.

        :param l: length of data in bytes
        :type l: int
        """
        super().__init__(l, w=8)

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self.length})"


class StringCf(CfBase):
    """String Cf class."""

    def __init__(self, l: int) -> None:
        """Initialise StringCf.

        :param l: length of string in bytes
        :type l: int
        """
        msg: str
        if l == 0:
            msg = "String empty"
            raise CfError(msg)
        super().__init__(l)

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self.length})"

    @override
    def __eq__(self, value: object, /) -> bool:
        if type(self) is not type(value):
            return NotImplemented
        if not isinstance(value, StringCf):
            return NotImplemented
        return self.length == value.length

    @override
    def __hash__(self) -> int:
        return hash((type(self), self.length))

    @override
    def emit(self, d: AsmABC) -> list[str]:
        """Get string lines for classification.

        :param d: assembler instance
        :type d: AsmABC
        :return: list of lines of classification
        :rtype: list[str]
        """
        assert self._address is not None
        assert self._finalised
        msg: str
        out: list[str] = []
        b: bytes = d.get_bytes(self._address, self.length)
        directive: str | None = d.get_data_directive(DataDir.STRING)
        if directive is None:
            msg = "Invalid data directive"
            raise DisError(msg)
        line: str = emit(directive, d.format_string(b))
        out.extend(d.format_line(self._address, line, b, cf=self))
        return out


class PStringCf(StringCf):
    """PStringCf Cf class."""

    @override
    def update_references(self, d: DisRefABC) -> None:
        """Update references for classification.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        assert self._address is not None
        msg: str
        super().update_references(d)
        length: int = d.get_byte(self._address)
        if length != self.length - 1:
            msg = f"Invalid PString length: {length} != {self.length - 1}"
            raise DisError(msg)

    @override
    def emit(self, d: AsmABC) -> list[str]:
        """Get string lines for classification.

        :param d: assembler instance
        :type d: AsmABC
        :return: list of lines of classification
        :rtype: list[str]
        """
        assert self._address is not None
        assert self._finalised
        msg: str
        out: list[str] = []
        b: bytes = d.get_bytes(self._address, self.length)
        directive: str | None = d.get_data_directive(DataDir.STRING)
        if directive is None:
            msg = "Invalid data directive"
            raise DisError(msg)
        line: str = emit(directive, d.format_string(b, is_pstring=True))
        out.extend(d.format_line(self._address, line, b, cf=self))
        return out


class UninitCfBase(DataCfBase):
    """Base Uninit Cf class."""

    @override
    def emit(self, d: AsmABC) -> list[str]:
        """Get string lines for classification.

        :param d: assembler instance
        :type d: AsmABC
        :return: list of lines of classification
        :rtype: list[str]
        """
        assert self._address is not None
        assert self._finalised
        msg: str
        out: list[str] = []
        b: bytes = d.get_bytes(self._address, self.length)
        directive: str | None = d.get_data_directive(DataDir.UNINIT, self.width)
        if directive is None:
            msg = "Invalid data directive"
            raise DisError(msg)
        line: str = emit(directive, str(self.length // self.width))
        out.extend(d.format_line(self._address, line, b, cf=self))
        return out


class ByteUninitCf(UninitCfBase):
    """Byte Uninit Cf class."""

    def __init__(self, l: int) -> None:
        """Initialise ByteUninitCf.

        :param l: length of uninited data in bytes
        :type l: int
        """
        super().__init__(l, w=1)

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self.length})"


class WordUninitCf(UninitCfBase):
    """Word Uninit Cf class."""

    def __init__(self, l: int) -> None:
        """Initialise WordUninitCf.

        :param l: length of uninited data in bytes
        :type l: int
        """
        super().__init__(l, w=2)

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self.length})"


class DWordUninitCf(UninitCfBase):
    """DWord Uninit Cf class."""

    def __init__(self, l: int) -> None:
        """Initialise DWordUninitCf.

        :param l: length of uninited data in bytes
        :type l: int
        """
        super().__init__(l, w=4)

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self.length})"


class FloatUninitCf(DWordUninitCf):
    """Float Uninit Cf class."""

    def __init__(self, l: int) -> None:
        """Initialise FloatUninitCf.

        :param l: length of uninited data in bytes
        :type l: int
        """
        super().__init__(l)

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self.length})"


class DoubleUninitCf(DWordUninitCf):
    """Double Uninit Cf class."""

    def __init__(self, l: int) -> None:
        """Initialise DoubleUninitCf.

        :param l: length of uninited data in bytes
        :type l: int
        """
        super().__init__(l)

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self.length})"


class SkipCf(CfBase):
    """Skip Cf class."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self.length})"

    @override
    def emit(self, d: AsmABC) -> list[str]:
        """Get string lines for classification.

        :param d: assembler instance
        :type d: AsmABC
        :return: list of lines of classification
        :rtype: list[str]
        """
        return []


class AlignCf(CfBase):
    """Align Cf class."""

    def __init__(self, l: int, w: int) -> None:
        """Initialise AlignCf.

        :param l: length of classification in bytes
        :type l: int
        :param w: alignment width
        :type w: int
        """
        msg: str
        if w < 2 or (w & (w - 1)) != 0:
            msg = f"Invalid align width: {w}"
            raise CfError(msg)
        if l >= w:
            msg = f"Align too long: {l} >= {w}"
            raise CfError(msg)
        super().__init__(l)
        self.width: int = w
        """Alignment width."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self.length},w={self.width})"

    @override
    def __eq__(self, value: object, /) -> bool:
        if type(self) is not type(value):
            return NotImplemented
        if not isinstance(value, AlignCf):
            return NotImplemented
        return (self.width, self.length) == (value.width, value.length)

    @override
    def __hash__(self) -> int:
        return hash((type(self), self.width, self.length))

    @override
    def update_references(self, d: DisRefABC) -> None:
        """Update references for classification.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        assert self._address is not None
        msg: str
        super().update_references(d)
        end_address: int = self._address + self.length
        if end_address % self.width != 0:
            msg = f"Invalid alignment end: 0x{end_address:04X} % {self.width}"
            raise DisError(msg)

    @override
    def emit(self, d: AsmABC) -> list[str]:
        """Get string lines for classification.

        :param d: assembler instance
        :type d: AsmABC
        :return: list of lines of classification
        :rtype: list[str]
        """
        assert self._address is not None
        assert self._finalised
        msg: str
        out: list[str] = []
        b: bytes = d.get_bytes(self._address, self.length)
        directive: str | None = d.get_data_directive(DataDir.ALIGN)
        if directive is None:
            msg = "Invalid data directive"
            raise DisError(msg)
        line: str = emit(directive, d.get_align_string(self.width))
        out.extend(d.format_line(self._address, line, b, cf=self))
        return out


class RelocCfBase(CfBase):
    """Base Reloc Cf class."""

    def __init__(self, w: int, r: RelocABC) -> None:
        """Initialise RelocCf.

        :param w: width of reloc in bytes
        :type w: int
        :param r: Reloc instance
        :type r: RelocABC
        """
        super().__init__(l=w)
        self.width: int = w
        """Reloc width in bytes."""
        self.reloc: RelocABC = r
        """Reloc instance."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(w={self.width},r={self.reloc!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} {self.reloc}"

    @override
    def __eq__(self, value: object, /) -> bool:
        if type(self) is not type(value):
            return NotImplemented
        if not isinstance(value, RelocCfBase):
            return NotImplemented
        return (self.width, self.reloc) == (value.width, value.reloc)

    @override
    def __hash__(self) -> int:
        return hash((type(self), self.width, self.reloc))

    @override
    def update_references(self, d: DisRefABC) -> None:
        """Update references for classification.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        assert self._address is not None
        super().update_references(d)
        target: int | None = self.reloc.target
        if target is not None:
            ref_type: RefType | None = self.reloc.ref_type
            assert ref_type is not None
            d.add_reference(target, ref_type, self._address)
            if ref_type in (RefType.JSR, RefType.JUMP):
                d.add_entry(target)

    @override
    def finalise(self, d: DisRefABC) -> None:
        """Finalise target and label.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        super().finalise(d)
        self.reloc.finalise(d)

    @override
    def emit(self, d: AsmABC) -> list[str]:
        """Get string lines for classification.

        :param d: assembler instance
        :type d: AsmABC
        :return: list of lines of classification
        :rtype: list[str]
        """
        assert self._address is not None
        assert self._finalised
        out: list[str] = []
        b: bytes = d.get_bytes(self._address, self.length)
        line: str = self.reloc.emit(d)
        out.extend(d.format_line(self._address, line, b, cf=self))
        return out


class DWordRelocCf(RelocCfBase):
    """Reloc Cf class."""

    def __init__(self, r: RelocABC) -> None:
        """Initialise RelocCf.

        :param r: Reloc instance
        :type r: RelocABC
        """
        super().__init__(w=4, r=r)

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(r={self.reloc!r})"


class OffsetDataCf(DataCfBase):
    """OffsetData Cf class."""

    def __init__(self, l: int, w: int, a: int, *, r: RefType = RefType.DATA) -> None:
        """Initialise OffsetDataCf.

        :param l: length of data in bytes
        :type l: int
        :param w: width of data element in bytes
        :type w: int
        :param a: base address
        :type a: int
        :param r: reference type
        :type r: RefType, optional
        """
        super().__init__(l, w)
        self._base: int = a
        """Base address."""
        self.targets: list[int] = []
        """Target addresses."""
        self._base_label: str | None = None
        """Label of base address."""
        self._labels: list[str] = []
        """Target labels."""
        self._ref_type: RefType = r
        """Reference type."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self.length},w={self.width})"

    @override
    def __eq__(self, value: object, /) -> bool:
        if type(self) is not type(value):
            return NotImplemented
        if not isinstance(value, OffsetDataCf):
            return NotImplemented
        return (self.width, self.length) == (value.width, value.length)

    @override
    def __hash__(self) -> int:
        return hash((type(self), self.width, self.length))

    @override
    def update_references(self, d: DisRefABC) -> None:
        """Update references for classification.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        assert self._address is not None
        assert self._base is not None
        d.add_reference(self._base, RefType.DATA, self._address)
        b: bytes
        for b in chunk_bytes(d.get_bytes(self._address, self.length), self.width):
            val: int = int_from_bytes(b, signed=True)
            target: int = val + self._base
            self.targets.append(target)
            d.add_reference(target, self._ref_type, self._address)

    @override
    def finalise(self, d: DisRefABC) -> None:
        """Finalise target and label.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        assert self._base is not None
        super().finalise(d)
        self._base_label = d.get_label(self._base)
        assert self._base_label is not None
        a: int
        for a in self.targets:
            label: str | None = d.get_label(a)
            assert label is not None
            self._labels.append(label)

    @override
    def emit(self, d: AsmABC) -> list[str]:
        """Get string lines for classification.

        :param d: assembler instance
        :type d: AsmABC
        :return: list of lines of classification
        :rtype: list[str]
        """
        assert self._address is not None
        assert self._finalised
        msg: str
        out: list[str] = []
        directive: str | None = d.get_data_directive(DataDir.DATA, self.width)
        if directive is None:
            msg = "Invalid data directive"
            raise DisError(msg)
        assert self._base_label is not None
        i: int
        b: bytes
        for i, b in enumerate(chunk_bytes(d.get_bytes(self._address, self.length), self.width)):
            address: int = self._address + i * self.width
            assert self._labels[i] is not None
            line: str = emit(directive, f"{self._labels[i]}-{self._base_label}")
            if i == 0:
                out.extend(d.format_line(address, line, b, cf=self))
            else:
                out.extend(d.format_line(address, line, b))
        return out


class OffsetJumptableCf(OffsetDataCf):
    """Offset Jumptable Cf class."""

    def __init__(self, l: int, w: int, a: int, *, r: RefType = RefType.JUMP) -> None:
        """Initialise OffsetJumptableCf.

        :param l: length of data in bytes
        :type l: int
        :param w: width of data element in bytes
        :type w: int
        :param a: base address
        :type a: int
        :param r: reference type
        :type r: RefType, optional
        """
        super().__init__(l, w, a, r=r)

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self.length},w={self.width})"

    @override
    def __eq__(self, value: object, /) -> bool:
        if type(self) is not type(value):
            return NotImplemented
        if not isinstance(value, OffsetJumptableCf):
            return NotImplemented
        return (self.width, self.length) == (value.width, value.length)

    @override
    def __hash__(self) -> int:
        return hash((type(self), self.width, self.length))

    def next_pc(self, d: DisRefABC) -> list[int | None]:
        """Get list of possible next pc addresses.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: list of next pc addresses
        :rtype: list[int|None]
        """
        _ = d
        out: list[int | None] = [None]
        out.extend(self.targets)
        return out


class AddressCf(DataCfBase):
    """Address Cf class."""

    def __init__(self, l: int, w: int, *, r: RefType = RefType.DATA) -> None:
        """Initialise AddressCf.

        :param l: length of data in bytes
        :type l: int
        :param w: width of data element in bytes
        :type w: int
        :param r: reference type
        :type r: RefType, optional
        """
        super().__init__(l, w)
        self.targets: list[int] = []
        """Target addresses."""
        self._labels: list[str | None] = []
        """Target labels."""
        self._ref_type: RefType = r
        """Reference type."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self.length},w={self.width})"

    @override
    def __eq__(self, value: object, /) -> bool:
        if type(self) is not type(value):
            return NotImplemented
        if not isinstance(value, AddressCf):
            return NotImplemented
        return (self.width, self.length) == (value.width, value.length)

    @override
    def __hash__(self) -> int:
        return hash((type(self), self.width, self.length))

    @override
    def update_references(self, d: DisRefABC) -> None:
        """Update references for classification.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        assert self._address is not None
        b: bytes
        for b in chunk_bytes(d.get_bytes(self._address, self.length), self.width):
            target: int = int_from_bytes(b)
            self.targets.append(target)
            if d.label_valid(target):
                d.add_reference(target, self._ref_type, self._address)

    @override
    def finalise(self, d: DisRefABC) -> None:
        """Finalise target and label.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        super().finalise(d)
        a: int
        for a in self.targets:
            self._labels.append(d.get_label(a))

    @override
    def emit(self, d: AsmABC) -> list[str]:
        """Get string lines for classification.

        :param d: assembler instance
        :type d: AsmABC
        :return: list of lines of classification
        :rtype: list[str]
        """
        assert self._address is not None
        assert self._finalised
        msg: str
        out: list[str] = []
        directive: str | None = d.get_data_directive(DataDir.DATA, self.width)
        if directive is None:
            msg = "Invalid data directive"
            raise DisError(msg)
        i: int
        b: bytes
        for i, b in enumerate(chunk_bytes(d.get_bytes(self._address, self.length), self.width)):
            address: int = self._address + i * self.width
            value: str
            label: str | None = self._labels[i]
            if label is not None:
                value = label
            else:
                value = self.fmt(b, d)
            line: str = emit(directive, value)
            if i == 0:
                out.extend(d.format_line(address, line, b, cf=self))
            else:
                out.extend(d.format_line(address, line, b))
        return out


class JumptableCf(DataCfBase):
    """Jumptable Cf class."""

    def __init__(self, l: int, w: int, *, r: RefType = RefType.JUMP) -> None:
        """Initialise JumptableCf.

        :param l: length of data in bytes
        :type l: int
        :param w: width of data element in bytes
        :type w: int
        :param r: reference type
        :type r: RefType, optional
        """
        super().__init__(l, w)
        self.targets: list[int] = []
        """Target addresses."""
        self._labels: list[str | None] = []
        """Target labels."""
        self._ref_type: RefType = r
        """Reference type."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self.length},w={self.width})"

    @override
    def __eq__(self, value: object, /) -> bool:
        if type(self) is not type(value):
            return NotImplemented
        if not isinstance(value, JumptableCf):
            return NotImplemented
        return (self.width, self.length) == (value.width, value.length)

    @override
    def __hash__(self) -> int:
        return hash((type(self), self.width, self.length))

    def next_pc(self, d: DisRefABC) -> list[int | None]:
        """Get list of possible next pc addresses.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: list of next pc addresses
        :rtype: list[int|None]
        """
        _ = d
        out: list[int | None] = [None]
        out.extend(self.targets)
        return out
