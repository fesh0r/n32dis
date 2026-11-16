"""N32 Classification classes."""

from typing import TYPE_CHECKING, override

from n32dis.base import DataDir, DisError, RefType
from n32dis.classifications import ByteCf, DataCfBase
from n32dis.n32.base import N32DisRefABC
from n32dis.util import chunk_bytes, cn, emit, int_from_bytes

if TYPE_CHECKING:
    from n32dis.base import DisRefABC


class SvcNumCf(ByteCf):
    """SvcNum Cf class."""

    def __init__(self, a: int) -> None:
        """Initialise SvcNumCf.

        :param a: address of SVC opcode
        :type a: int
        """
        super().__init__(l=1)
        self.svc: int | None = None
        """SVC number."""
        self.svc_label: str | None = None
        """SVC name."""
        self._base: int = a
        """Address of SVC opcode."""
        self._next_pc: int | None = None
        """Next PC."""

    def next_pc(self, d: DisRefABC) -> list[int | None]:
        """Get list of possible next pc addresses.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: list of next pc addresses
        :rtype: list[int|None]
        """
        _ = d
        return [self._next_pc]

    @override
    def update_references(self, d: DisRefABC) -> None:
        """Update references for classification.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        assert self._address is not None
        super().update_references(d)
        assert isinstance(d, N32DisRefABC)
        svc: int = d.get_byte(self._address)
        label: str = d.make_constant(svc, name=d.get_svc(svc))
        self.svc = svc
        self.svc_label = label
        self._next_pc = d.sub_callback(label, self._address + self.length)

    @override
    def emit(self, d: DisRefABC) -> list[str]:
        """Get string lines for classification.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: list of lines of classification
        :rtype: list[str]
        """
        assert self._address is not None
        assert self._finalised
        out: list[str] = []
        directive: str | None = d.get_data_directive(DataDir.DATA, self.width)
        if directive is None:
            msg = "Invalid data directive"
            raise DisError(msg)
        b: bytes = d.get_bytes(self._address, self.length)
        assert self.svc_label is not None
        line: str = emit(directive, self.svc_label)
        out.extend(d.format_line(self._address, line, b, cf=self))
        return out


class CaseDataCf(DataCfBase):
    """CaseData Cf class."""

    def __init__(self, l: int, w: int, a: int) -> None:
        """Initialise CaseDataCf.

        :param l: length of data in bytes
        :type l: int
        :param w: width of data element in bytes
        :type w: int
        :param a: address of CASE opcode
        :type a: int
        """
        super().__init__(l, w)
        self._base: int = a
        """Address of CASE Opcode."""
        self.targets: list[int] = []
        """Target addresses."""
        self._base_label: str | None = None
        """Label of CASE Opcode."""
        self._labels: list[str] = []
        """Target labels."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(l={self.length},w={self.width})"

    @override
    def __eq__(self, value: object, /) -> bool:
        if type(self) is not type(value):
            return NotImplemented
        if not isinstance(value, CaseDataCf):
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
        assert self._address is not None
        _ = d
        out: list[int | None] = [None]
        out.extend(self.targets)
        return out

    @override
    def update_references(self, d: DisRefABC) -> None:
        """Update references for classification.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        assert self._address is not None
        _ = d
        b: bytes
        for b in chunk_bytes(d.get_bytes(self._address, self.length), self.width):
            val: int = int_from_bytes(b, signed=True)
            target: int = val + self._base
            self.targets.append(target)
            d.add_reference(target, RefType.JUMP)

    @override
    def finalise(self, d: DisRefABC) -> None:
        """Finalise target and label.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        assert self._address is not None
        super().finalise(d)
        self._base_label = d.get_label(self._base)
        assert self._base_label is not None
        a: int
        for a in self.targets:
            label: str | None = d.get_label(a)
            assert label is not None
            self._labels.append(label)

    @override
    def emit(self, d: DisRefABC) -> list[str]:
        """Get string lines for classification.

        :param d: disassembler instance
        :type d: DisRefABC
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
