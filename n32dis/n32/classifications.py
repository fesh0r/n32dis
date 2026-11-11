"""N32 Classification classes."""

from typing import TYPE_CHECKING, override

from n32dis.base import DataDir, DisError
from n32dis.classifications import ByteCf, DataCfBase
from n32dis.n32.base import N32DisRefABC
from n32dis.util import chunk_bytes, cn, emit

if TYPE_CHECKING:
    from n32dis.base import DisRefABC


class SvcNumCf(ByteCf):
    """SvcNum Cf class."""

    def __init__(self) -> None:
        """Initialise SvcNumCf."""
        super().__init__(l=1)
        self.svc: int | None = None
        """SVC number."""
        self.svc_label: str | None = None
        """SVC name."""
        self._next_pc: int | None = None
        """Next PC."""

    def next_pc(self, address: int, d: DisRefABC) -> list[int | None]:
        """Get list of possible next pc addresses.

        :param address: instruction address
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: list of next pc addresses
        :rtype: list[int|None]
        """
        _ = address
        _ = d
        return [self._next_pc]

    @override
    def update_references(self, address: int, d: DisRefABC) -> None:
        """Update references for classification.

        :param address: address of classification
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        """
        super().update_references(address, d)
        assert isinstance(d, N32DisRefABC)
        svc: int = d.get_byte(address)
        label: str = d.make_constant(svc, name=d.get_svc(svc))
        self.svc = svc
        self.svc_label = label
        self._next_pc = d.sub_callback(label, address + self.length)

    @override
    def emit(self, address: int, d: DisRefABC) -> list[str]:
        """Get string lines for classification.

        :param address: address
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: list of lines of classification
        :rtype: list[str]
        """
        out: list[str] = []
        directive: str | None = d.get_data_directive(DataDir.DATA, self.width)
        if directive is None:
            msg = "Invalid data directive"
            raise DisError(msg)
        b: bytes = d.get_bytes(address, self.length)
        assert self.svc is not None
        svc: str = str(self.svc)
        if self.svc_label:
            svc = self.svc_label
        line: str = emit(directive, svc)
        out.extend(d.format_line(address, line, b, cf=self))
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
        self.case_address: int = a
        """Address of CASE Opcode."""
        self.targets: list[int] = []
        """Target addresses."""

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

    def next_pc(self, address: int, d: DisRefABC) -> list[int | None]:
        """Get list of possible next pc addresses.

        :param address: instruction address
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: list of next pc addresses
        :rtype: list[int|None]
        """
        _ = address
        _ = d
        out: list[int | None] = [None]
        out.extend(self.targets)
        return out

    @override
    def update_references(self, address: int, d: DisRefABC) -> None:
        """Update references for classification.

        :param address: address of classification
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        """
        _ = address
        _ = d
        assert self.case_address is not None
        b: bytes
        for b in chunk_bytes(d.get_bytes(address, self.length), self.width):
            val: int = int.from_bytes(b, byteorder="little", signed=True)
            target: int = val + self.case_address
            self.targets.append(target)

    @override
    def emit(self, address: int, d: DisRefABC) -> list[str]:
        """Get string lines for classification.

        :param address: address
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: list of lines of classification
        :rtype: list[str]
        """
        msg: str
        out: list[str] = []
        directive: str | None = d.get_data_directive(DataDir.DATA, self.width)
        if directive is None:
            msg = "Invalid data directive"
            raise DisError(msg)
        case_label: str | None = d.get_label(self.case_address)
        assert case_label is not None
        i: int
        b: bytes
        for i, b in enumerate(chunk_bytes(d.get_bytes(address, self.length), self.width)):
            label: str | None = d.get_label(self.targets[i])
            assert label is not None
            line: str = emit(directive, f"{label}-{case_label}")
            if i == 0:
                out.extend(d.format_line(address + i * self.width, line, b, cf=self))
            else:
                out.extend(d.format_line(address + i * self.width, line, b))
        return out
