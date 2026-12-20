"""N32 Classification classes."""

from typing import TYPE_CHECKING, override

from n32dis.base import DataDir, DisError
from n32dis.classifications import ByteCf
from n32dis.n32.base import N32DisRefABC
from n32dis.util import emit

if TYPE_CHECKING:
    from n32dis.base import AsmABC, DisRefABC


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
        directive: str | None = d.get_data_directive(DataDir.DATA, self.width)
        if directive is None:
            msg = "Invalid data directive"
            raise DisError(msg)
        b: bytes = d.get_bytes(self._address, self.length)
        assert self.svc_label is not None
        line: str = emit(directive, self.svc_label)
        out.extend(d.format_line(self._address, line, b, cf=self))
        return out
