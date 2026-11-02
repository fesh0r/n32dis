"""Label classes."""

from operator import itemgetter
from typing import TYPE_CHECKING, NamedTuple, override

from n32dis.base import DisError, RefType

if TYPE_CHECKING:
    from n32dis.base import DisRefABC

_REF_PRIORITY: dict[RefType, int] = {
    RefType.JSR: 100,
    RefType.JUMP: 50,
    RefType.DATA: 20,
    RefType.UNNAMED: 0,
}


class LabelRef(NamedTuple):
    """namedtuple of label reference."""

    a: int | None
    t: RefType


class Label:
    """Label class."""

    def __init__(self, address: int) -> None:
        """Initialise Label.

        :param address: label address
        :type address: int
        """
        self.address: int = address
        """Label address."""
        self.references: set[LabelRef] = set()
        """References to address."""
        self.ref_types: set[RefType] = set()
        """Types of reference to address."""
        self.names: dict[str, int] = {}
        """Explict names for address."""
        self.label: str | None = None
        """Finalised name for label."""
        self.finalised: bool = False
        """Has label been finalised?"""

    @override
    def __repr__(self) -> str:
        return f"Label(address={self.address})"

    @override
    def __str__(self) -> str:
        return (
            f"Label address:0x{self.address:04X} label:{self.label!r} "
            f"references:{len(self.references)} names:{len(self.names)}"
        )

    def add_reference(self, t: RefType, a: int | None = None) -> None:
        """Add reference of given address and type.

        :param t: reference type
        :type t: RefType
        :param a: address
        :type a: int, optional
        """
        self.references.add(LabelRef(a, t))
        self.ref_types.add(t)

    def is_referenced(self) -> bool:
        """Return if this label is referenced.

        :return: label has references
        :rtype: bool
        """
        return len(self.references) > 0

    def add_name(self, n: str, *, auto: bool = False) -> None:
        """Add explict name to label.

        :param n: name
        :type n: str
        :param auto: name is auto-generated
        :type auto: bool, optional
        """
        p: int = 0 if auto else 100
        old_p: int = self.names.get(n, -100)
        if p > old_p:
            self.names[n] = p

    def get_label(self) -> str | None:
        """Get finalised name for label.

        :return: label name
        :rtype: str|None
        """
        msg: str
        if not self.finalised:
            msg = "Label not finalised"
            raise DisError(msg)
        return self.label

    def get_all_labels(self) -> list[str]:
        """Get all names for label.

        :return: list of label names
        :rtype: list[str]
        """
        msg: str
        if not self.finalised:
            msg = "Label not finalised"
            raise DisError(msg)
        return self._sort_names()

    def finalise_label(self, d: DisRefABC) -> None:
        """Finalise label.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        msg: str
        if self.finalised:
            msg = "Label already finalised"
            raise DisError(msg)
        if not self.names and self.ref_types:
            ref_types: list[RefType] = self._sort_ref_types()
            if ref_types[0] != RefType.UNNAMED:
                self.add_name(d.generate_label(self.address, ref_types[0]), auto=True)
        names: list[str] = self._sort_names()
        if names:
            self.label = names[0]
        self.finalised = True

    def _sort_names(self) -> list[str]:
        """Sort names by priority and name.

        :return: sorted list of names
        :rtype: list[str]
        """
        names: list[tuple[str, int]] = list(self.names.items())
        names.sort(key=itemgetter(1), reverse=True)
        names.sort(key=itemgetter(0))
        return [n for n, _ in names]

    def _sort_ref_types(self) -> list[RefType]:
        """Sort ref_types by priority.

        :return sorted list of ref_types
        :rtype: list[RefType]
        """
        ref_types: list[tuple[int, RefType]] = [(_REF_PRIORITY[r], r) for r in self.ref_types]
        ref_types.sort(reverse=True)
        return [r for _, r in ref_types]
