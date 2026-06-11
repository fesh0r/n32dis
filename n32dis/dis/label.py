"""Label classes."""

from typing import NamedTuple, override

from .base import DisError, RefType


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
        self.names: dict[str, int] = {}
        """Explict names for address."""
        self.label: str | None = None
        """Finalised name for label."""

    @override
    def __repr__(self) -> str:
        return f"Label(address={self.address})"

    @override
    def __str__(self) -> str:
        return f"Label address:0x{self.address:04X} references:{len(self.references)} names:{len(self.names)}"

    def get_label(self) -> str:
        """Get finalised name for label.

        :return: label name
        :rtype: str
        """
        msg: str
        if self.label is None:
            msg = "Label not finalised"
            raise DisError(msg)
        return self.label

    def add_reference(self, t: RefType, a: int | None = None) -> None:
        """Add reference of given address and type.

        :param t: reference type
        :type t: RefType
        :param a: address
        :type a: int, optional
        """
        self.references.add(LabelRef(a, t))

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
