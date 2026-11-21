"""Label classes."""

import re
from operator import attrgetter, itemgetter
from typing import TYPE_CHECKING, NamedTuple, override

from n32dis.base import DisError, MemorySpaceABC, RefType
from n32dis.util import offset_sign

if TYPE_CHECKING:
    from n32dis.base import DisRefABC

_REF_PRIORITY: dict[RefType, int] = {
    RefType.JSR: 100,
    RefType.JUMP: 50,
    RefType.DATA: 20,
    RefType.UNNAMED: 0,
}


class LabelError(DisError):
    """Label exception."""


class LabelRef(NamedTuple):
    """namedtuple of label reference."""

    a: int | None
    t: RefType


class LabelStore:
    """LabelStore class."""

    def __init__(self, *, mem: MemorySpaceABC) -> None:
        """Initialise LabelStore."""
        self._mem: MemorySpaceABC = mem
        """Memory space instance."""
        self._labels: dict[int, Label] = {}
        """Dict of labels per address."""
        self._label_address: dict[str, int] = {}
        """Dict of label addresses keyed by name, used for exact duplicate check."""
        self._names: set[str] = set()
        """Set of used names."""
        self._finalised: bool = False
        """Have labels been finalised?"""

    def has_label(self, address: int) -> bool:
        """Check if label exists for address.

        :param address: label address
        :type address: int
        :return: label exists
        :rtype: bool
        """
        return address in self._labels

    def get_name(self, address: int) -> str | None:
        """Get first label name for address.

        :param address: label address
        :type address: int
        :return: first label at address
        :rtype: str|None
        """
        msg: str
        if not self._finalised:
            msg = "Labels not finalised"
            raise LabelError(msg)
        try:
            return self._labels[address].name
        except KeyError:
            return None

    def get_all_names(self, address: int) -> list[str]:
        """Get all label names for address.

        :param address: label address
        :type address: int
        :return: list of labels at address
        :rtype: list[str]
        """
        msg: str
        if not self._finalised:
            msg = "Labels not finalised"
            raise LabelError(msg)
        try:
            return self._labels[address].all_names
        except KeyError:
            return []

    def get_label_constants(self) -> list[Label]:
        """Get all labels not defined inline.

        :return: list of labels
        :rtype: list[Label]
        """
        msg: str
        if not self._finalised:
            msg = "Labels not finalised"
            raise LabelError(msg)
        address: int
        label_constants: list[Label] = []
        for address in sorted(self._labels):
            label: Label = self._labels[address]
            if label.is_referenced() and not self._mem.data_valid(address):
                label_constants.append(label)
        return label_constants

    def get_offset_labels(self, address: int) -> list[Label]:
        """Get all offset labels for address.

        :param address: address
        :type address: int
        :return: list of labels
        :rtype: list[Label]
        """
        msg: str
        if not self._finalised:
            msg = "Labels not finalised"
            raise LabelError(msg)
        try:
            return self._labels[address].offset_labels
        except KeyError:
            return []

    def add_name(self, name: str) -> None:
        """Add a used name.

        :param name: name to add
        :type name: str
        """
        msg: str
        if self._finalised:
            msg = "Labels already finalised"
            raise LabelError(msg)
        if name == "":
            msg = "Empty name"
            raise LabelError(msg)
        if name in self._names:
            msg = f"Name already in use: {name!r}"
            raise LabelError(msg)
        self._names.add(name)

    def add_label(self, address: int, name: str, *, auto: bool = False) -> None:
        """Add label name to address.

        :param address: label address
        :type address: int
        :param name: label name
        :type name: str
        :param auto: label is auto-generated
        :type auto: bool, optional
        """
        msg: str
        if self._finalised:
            msg = "Labels already finalised"
            raise LabelError(msg)
        if not self._mem.label_valid(address):
            msg = f"Invalid label address: 0x{address:04X}"
            raise IndexError(msg)
        if name == "":
            msg = "Empty name for label"
            raise LabelError(msg)
        old_address: int | None = self._label_address.get(name)
        if old_address is not None and old_address != address:
            msg = f"Duplicate label name: {name!r}"
            raise LabelError(msg)
        if re.fullmatch(r"^[jsl]_.+$", name) is not None:
            msg = f"Generated name used for label: {name!r}"
            raise LabelError(msg)
        if old_address is None:
            self.add_name(name)
        if address not in self._labels:
            self._labels[address] = Label(address)
        self._labels[address].add_name(name, auto=auto)
        self._label_address[name] = address

    def add_reference(self, address: int, ref_type: RefType, ref_address: int | None = None) -> None:
        """Add reference to address.

        :param address: reference address
        :type address: int
        :param ref_type: reference type
        :type ref_type: RefType
        :param ref_address: source address
        :type ref_address: int, optional
        """
        msg: str
        if self._finalised:
            msg = "Labels already finalised"
            raise LabelError(msg)
        if not self._mem.label_valid(address):
            msg = f"Invalid label address: 0x{address:04X}"
            raise IndexError(msg)
        if address not in self._labels:
            self._labels[address] = Label(address)
        self._labels[address].add_reference(ref_type, ref_address)

    def add_offset_label(self, address: int, base: int, name: str | None = None, *, auto: bool = False) -> None:
        """Add offset label to address.

        :param address: label address
        :type address: int
        :param base: base address
        :type base: int
        :param name: label name
        :type name: str, optional
        :param auto: label is auto-generated
        :type auto: bool, optional
        """
        msg: str
        if self._finalised:
            msg = "Labels already finalised"
            raise LabelError(msg)
        if not self._mem.label_valid(address):
            msg = f"Invalid label address: 0x{address:04X}"
            raise IndexError(msg)
        if not self._mem.label_valid(base):
            msg = f"Invalid base address: 0x{base:04X}"
            raise IndexError(msg)
        if name is not None:
            self.add_label(address, name, auto=auto)
        if address not in self._labels:
            self._labels[address] = Label(address)
        self.add_reference(base, RefType.DATA, address)
        label: Label = self._labels[address]
        base_label: Label = self._labels[base]
        label.set_base(base_label)
        base_label.add_offset_label(label)

    def finalise_labels(self, d: DisRefABC) -> None:
        """Finalise all labels.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        self._finalised = True
        label: Label
        for label in self._labels.values():
            label.finalise_label(d)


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
        self._name: str | None = None
        """Finalised name for label."""
        self._finalised: bool = False
        """Has label been finalised?"""
        self.base: Label | None = None
        """Base label if offset."""
        self._offset_labels: dict[int, Label] = {}
        """Dict of offset labels that have this label as a base, by address."""

    @override
    def __repr__(self) -> str:
        return f"Label(address={self.address})"

    @override
    def __str__(self) -> str:
        return (
            f"Label address:0x{self.address:04X} name:{self._name!r} "
            f"references:{len(self.references)} names:{len(self.names)}"
        )

    @property
    def value(self) -> int | str:
        """Get address/value for label.

        :return: address/value
        :rtype: int|str
        """
        if self.base is not None:
            offset: int = self.address - self.base.address
            return f"{self.base.name}{offset_sign(offset)}"
        return self.address

    @property
    def name(self) -> str | None:
        """Get finalised name for label.

        :return: label name
        :rtype: str|None
        """
        msg: str
        if not self._finalised:
            msg = "Label not finalised"
            raise LabelError(msg)
        return self._name

    @property
    def all_names(self) -> list[str]:
        """Get all names for label.

        :return: list of label names
        :rtype: list[str]
        """
        msg: str
        if not self._finalised:
            msg = "Label not finalised"
            raise LabelError(msg)
        return self._sort_names()

    @property
    def offset_labels(self) -> list[Label]:
        """Get all offset labels referencing label.

        :return: list of labels
        :rtype: list[Label]
        """
        return sorted(self._offset_labels.values(), key=attrgetter("address"))

    def set_base(self, base: Label) -> None:
        """Set base label for offset label.

        :param base: base label
        :type base: Label
        """
        msg: str
        if self.base is not None:
            if base is not self.base:
                msg = "Label base already set"
                raise LabelError(msg)
        if base is self:
            msg = "Can't set self as label base"
            raise LabelError(msg)
        self.base = base

    def add_offset_label(self, label: Label) -> None:
        """Add an offset label.

        :param label: offset label
        :type label: Label
        """
        msg: str
        if label.base is not self:
            msg = "Invalid offset label"
            raise LabelError(msg)
        self._offset_labels[label.address] = label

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

    def finalise_label(self, d: DisRefABC) -> None:
        """Finalise label.

        :param d: disassembler instance
        :type d: DisRefABC
        """
        msg: str
        if self._finalised:
            msg = "Label already finalised"
            raise LabelError(msg)
        if not self.names and self.ref_types:
            ref_types: list[RefType] = self._sort_ref_types()
            if ref_types[0] != RefType.UNNAMED:
                name: str | None = d.generate_label(self.address, ref_types[0])
                if name is None or name == "":
                    msg = "Got empty label from generate_label"
                    raise LabelError(msg)
                self.add_name(name, auto=True)
        names: list[str] = self._sort_names()
        if names:
            self._name = names[0]
        self._finalised = True

    def _sort_names(self) -> list[str]:
        """Sort names by priority.

        :return: sorted list of names
        :rtype: list[str]
        """
        names: list[tuple[str, int]] = list(self.names.items())
        names.sort(key=itemgetter(1), reverse=True)
        return [n for n, _ in names]

    def _sort_ref_types(self) -> list[RefType]:
        """Sort ref_types by priority.

        :return sorted list of ref_types
        :rtype: list[RefType]
        """
        ref_types: list[tuple[int, RefType]] = [(_REF_PRIORITY[r], r) for r in self.ref_types]
        ref_types.sort(reverse=True)
        return [r for _, r in ref_types]
