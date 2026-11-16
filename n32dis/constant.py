"""Constant classes."""

from typing import TYPE_CHECKING, override

from n32dis.base import ConstantABC, DisError
from n32dis.util import cn, offset_label, offset_sign

if TYPE_CHECKING:
    from n32dis.base import DisRefABC


class Constant(ConstantABC):
    """Constant class."""

    def __init__(self, value: int, *, label: str | None = None) -> None:
        """Initialise new :class:`Constant`.

        :param value: constant offset/value
        :type value: int
        :param label: constant label
        :type label: str, optional
        """
        msg: str
        if label == "":
            msg = "Empty label for constant"
            raise DisError(msg)
        self.value: int = value
        """Constant value."""
        self._label: str | None = label
        """Constant label."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(value={self.value},label={self._label!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} value:{self.value} label:{self.label!r}"

    @property
    @override
    def label(self) -> str | None:
        """Get label for Constant.

        :return: label
        :rtype: str|None
        """
        if self._label is not None:
            return self._label
        return f"const{offset_label(self.value, include_zero=True)}"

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
        line: str = d.emit_constant(label, str(self.value))
        return d.format_header(line, self)


class AddressOffsetConstant(Constant):
    """AddressOffsetConstant class."""

    def __init__(self, value: int, *, base: int, label: str | None = None) -> None:
        """Initialise new :class:`AddressOffsetConstant`.

        :param value: constant offset/value
        :type value: int
        :param base: constant base address
        :type base: int
        :param label: constant label
        :type label: str, optional
        """
        super().__init__(value, label=label)
        self.base: int = base
        """Constant base address."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(value={self.value},base={self.base},label={self._label!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} value:{self.value} base:{self.base} label:{self.label!r}"

    @property
    @override
    def label(self) -> str | None:
        """Get label for Constant.

        :return: label
        :rtype: str|None
        """
        return self._label

    @override
    def emit(self, d: DisRefABC) -> str:
        """Emit string for constant.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: constant line
        :rtype: str
        """
        base_label: str | None = d.get_label(self.base)
        label: str | None = self._label
        if label is None:
            label = d.get_label(self.base + self.value)
        assert base_label is not None
        assert label is not None
        line: str = d.emit_constant(label, f"{base_label}{offset_sign(self.value)}")
        return d.format_header(line, self)
