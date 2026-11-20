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
        self._value: int = value
        """Constant value."""
        self._label: str | None = label
        """Constant label."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(value={self._value},label={self._label!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} value:{self._value} label:{self.label!r}"

    @property
    @override
    def label(self) -> str:
        """Get label for Constant.

        :return: label
        :rtype: str
        """
        if self._label is not None:
            return self._label
        return f"const{offset_label(self._value, include_zero=True)}"

    @property
    def value(self) -> str:
        """Get value for Constant.

        :return: value
        :rtype: str
        """
        return str(self._value)

    @property
    def directive(self) -> str | None:
        """Get output directive for Constant.

        :return: directive
        :rtype: str|None
        """
        return None

    @override
    def emit(self, d: DisRefABC) -> str:
        """Emit string for constant.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: constant line
        :rtype: str
        """
        line: str = d.emit_constant(self.label, self.value, directive=self.directive)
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
        self._base_label: str | None = None
        """Label for base address."""

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(value={self._value},base={self.base},label={self._label!r})"

    @override
    def __str__(self) -> str:
        return f"{cn(self)} value:{self._value} base:{self.base} label:{self.label!r}"

    @property
    @override
    def label(self) -> str:
        """Get label for Constant.

        :return: label
        :rtype: str
        """
        assert self._label is not None
        return self._label

    @property
    @override
    def value(self) -> str:
        """Get value for Constant.

        :return: value
        :rtype: str
        """
        assert self._base_label is not None
        return f"{self._base_label}{offset_sign(self._value)}"

    @override
    def emit(self, d: DisRefABC) -> str:
        """Emit string for constant.

        :param d: disassembler instance
        :type d: DisRefABC
        :return: constant line
        :rtype: str
        """
        if self._label is None:
            self._label: str | None = d.get_label(self.base + self._value)
        self._base_label = d.get_label(self.base)
        return super().emit(d)
