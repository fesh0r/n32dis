"""Constant classes."""

from typing import TYPE_CHECKING, override

from n32dis.base import ConstantABC, DisError
from n32dis.util import cn, offset_label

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
