"""N32 disassembler base classes."""

from abc import ABC, abstractmethod
from typing import NamedTuple

from n32dis.dis.base import DisDataABC, DisRefABC

ALIGN_STR: dict[int, str] = {
    1: "BYTE",
    2: "WORD",
    4: "DOUBLE",
    8: "QUAD",
}


INDEXSCALE_STR: list[str] = ["B", "W", "D", "Q"]
REG_SIZE: dict[str, int] = {
    "B": 1,
    "W": 2,
    "D": 4,
    "Q": 8,
    "F": 4,
    "L": 8,
}
PROCREG_STR: dict[int, str] = {
    0: "UPSR",
    8: "FP",
    9: "SP",
    10: "SB",
    13: "PSR",
    14: "INTBASE",
    15: "MOD",
}
GENPR_STR: list[str] = ["FP", "SP", "SB", "PC"]
MMUREG_STR: dict[int, str] = {
    0: "BPO0",
    1: "BPR1",
    4: "PF0",
    5: "PF1",
    8: "SC",
    10: "MSR",
    12: "PTB0",
    13: "PTB1",
    15: "EIA",
}


class IndexData(NamedTuple):
    """namedtuple of Gen index data details."""

    size: int
    offset: int


class N32DisRefABC(DisRefABC, ABC):
    """N32 Disassembler reference interface class."""

    @abstractmethod
    def make_abs_constant(self, address: int, *, name: str | None = None) -> str:
        """Make an absolute address constant.

        :param address: address
        :type address: int
        :param name: constant name or None to generate name
        :type name: str, optional
        :return: new constant
        :rtype: str
        """
        ...

    @abstractmethod
    def get_abs_constant(self, address: int) -> str | None:
        """Get absolute address constant for given address.

        :param address: address
        :type address: int
        :return: constant for address
        :rtype: str|None
        """
        ...

    @abstractmethod
    def add_indexdata(self, address: int, size: int, offset: int) -> None:
        """Add an IndexData for address.

        :param address: referenced address
        :type address: int
        :param size: count of data
        :type size: int
        :param offset: offset of data
        :type offset: int
        """
        ...

    @abstractmethod
    def get_indexdata(self, address: int) -> IndexData | None:
        """Get IndexData for address.

        :param address: address
        :type address: int
        :return: index data
        :rtype: IndexData|None
        """
        ...

    @abstractmethod
    def add_indextarget(self, address: int, address2: int) -> None:
        """Add a target override for address.

        :param address: referenced address
        :type address: int
        :param address2: target address
        :type address2: int
        """
        ...

    @abstractmethod
    def get_indextarget(self, address: int) -> int | None:
        """Get target override for address.

        :param address: referenced address
        :type address: int
        :return: target address
        :rtype: int|None
        """
        ...

    @abstractmethod
    def get_ext_address(self, ext_no: int, address: int, offset: int = 0) -> int | None:
        """Get address for given ext_no and offset.

        :param ext_no: ext_no
        :type ext_no: int
        :param address: source address
        :type address: int
        :param offset: ext_no offset
        :type offset: int, optional
        :return: address
        :rtype: int|None
        """
        ...

    @abstractmethod
    def get_ext_label(self, ext_no: int, address: int) -> str | None:
        """Get label for given ext_no.

        :param ext_no: ext_no
        :type ext_no: int
        :param address: source address
        :type address: int
        :return: label
        :rtype: str|None
        """
        ...

    @abstractmethod
    def get_sb_address(self, offset: int, address: int) -> int | None:
        """Get address for given SB offset.

        :param offset: SB offset
        :type offset: int
        :param address: source address
        :type address: int
        :return: address
        :rtype: int|None
        """
        ...

    @abstractmethod
    def get_sb_label(self, address: int) -> str | None:
        """Get label for SB.

        :param address: source address
        :type address: int
        :return: label
        :rtype: str|None
        """
        ...

    @abstractmethod
    def add_svc(self, svc: int, name: str) -> None:
        """Add SVC name.

        :param svc: SVC number
        :type svc: int
        :param name: SVC name
        :type name: str
        """
        ...

    @abstractmethod
    def get_svc(self, svc: int) -> str:
        """Get SVC name.

        :param svc: SVC number
        :type svc: int
        :return: SVC name
        :rtype: str
        """
        ...


class N32DisDataABC(DisDataABC, ABC):
    """N32DisDataABC abstract base class."""

    @abstractmethod
    def make_abs_constant(self, d: DisRefABC, address: int, *, name: str | None = None) -> str:
        """Make an absolute address constant.

        :param d: disassembler instance
        :type d: DisRefABC
        :param address: address
        :type address: int
        :param name: constant name or None to generate name
        :type name: str, optional
        :return: new constant
        :rtype: str
        """
        ...

    @abstractmethod
    def get_abs_constant(self, address: int) -> str | None:
        """Get absolute address constant for given address.

        :param address: address
        :type address: int
        :return: constant for address
        :rtype: str|None
        """
        ...

    @abstractmethod
    def get_ext_address(self, ext_no: int, address: int, d: DisRefABC, offset: int = 0) -> int | None:
        """Get address for given ext_no and offset.

        :param ext_no: ext_no
        :type ext_no: int
        :param address: source address
        :type address: int
        :param d: disassembler reference
        :type d: DisRefABC
        :param offset: ext_no offset
        :type offset: int, optional
        :return: address
        :rtype: int|None
        """
        ...

    @abstractmethod
    def get_ext_label(self, ext_no: int, address: int, d: DisRefABC) -> str | None:
        """Get label for given ext_no.

        :param ext_no: ext_no
        :type ext_no: int
        :param address: source address
        :type address: int
        :param d: disassembler reference
        :type d: DisRefABC
        :return: label
        :rtype: str|None
        """
        ...

    @abstractmethod
    def get_sb_address(self, offset: int, address: int, d: DisRefABC) -> int | None:
        """Get address for given SB offset.

        :param offset: SB offset
        :type offset: int
        :param address: source address
        :type address: int
        :param d: disassembler reference
        :type d: DisRefABC
        :return: address
        :rtype: int|None
        """
        ...

    @abstractmethod
    def get_sb_label(self, address: int, d: DisRefABC) -> str | None:
        """Get label for SB.

        :param address: source address
        :type address: int
        :param d: disassembler reference
        :type d: DisRefABC
        :return: label
        :rtype: str|None
        """
        ...
