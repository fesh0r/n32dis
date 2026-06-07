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
    """N32 Disasembler reference interface class."""

    @abstractmethod
    def make_indexdata(self, address: int, size: int = 1, address2: int | None = None, name: str | None = None) -> None:
        """Make an indexdata definition for address.

        :param address: referenced address
        :type address: int
        :param size: count of data
        :type size: int, optional
        :param address2: actual address of data
        :type address2: int, optional
        :param name: label name
        :type name: str, optional
        """
        ...

    @abstractmethod
    def make_fstring(self, address: int, name: str | None = None) -> int:
        """Make a fstring at address.

        :param address: address
        :type address: int
        :param name: label name
        :type name: str, optional
        :return: length
        :rtype: int
        """
        ...

    @abstractmethod
    def make_gen_data(self, size: str, address: int, count: int = 1) -> int:
        """Make a data classification based on gen operand size.

        :param size: operand size
        :type size: str
        :param address: target address
        :type address: int
        :param count: count
        :type count: int, optional
        :return: length of classification
        :rtype: int
        """
        ...

    @abstractmethod
    def get_index_data(self, address: int) -> IndexData | None:
        """Get IndexData for address.

        :param address: address
        :type address: int
        :return: index data
        :rtype: IndexData|None
        """
        ...

    @abstractmethod
    def get_ext_address(self, ext_no: int, offset: int) -> int | None:
        """Get address for given ext_no and offset.

        :param ext_no: ext_no
        :type ext_no: int
        :param offset: ext_no offset
        :type offset: int
        :return: address
        :rtype: int|None
        """
        ...

    @abstractmethod
    def get_ext_label(self, ext_no: int) -> str | None:
        """Get label for given ext_no.

        :param ext_no: ext_no
        :type ext_no: int
        :return: label
        :rtype: str|None
        """
        ...

    @abstractmethod
    def get_sb_address(self, offset: int) -> int | None:
        """Get address for given SB offset.

        :param offset: SB offset
        :type offset: int
        :return: address
        :rtype: int|None
        """
        ...

    @abstractmethod
    def get_sb_label(self) -> str | None:
        """Get label for SB.

        :return: label
        :rtype: str|None
        """
        ...


class N32DisDataABC(DisDataABC, ABC):
    """N32DisDataABC abstract base class."""

    @abstractmethod
    def get_ext_address(self, ext_no: int, offset: int) -> int | None:
        """Get address for given ext_no and offset.

        :param ext_no: ext_no
        :type ext_no: int
        :param offset: ext_no offset
        :type offset: int
        :return: address
        :rtype: int|None
        """
        ...

    @abstractmethod
    def get_ext_label(self, ext_no: int) -> str | None:
        """Get label for given ext_no.

        :param ext_no: ext_no
        :type ext_no: int
        :return: label
        :rtype: str|None
        """
        ...

    @abstractmethod
    def get_sb_address(self, offset: int) -> int | None:
        """Get address for given SB offset.

        :param offset: SB offset
        :type offset: int
        :return: address
        :rtype: int|None
        """
        ...

    @abstractmethod
    def get_sb_label(self) -> str | None:
        """Get label for SB.

        :return: label
        :rtype: str|None
        """
        ...
