"""Classification store and handling."""

from typing import TYPE_CHECKING

from n32dis.base import CfABC, DisError, InsideCf

if TYPE_CHECKING:
    from n32dis.base import MemorySpaceABC

INSIDE_CF: InsideCf = InsideCf("INSIDE_CF")
"""Sentinel value for flagging we are inside a Cf."""


class CfError(DisError):
    """Classification exception."""


class CfStore:
    """Class for storing Cf instances."""

    def __init__(self, *, mem: MemorySpaceABC) -> None:
        """Initialise CfStore."""
        self._mem: MemorySpaceABC = mem
        """Memory space instance."""
        self._cf: dict[int, CfABC | InsideCf] = {}
        """Dict of classifications."""

    def add_cf(self, address: int, c: CfABC) -> None:
        """Add classification to given address.

        :param address: address of classification
        :type address: int
        :param c: classification
        :type c: CfABC
        """
        msg: str
        self._mem.check_data_valid(address)
        if self.has_cf(address, c.length):
            old_c: CfABC | InsideCf | None = self._cf.get(address)
            if isinstance(old_c, CfABC):
                if c == old_c:
                    # duplicate classification, ignore
                    return
            msg = f"Already classified: 0x{address:04X}"
            raise CfError(msg)
        self._cf[address] = c
        i: int
        for i in range(1, c.length):
            self._cf[address + i] = INSIDE_CF

    def remove_cf(self, address: int) -> None:
        """Remove classification at given address.

        :param address: address of classification
        :type address: int
        """
        msg: str
        self._mem.check_data_valid(address)
        old_c: CfABC | InsideCf | None = self._cf.get(address)
        if not isinstance(old_c, CfABC):
            msg = f"Not classified: 0x{address:04X}"
            raise CfError(msg)
        end_address: int = address + old_c.length
        i: int
        for i in range(address, end_address):
            del self._cf[i]

    def get_cf(self, address: int) -> CfABC | InsideCf | None:
        """Get classification of given address.

        :param address: address of classification
        :type address: int
        :return: classification
        :rtype: CfABC|InsideCf|None
        """
        self._mem.check_data_valid(address)
        return self._cf.get(address)

    def has_cf(self, address: int, count: int = 1) -> bool:
        """Check if any addresses in range are classified.

        :param address: start address
        :type address: int
        :param count: count of addresses to check
        :type count: int, optional
        :return: status of range of addresses
        :rtype: bool
        """
        _ = self._mem.check_data_range_valid(address, count)
        return any((address + i) in self._cf for i in range(count))

    def get_cf_str(self, address: int, count: int = 1) -> str:
        """Get string representation of Cfs in given range.

        :param address: start address
        :type address: int
        :param count: count of addresses to return
        :type count: int, optional
        :return: string representation of Cfs in range
        :rtype: str
        """
        c_list: list[str] = []
        i: int
        for i in range(count):
            old_c: CfABC | InsideCf | None = self._cf.get(address + i)
            if old_c is None:
                c_list.append("")
            elif old_c is INSIDE_CF:
                c_list.append("I")
            else:
                c_list.append(str(old_c))
        return str(c_list)
