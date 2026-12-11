"""N32 disassembler."""

from typing import TYPE_CHECKING, override

from n32dis.base import DisError, ProcessorType, RefType
from n32dis.classification import CfError
from n32dis.classifications import (
    AddressCf,
    ByteCf,
    ByteUninitCf,
    DoubleUninitCf,
    DWordCf,
    DWordRelocCf,
    DWordUninitCf,
    FloatUninitCf,
    OffsetDataCf,
    WordCf,
    WordUninitCf,
)
from n32dis.dis import DisBase
from n32dis.memory import MemorySpaceSparse
from n32dis.n32.asm.zasm import Zasm
from n32dis.n32.base import IndexData, N32DisRefABC, N32LoaderABC
from n32dis.n32.cpu import ADDRESS_BITS, N32Cpu

if TYPE_CHECKING:
    from n32dis.base import AsmABC, CfABC, LoaderABC, MemorySpaceABC


class N32Dis(DisBase, N32DisRefABC):
    """N32 disassembler class."""

    def __init__(
        self,
        *,
        asm: AsmABC | None = None,
        loader: LoaderABC | None = None,
        cfg_f: bool = True,
        cfg_m: bool = False,
    ) -> None:
        """Initialise N32Dis.

        :param asm: instance of AsmABC
        :type asm: AsmABC
        :param loader: instance of LoaderABC
        :type loader: LoaderABC, optional
        :param cfg_f: FPU configuration flag
        :type cfg_f: bool, optional
        :param cfg_m: MMU configuration flag
        :type cfg_m: bool, optional
        """
        msg: str
        mem: MemorySpaceABC | None = None
        if loader is not None:
            if not isinstance(loader, N32LoaderABC):
                msg = "Invalid loader"
                raise DisError(msg)
            if ProcessorType.N32 not in loader.processors:
                msg = "N32 not supported by loader"
                raise DisError(msg)
            mem = loader.mem
        if mem is None:
            mem = MemorySpaceSparse(ADDRESS_BITS)
        assert mem is not None
        cpu = N32Cpu(mem=mem, cfg_f=cfg_f, cfg_m=cfg_m)
        if asm is None:
            asm = Zasm()
        if ProcessorType.N32 not in asm.processors:
            msg = "N32 not supported by assembler"
            raise DisError(msg)
        super().__init__(mem=mem, cpu=cpu, asm=asm, loader=loader)
        self.index_data: dict[int, IndexData] = {}
        """Dict of indexed operand data references."""
        self.indextarget: dict[tuple[int, int | None], int] = {}
        """Dict of indexed operand target overrides."""
        self.svc: dict[int, str] = {}
        """Dict of SVC names."""
        self.config.allow_pstrings = True
        # allow pstrings for N32 code

    @override
    def generate_label(self, address: int, ref_type: RefType) -> str | None:
        """Generate name for label.

        :param address: address for label
        :type address: int
        :param ref_type: type of label
        :type ref_type: RefType
        :return: label name
        :rtype: str
        """
        label: str | None
        if label := super().generate_label(address, ref_type):
            return label
        match ref_type:
            case RefType.JSR:
                return f"s_{address:04X}"
            case RefType.JUMP:
                return f"j_{address:04X}"
            case RefType.DATA:
                return f"l_{address:04X}"
            case _:
                msg = f"Unhandled RefType: {ref_type}"
                raise DisError(msg)

    @override
    def add_indexdata(self, address: int, size: int, offset: int) -> None:
        """Add an indexdata definition for address.

        :param address: referenced address
        :type address: int
        :param size: count of data
        :type size: int
        :param offset: offset of data
        :type offset: int
        """
        self.index_data[address] = IndexData(size, offset)

    @override
    def get_indexdata(self, address: int) -> IndexData | None:
        """Get IndexData for address.

        :param address: address
        :type address: int
        :return: index data
        :rtype: IndexData|None
        """
        return self.index_data.get(address)

    @override
    def add_indextarget(self, address: int, address2: int, operand: int | None = None) -> None:
        """Add a indexed target override for operand.

        :param address: address
        :type address: int
        :param address2: target address
        :type address2: int
        :param operand: operand index
        :type operand: int, optional
        """
        self.indextarget[(address, operand)] = address2

    @override
    def get_indextarget(self, address: int, operand: int | None = None) -> int | None:
        """Get indexed target override for operand.

        :param address: address
        :type address: int
        :param operand: operand index
        :type operand: int, optional
        :return: target address
        :rtype: int|None
        """
        if (address, operand) in self.indextarget:
            return self.indextarget[(address, operand)]
        if (address, None) in self.indextarget:
            return self.indextarget[(address, None)]
        return None

    @override
    def _change_cf(self, address: int, c: CfABC, old_c: CfABC) -> bool:
        """Change Cf if able.

        :param address: address of classification
        :type address: int
        :param c: new Cf
        :type c: CfABC
        :parm old_c: old Cf
        :type old_c: CfABC
        :return: Cf changed succesfully
        :rtype: bool
        """
        if isinstance(c, FloatUninitCf) and c.length == 4:
            if isinstance(old_c, DoubleUninitCf) and old_c.length == 8:
                # split Uninit Double, this happens with F77 COMPLEX
                self._cf.remove_cf(address)
                self._cf.add_cf(address, c)
                c.update_references(self)
                address2: int = address + c.length
                c2: CfABC = FloatUninitCf(l=4)
                self._cf.add_cf(address2, c2)
                c2.update_references(self)
                msg = f"Split UNINIT Double: 0x{address:04X}"
                raise CfError(msg)
            if isinstance(old_c, DWordUninitCf) and old_c.length == 4:
                # promote Uninit DWord to Float, this happens with F77 COMPLEX
                self._cf.remove_cf(address)
                self._cf.add_cf(address, c)
                c.update_references(self)
                msg = f"Promote UNINIT DWord to Float: 0x{address:04X}"
                raise CfError(msg)
        elif isinstance(c, (ByteCf, WordCf, DWordCf)) and isinstance(old_c, OffsetDataCf):
            if c.width == old_c.width and c.length == old_c.length:
                # ignore trying to change offset_data to same size data
                return True
        elif isinstance(c, (ByteCf, WordCf, DWordCf)) and isinstance(old_c, AddressCf):
            if c.width == old_c.width and c.length == old_c.length:
                # ignore trying to change address to same size data
                return True
        elif isinstance(c, (ByteCf, WordCf, DWordCf, ByteUninitCf, WordUninitCf, DWordUninitCf)) and type(c) is type(
            old_c
        ):
            if c.length > old_c.length:
                if not self._cf.has_cf(address + old_c.length, c.length - old_c.length):
                    # extend array if extra bytes not in use
                    self._cf.remove_cf(address)
                    self._cf.add_cf(address, c)
                    c.update_references(self)
                    msg = f"Extend array: 0x{address:04X} {old_c} {c}"
                    raise CfError(msg)
        elif isinstance(c, DWordUninitCf) and c.length == 4:
            if isinstance(old_c, FloatUninitCf) and old_c.length == 4:
                # ignore trying to set Uninit Float to Uninit DWord
                return True
        elif isinstance(c, DWordCf) and c.length == 4:
            if isinstance(old_c, DWordRelocCf) and old_c.length == 4:
                # ignore trying to set Reloc DWord to DWord
                return True
        return False

    @override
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
        if not self._loader:
            return None
        assert isinstance(self._loader, N32LoaderABC)
        return self._loader.get_ext_address(ext_no, address, offset)

    @override
    def get_ext_label(self, ext_no: int, address: int) -> str | None:
        """Get label for given ext_no.

        :param ext_no: ext_no
        :type ext_no: int
        :param address: source address
        :type address: int
        :return: label
        :rtype: str|None
        """
        if not self._loader:
            return None
        assert isinstance(self._loader, N32LoaderABC)
        return self._loader.get_ext_label(ext_no, address)

    @override
    def get_sb_address(self, offset: int, address: int) -> int | None:
        """Get address for given SB offset.

        :param offset: SB offset
        :type offset: int
        :param address: source address
        :type address: int
        :return: address
        :rtype: int|None
        """
        if not self._loader:
            return None
        assert isinstance(self._loader, N32LoaderABC)
        return self._loader.get_sb_address(offset, address)

    @override
    def get_sb_label(self, address: int) -> str | None:
        """Get label for SB.

        :param address: source address
        :type address: int
        :return: label
        :rtype: str|None
        """
        if not self._loader:
            return None
        assert isinstance(self._loader, N32LoaderABC)
        return self._loader.get_sb_label(address)

    @override
    def add_svc(self, svc: int, name: str) -> None:
        """Add SVC name.

        :param svc: SVC number
        :type svc: int
        :param name: SVC name
        :type name: str
        """
        self.svc[svc] = name

    @override
    def get_svc(self, svc: int) -> str:
        """Get SVC name.

        :param svc: SVC number
        :type svc: int
        :return: SVC name
        :rtype: str
        """
        return self.svc.get(svc, f"SVC_{svc}")
