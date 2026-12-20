"""Disassemble PandoraV2_00.rom."""

from pathlib import Path
from typing import TYPE_CHECKING

from n32dis.callbacks import pstring_sub
from n32dis.classifications import OffsetJumptableCf
from n32dis.commands import (
    make_align,
    make_byte,
    make_dword,
    make_entry,
    make_label,
    make_nonentry,
    make_pstring,
    make_string,
    make_word,
)
from n32dis.formatter import char_fmt, uhex_fmt
from n32dis.n32.commands import make_indexdata, make_indextarget
from n32dis.n32.cpu import make_case_data
from n32dis.n32.data import acorn
from n32dis.n32.dis import N32Dis
from n32dis.n32.loader.absfile import ABSFile

if TYPE_CHECKING:
    from n32dis.base import DisRefABC
    from n32dis.commands import Cmd2Args, Cmd3Args, Cmd4Args

o_entries: list[Cmd2Args] = [
    0xF00219,
    0xF00284,
    0xF0017C,
    0xF003C1,
    0xF00DAE,
    0xF00DB9,
    0xF00ABE,
    (0xF003DE, "NVI_routine"),
    (0xF00628, "SVC_routine"),
    (0xF00CE0, "NVI_handler"),
    (0xF00CE3, "NMI_handler"),
    (0xF00CE6, "ABT_handler"),
    (0xF00CE9, "FPU_handler"),
    (0xF00CEC, "ILL_handler"),
    (0xF00CEF, "DVZ_handler"),
    (0xF00CF2, "FLG_handler"),
    (0xF00CF5, "BPT_handler"),
    (0xF00CF8, "TRC_handler"),
    (0xF00CFB, "UND_handler"),
    (0xF00CFE, "SVC_handler"),
    (0xF00D21, "NVI_vdt"),
    (0xF00D21, "NMI_vdt"),
    (0xF00D23, "ABT_vdt"),
    (0xF00D28, "FPU_vdt"),
    (0xF00D2D, "ILL_vdt"),
    (0xF00D32, "SVC_vdt"),
    (0xF00D37, "DVZ_vdt"),
    (0xF00D3C, "FLG_vdt"),
    (0xF00D41, "BPT_vdt"),
    (0xF00D46, "TRC_vdt"),
    (0xF00D4B, "UND_vdt"),
    (0xF0074F, "svc_OS_WRCH"),
    (0xF007A6, "svc_OS_STRING"),
    (0xF00733, "svc_OS_ASCI"),
    (0xF00738, "svc_OS_NEWL"),
    (0xF0091B, "svc_OS_RDCH"),
    (0xF0094F, "svc_OS_BYTE"),
    (0xF00987, "svc_OS_WORD"),
    (0xF00A57, "svc_OS_CLI"),
    (0xF00AFC, "svc_OS_FILE"),
    (0xF00B7E, "svc_OS_FIND"),
    (0xF00BDB, "svc_OS_ARGS"),
    (0xF00C88, "svc_OS_BGET"),
    (0xF00CAE, "svc_OS_BPUT"),
    (0xF00C16, "svc_OS_GBPB"),
    (0xF007BB, "svc_OS_EXIT"),
    (0xF00873, "svc_OS_ESCAPE"),
    (0xF0075B, "svc_OS_INLINE"),
    (0xF007DE, "svc_OS_HANDLER"),
    (0xF00845, "svc_OS_ERROR"),
    (0xF00774, "svc_OS_SVR"),
    (0xF0077B, "svc_OS_ABORT"),
    (0xF00915, "svc_OS_SETVDT"),
    (0xF00730, "svc_OS_SPLIT"),
    (0xF007CD, "svc_OS_ENTRY"),
    (0xF007B2, "svc_OS_VERSION"),
    (0xF00730, "svc_OS_SETVDU"),
    (0xF0090E, "svc_OS_CONFIG"),
    (0xF0087C, "svc_OS_PRIV"),
    (0xF007C0, "svc_OS_NOLOAD"),
    (0xF00814, "svc_OS_CONTROL"),
]
o_nonentries: list[int] = []
o_label: list[Cmd2Args] = []
o_byte: list[Cmd3Args] = [
    (0xF00070, 8),
    (0xF0095D, 42),
]
o_word: list[Cmd3Args] = [
    (0xF00018, 22),
    (0xF00044, 22),
]
o_dword: list[Cmd3Args] = []
o_string: list[Cmd3Args] = []
o_pstring: list[Cmd2Args] = []
o_indexdata: list[Cmd4Args] = [
    (0xF000FF, 3),
    (0xF00000, 0),
    (0xF004F1, 6),
    (0xF0057C, 0),
    (0xF00650, 57, 0xF00652),
    (0xF00822, 5),
    (0xF0095D, 21),
]
o_indextarget: list[Cmd4Args] = []


def handler_sub(address: int, d: DisRefABC) -> int | None:
    """Subroutine callback for bas32 handler.

    :param address: current pc
    :type address: int
    :param d: disassembler instance
    :type d: DisRefABC
    :return: next pc
    :rtype: int|None
    """
    _ = make_byte(d, address)
    return None


def error_sub(address: int, d: DisRefABC) -> int | None:
    """Subroutine callback for bas32 brk.

    :param address: current pc
    :type address: int
    :param d: disassembler instance
    :type d: DisRefABC
    :return: next pc
    :rtype: int|None
    """
    _ = make_byte(d, address)
    _ = make_pstring(d, address + 1)
    return None


def exception_sub(address: int, d: DisRefABC) -> int | None:
    """Subroutine callback for bas32 exception.

    :param address: current pc
    :type address: int
    :param d: disassembler instance
    :type d: DisRefABC
    :return: next pc
    :rtype: int|None
    """
    _ = make_string(d, address, 3)
    return None


def main() -> None:
    """Disassemble file."""
    base: int = 0xF0_0000
    entry: int = 0xF0_0000
    in_file: str = "PandoraV2_00.rom"

    root_dir: Path = Path(__file__).parent
    out_dir: Path = root_dir / "out"
    out_file: Path = out_dir / (in_file.replace(".", "_") + ".asm")
    out_dir.mkdir(parents=True, exist_ok=True)

    d: N32Dis = N32Dis(loader=ABSFile(base, entry, file_path=root_dir / in_file))
    # d.config.hexdump = False
    # d.config.notes = False
    # d.config.dump_cf = False

    acorn.data_pandora(d)

    d.add_sub_callback(0xF00153, pstring_sub)
    d.add_sub_callback(0xF00D05, handler_sub)
    d.add_sub_callback(0xF006C4, error_sub)
    d.add_sub_callback(0xF00D50, exception_sub)

    _ = make_align(d, 0xF00EC3, 0x1000)

    for i in o_entries:
        make_entry(d, i)
    for i in o_nonentries:
        make_nonentry(d, i)
    for i in o_label:
        make_label(d, i)
    for i in o_byte:
        _ = make_byte(d, i)
    for i in o_word:
        _ = make_word(d, i)
    for i in o_dword:
        _ = make_dword(d, i)
    for i in o_string:
        _ = make_string(d, i)
    for i in o_pstring:
        _ = make_pstring(d, i)
    for i in o_indexdata:
        make_indexdata(d, i)
    for i in o_indextarget:
        make_indextarget(d, i)

    nmi_table: int = 0xF004F1
    nmi_base: int = 0xF0057C
    _ = make_case_data(d, "B", nmi_table, nmi_base, 6)
    cf = d.get_cf(nmi_table)
    assert isinstance(cf, OffsetJumptableCf)
    for i in cf.next_pc(d):
        if i is not None:
            make_entry(d, i)

    d.add_fmt(0xF002AF, uhex_fmt, 0)
    d.add_fmt(0xF002BC, uhex_fmt, 0)
    d.add_fmt(0xF00309, char_fmt, 0)
    d.add_fmt(0xF0034E, char_fmt, 0)
    d.add_fmt(0xF003B8, uhex_fmt, 0)
    d.add_fmt(0xF00457, char_fmt, 0)

    out: str = d.dis()
    print(d.get_notes())
    print()

    _ = out_file.write_text(out)


if __name__ == "__main__":
    main()
