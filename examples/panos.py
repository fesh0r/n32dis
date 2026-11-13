"""Disassembler test."""

from pathlib import Path
from typing import TYPE_CHECKING

from n32dis.callbacks import noreturn_sub
from n32dis.commands import (
    make_byte,
    make_cstring,
    make_dword,
    make_entry,
    make_label,
    make_nonentry,
    make_pstring,
    make_string,
    make_word,
)
from n32dis.n32.commands import make_indexdata, make_indextarget
from n32dis.n32.data import acorn
from n32dis.n32.dis import N32Dis
from n32dis.n32.loader.absfile import ABSFile

if TYPE_CHECKING:
    from n32dis.commands import Cmd2Args, Cmd3Args, Cmd4Args

o_entries: list[Cmd2Args] = [(0xFCE, "entry_mod"), 0x10F3]
o_nonentries: list[int] = []
o_label: list[Cmd2Args] = []
o_byte: list[Cmd3Args] = []
o_word: list[Cmd3Args] = []
o_dword: list[Cmd3Args] = []
o_string: list[Cmd3Args] = []
o_pstring: list[Cmd2Args] = [
    0xFC4,
    0xFD6,
    0xFDE,
    0x1077,
    0x1257,
    0x1263,
    # 0x12B7,
]
o_cstring: list[Cmd2Args] = [
    0x1494,
    0x14AF,
    0x14B7,
    0x14D8,
    0x14E3,
    0x14F2,
    0x1500,
    0x1521,
    0x153D,
    0x1562,
    0x158C,
    0x15B8,
    0x15E0,
    0x15FC,
    0x1618,
    0x162E,
    0x1651,
    0x1678,
    0x16A0,
]
o_indexdata: list[Cmd4Args] = []
o_indextarget: list[Cmd3Args] = []


def main() -> None:
    """Disassemble file."""
    base: int = 0x400
    entry: int = 0x400
    in_file: str = "panos.abs"

    root_dir: Path = Path(__file__).parent
    out_dir: Path = root_dir / "out"
    out_file: Path = out_dir / (in_file.replace(".", "_") + ".asm")
    out_dir.mkdir(parents=True, exist_ok=True)

    d: N32Dis = N32Dis(loader=ABSFile(base, entry, file_path=root_dir / in_file))
    # d.config.hexdump = False
    # d.config.notes = False
    # d.config.dump_cf = False

    acorn.data_panos(d)

    d.add_sub_callback(0x1269, noreturn_sub)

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
    for i in o_cstring:
        _ = make_cstring(d, i)
    for i in o_indexdata:
        make_indexdata(d, i)
    for i in o_indextarget:
        make_indextarget(d, i)

    out: str = d.dis()
    print(d.get_notes())
    print()

    _ = out_file.write_text(out)


if __name__ == "__main__":
    main()
