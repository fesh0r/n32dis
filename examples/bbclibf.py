"""Disassemble c.lib."""

from pathlib import Path
from typing import TYPE_CHECKING

from n32dis.commands import (
    make_align,
    make_byte,
    make_cstring,
    make_double,
    make_dword,
    make_entry,
    make_float,
    make_label,
    make_nonentry,
    make_pstring,
    make_string,
    make_word,
)
from n32dis.n32.commands import make_indexdata, make_indextarget
from n32dis.n32.data import acorn
from n32dis.n32.dis import N32Dis
from n32dis.n32.loader.aoffile import AOFFile

if TYPE_CHECKING:
    from n32dis.commands import Cmd2Args, Cmd3Args, Cmd4Args

o_entries: list[Cmd2Args] = []
o_nonentries: list[int] = []
o_label: list[Cmd2Args] = []
o_byte: list[Cmd3Args] = []
o_word: list[Cmd3Args] = []
o_dword: list[Cmd3Args] = [
    (0x16B6, 6),
    (0x16CE, 6),
    (0x16E6, 6),
    (0x1A00, 1, "strm"),
    (0x1A04, 1, "init_done"),
    (0x1A08, 1, "mode_changed"),
    (0x1A0C, 1, "rndx"),
]
o_float: list[Cmd3Args] = []
o_double: list[Cmd3Args] = []
o_string: list[Cmd3Args] = []
o_pstring: list[Cmd2Args] = []
o_cstring: list[Cmd2Args] = []
o_align: list[Cmd3Args] = []
o_indexdata: list[Cmd4Args] = []
o_indextarget: list[Cmd3Args] = []


def main() -> None:
    """Disassemble file."""
    in_file: str = "bbclibf.aof"

    root: Path = Path(__file__).parent
    out_dir: Path = root / "out"
    out_dir.mkdir(parents=True, exist_ok=True)

    aof: AOFFile = AOFFile(file_path=root / in_file)

    for mod in aof.modules.values():
        if mod.has_data():
            print(mod.name)

            d: N32Dis = N32Dis(loader=mod)
            # d.config.hexdump = False
            # d.config.notes = False
            # d.config.dump_cf = False

            acorn.data_panos(d, include_io=True)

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
            for i in o_float:
                _ = make_float(d, i)
            for i in o_double:
                _ = make_double(d, i)
            for i in o_string:
                _ = make_string(d, i)
            for i in o_pstring:
                _ = make_pstring(d, i)
            for i in o_cstring:
                _ = make_cstring(d, i)
            for i in o_align:
                _ = make_align(d, i)
            for i in o_indexdata:
                make_indexdata(d, i)
            for i in o_indextarget:
                make_indextarget(d, i)

            out: str = d.dis()
            print(d.get_notes())
            print()

            out_file: Path = out_dir / (mod.name + ".asm")
            _ = out_file.write_text(out)


if __name__ == "__main__":
    main()
