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

o_entries: dict[str, list[Cmd2Args]] = {
    "C_ALLOC": [0x1091],
    "C_DOPRNT": [0x14D1],
    "C_DOSCAN": [0x114E, 0x11FF, 0x1639, 0x123F],
    "C_ENDOPEN": [0x10CD],
    "C_EXIT": [0x1027],
    "C_FLTPR": [0x1289],
    "C_HANDLER": [0x103F],
    "C_INVTRIG": [0x1182],
    "C_SETJMP": [0x1030],
}
o_nonentries: dict[str, list[int]] = {}
o_label: dict[str, list[Cmd2Args]] = {}
o_byte: dict[str, list[Cmd3Args]] = {}
o_word: dict[str, list[Cmd3Args]] = {}
o_dword: dict[str, list[Cmd3Args]] = {
    "C_DATA": [0x1100, 0x1508, (0x1510, 32)],
    "C_DOPRNT": [(0x163C, 2)],
    "C_DOSCAN": [(0x18AC, 2)],
}
o_float: dict[str, list[Cmd3Args]] = {}
o_double: dict[str, list[Cmd3Args]] = {
    "C_HYPER": [0x12BC, 0x130C, 0x134C],
    "C_INVTRIG": [0x1423, (0x1483, 4), 0x14F3, (0x14FB, 2), (0x150B, 2), (0x151B, 2)],
    "C_POWER": [(0x1396, 18)],
    "C_TRIG": [0x1363, 0x1383],
}
o_string: dict[str, list[Cmd3Args]] = {
    "C_DOPRNT": [(0x1800, 16)],
}
o_pstring: dict[str, list[Cmd2Args]] = {
    "C_EXP": [0x118F],
    "C_INIT": [0x1198, 0x119E],
    "C_IO": [0x141A],
    "C_LOG": [0x11A4],
    "C_REW": [0x1070],
}
o_cstring: dict[str, list[Cmd2Args]] = {}
o_align: dict[str, list[Cmd3Args]] = {}
o_indexdata: dict[str, list[Cmd4Args]] = {
    "C_DOPRNT": [(0x1800, 16), (0x1644, 53)],
    "C_DOSCAN": [(0x18B4, 19), (0x1B00, 128)],
    "C_INIT": [(0x1304, 32)],
    "C_IO": [(0x1600, 20)],
    "C_INVTRIG": [(0x1483, 4), (0x14FB, 2), (0x150B, 2), (0x151B, 2)],
    "C_POWER": [(0x1396, 18)],
}
o_indextarget: dict[str, list[Cmd3Args]] = {
    "C_DOPRNT": [(0x14CC, 0x1644)],
    "C_DOSCAN": [(0x1635, 0x18B4)],
}


def main() -> None:
    """Disassemble file."""
    in_file: str = "c.lib"

    root: Path = Path(__file__).parent
    out_dir: Path = root / "out" / in_file.replace(".", "_")
    out_dir.mkdir(parents=True, exist_ok=True)

    aof: AOFFile = AOFFile(file_path=root / in_file)
    aof.split_modules(out_dir)

    for mod in aof.modules.values():
        if mod.has_data():
            print(mod.name)

            d: N32Dis = N32Dis(loader=mod)
            # d.config.hexdump = False
            # d.config.notes = False
            # d.config.dump_cf = False

            acorn.data_panos(d)

            for i in o_entries.get(mod.name, []):
                make_entry(d, i)
            for i in o_nonentries.get(mod.name, []):
                make_nonentry(d, i)
            for i in o_label.get(mod.name, []):
                make_label(d, i)
            for i in o_byte.get(mod.name, []):
                _ = make_byte(d, i)
            for i in o_word.get(mod.name, []):
                _ = make_word(d, i)
            for i in o_dword.get(mod.name, []):
                _ = make_dword(d, i)
            for i in o_float.get(mod.name, []):
                _ = make_float(d, i)
            for i in o_double.get(mod.name, []):
                _ = make_double(d, i)
            for i in o_string.get(mod.name, []):
                _ = make_string(d, i)
            for i in o_pstring.get(mod.name, []):
                _ = make_pstring(d, i)
            for i in o_cstring.get(mod.name, []):
                _ = make_cstring(d, i)
            for i in o_align.get(mod.name, []):
                _ = make_align(d, i)
            for i in o_indexdata.get(mod.name, []):
                make_indexdata(d, i)
            for i in o_indextarget.get(mod.name, []):
                make_indextarget(d, i)

            out: str = d.dis()
            print(d.get_notes())
            print()

            out_file: Path = out_dir / (mod.name + ".asm")
            _ = out_file.write_text(out)


if __name__ == "__main__":
    main()
