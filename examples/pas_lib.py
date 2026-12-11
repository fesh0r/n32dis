"""Disassemble pas.lib."""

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
    "LL_IOLIB": [0x1116, 0x1122, 0x112A, 0x11A9, 0x11BE, 0x11DA, 0x11FF, 0x12DC, 0x1D39, 0x1DB9],
    "LL_MATHS": [0x15D9],
    "LL_MDIAG": [0x137A, 0x1874],
    "LL_OSIGNAL": [0x100A],
    "LL_PARAMS": [0x1042, 0x11B3],
    "LL_PASCALIO": [0x13BA, 0x1427, 0x1523, 0x15CD, 0x2008],
}
o_nonentries: dict[str, list[int]] = {}
o_label: dict[str, list[Cmd2Args]] = {}
o_byte: dict[str, list[Cmd3Args]] = {}
o_word: dict[str, list[Cmd3Args]] = {}
o_dword: dict[str, list[Cmd3Args]] = {
    "LL_MDIAG": [(0x1EA7, 2), (0x1F77, 2)],
    "LL_PASCALIO": [(0x25CA, 2), (0x257A, 6)],
}
o_float: dict[str, list[Cmd3Args]] = {}
o_double: dict[str, list[Cmd3Args]] = {
    "LL_MATHS": [(0x17AE, 4)],
}
o_string: dict[str, list[Cmd3Args]] = {
    "LL_PASCALIO": [(0x2C18, 4), (0x2C1C, 4), (0x2C20, 5)],
}
o_pstring: dict[str, list[Cmd2Args]] = {
    "LL_LLHAND": [0x13BB, 0x13D7],
    "LL_IOLIB": [0x1EAE, 0x1EB2, 0x1EB5, 0x1F46, 0x1F6D, 0x24B4],
    "LL_MDIAG": [
        0x1E86,
        0x1E8A,
        0x1EA3,
        0x1ECF,
        0x1F05,
        0x1FDD,
        0x1FEC,
        0x204D,
        0x205D,
        0x2129,
        0x2237,
        0x22A7,
        0x22D6,
        0x22EC,
        0x2363,
        0x2370,
        0x2382,
        0x2387,
        0x23BC,
        0x256C,
        0x2572,
        0x207F,
        0x239E,
    ],
    "LL_PASCALIO": [
        0x2388,
        0x239F,
        0x23F3,
        0x23E2,
        0x240C,
        0x243C,
        0x2484,
        0x2491,
        0x249E,
        0x24A2,
        0x24A8,
        0x24E0,
        0x2501,
        0x2507,
        0x2592,
    ],
}
o_cstring: dict[str, list[Cmd2Args]] = {}
o_align: dict[str, list[Cmd3Args]] = {}
o_indexdata: dict[str, list[Cmd4Args]] = {
    "LL_MATHS": [(0x17AE, 4)],
    "LL_MDIAG": [(0x1EAF, 16), (0x1F48, 47), (0x1F7F, 47)],
    "LL_PASCALIO": [(0x25D2, 16)],
}
o_indextarget: dict[str, list[Cmd4Args]] = {
    "LL_MDIAG": [(0x1376, 0x1EAF), (0x1870, 0x1F7F)],
    "LL_PASCALIO": [(0x2004, 0x25D2)],
}


def main() -> None:
    """Disassemble file."""
    in_file: str = "pas.lib"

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
