"""Disassemble f77.lib."""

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
from n32dis.n32.commands import make_fstring, make_indexdata, make_indextarget
from n32dis.n32.data import acorn
from n32dis.n32.dis import N32Dis
from n32dis.n32.loader.aoffile import AOFFile

if TYPE_CHECKING:
    from n32dis.commands import Cmd2Args, Cmd3Args, Cmd4Args

o_entries: dict[str, list[Cmd2Args]] = {}
o_nonentries: dict[str, list[int]] = {}
o_label: dict[str, list[Cmd2Args]] = {}
o_byte: dict[str, list[Cmd3Args]] = {}
o_word: dict[str, list[Cmd3Args]] = {
    "F77_IOSYS": [0x1800, (0x1802, 2), 0x1A18, (0x1A1A, 2)],
}
o_dword: dict[str, list[Cmd3Args]] = {
    "F77_INIT": [0x1500],
    "F77_IOERR": [
        0x100C,
        0x101C,
        0x1034,
        0x104A,
        0x1069,
        0x1088,
        0x10A6,
        0x10C5,
        0x10DD,
        0x10F8,
        0x111D,
        0x1143,
        0x115D,
        0x116F,
        0x1193,
        0x11B0,
        0x11D0,
        0x11EC,
        0x1208,
        0x1226,
        0x1243,
        0x1260,
        0x127E,
        0x1389,
    ],
    "F77_IOSYS": [0x180C],
    "F_FINN": [0x1210, 0x136C],
    "F_T001": [0x17D0, 0x1818, 0x1828, 0x19C8, 0x1A14, 0x1A4C],
}
o_float: dict[str, list[Cmd3Args]] = {
    "F_DLOG": [0x1114],
    "F_CLOG": [0x111C],
    "F_ZCPI": [(0x1084, 2)],
}
o_double: dict[str, list[Cmd3Args]] = {
    "F77_MATH-SUP": [0x10A2],
}
o_string: dict[str, list[Cmd3Args]] = {
    "F77_IOERR": [(0x138D, 3), (0x1390, 8)],
    "F_FNEW": [(0x15B8, 4), (0x15D5, 4), (0x15D9, 4), (0x15B8, 4), (0x15D5, 4), (0x15D9, 4), (0x165E, 4), (0x16A0, 4)],
    "F_FOUN": [(0x1784, 5)],
    "F_I105": [(0x12C4, 4), (0x1323, 4)],
    "F_I106": [(0x1070, 5)],
    "F_I107": [(0x11C8, 4), (0x11CC, 4)],
}
o_pstring: dict[str, list[Cmd2Args]] = {
    "F77_INIT": [0x11BA, 0x11BD, 0x11BF, 0x11C2],
}
o_cstring: dict[str, list[Cmd2Args]] = {}
o_fstring: dict[str, list[Cmd2Args]] = {
    "F_ZDPD": [0x111C],
    "F_ZRPR": [0x1118],
    "F_DEXP": [0x1240],
    "F_DLOG": [0x1210],
    "F_CABS": [0x1148],
    "F_DACO": [0x1110],
    "F_DASI": [0x1108],
    "F_FINN": [0x1310, 0x135C, 0x1370, 0x1390, 0x13A8, 0x13C0, 0x13D4, 0x1408],
    "F_T001": [
        0x1710,
        0x1718,
        0x1760,
        0x17D4,
        0x17DC,
        0x17E4,
        0x181C,
        0x182C,
        0x19AC,
        0x19CC,
        0x19E8,
        0x1A04,
        0x1A18,
        0x1A30,
        0x1A3C,
        0x1980,
        0x1988,
        0x1928,
        0x1900,
        0x18DC,
        0x18B4,
        0x1978,
        0x1740,
        0x1788,
        0x1864,
        0x18AC,
    ],
}
o_align: dict[str, list[Cmd3Args]] = {
    "F_DASI": [0x1056],
    "F_T001": [0x1705, 0x1709, 0x18A9, 0x1976],
}
o_indexdata: dict[str, list[Cmd4Args]] = {
    "F_INIT": [
        (0x19FC, 60, 0x1A00),
        (0x21E2, 62 * 30, 0x2200),
        (0x1AF4, 61, 0x1AF8),
        (0x1BEC, 61),
        (0x1CE4, 61),
    ],
    "F_T001": [
        (0x1AF1, 50 * 15, 0x1B00),
        (0x1857, 12, 0x1858),
        (0x177B, 12, 0x177C),
    ],
    "F_FINN": [
        (0x102B, 7),
        (0x1303, 8, 0x1304),
    ],
}
o_indextarget: dict[str, list[Cmd3Args]] = {}


def main() -> None:
    """Disassemble file."""
    in_file: str = "f77.lib"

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
            for i in o_fstring.get(mod.name, []):
                _ = make_fstring(d, i)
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
