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
    "F_FOUN": [0x1750],
    "F_I081": [0x1054, 0x1058],
    "F_I089": [0x1054, 0x1058],
    "F_T001": [0x17D0, 0x1818, 0x1828, 0x19C8, 0x1A14, 0x1A4C],
}
o_float: dict[str, list[Cmd3Args]] = {
    "F_ACOS": [0x1084],
    "F_ATAN": [0x1028],
    "F_CLOG": [0x111C],
    "F_DLOG": [0x1114],
    "F_IMJR": [0x10A4, 0x10A8],
    "F_IMSR": [(0x120C, 3), (0x1218, 3)],
    "F_ZCPI": [(0x1084, 2)],
}
o_double: dict[str, list[Cmd3Args]] = {
    "F_DATA": [0x1028],
    "F_IMJD": [0x10A8],
    "F_IMSD": [0x1208, (0x1210, 5), (0x1238, 5)],
    "F77_MATH-SUP": [0x10A2],
}
o_string: dict[str, list[Cmd3Args]] = {
    "F77_IOERR": [(0x138D, 3)],
}
o_pstring: dict[str, list[Cmd2Args]] = {
    "F77_INIT": [0x11BA, 0x11BD, 0x11BF, 0x11C2, 0x11C4, 0x11E0],
}
o_cstring: dict[str, list[Cmd2Args]] = {}
o_fstring: dict[str, list[Cmd2Args]] = {
    "F_ACOS": [0x110C],
    "F_ALOG": [0x1124],
    "F_ASIN": [0x1108],
    "F_ATA2": [0x1224],
    "F_BPWR": [0x1460],
    "F_CABS": [0x1148],
    "F_DACO": [0x1110],
    "F_DASI": [0x1108],
    "F_DAT2": [0x1240],
    "F_DSQR": [0x1210],
    "F_DEXP": [0x1240],
    "F_DLOG": [0x1210],
    "F_EXP": [0x111C],
    "F_FINN": [0x1310, 0x135C, 0x1370, 0x1390, 0x13A8, 0x13C0, 0x13D4, 0x1408],
    "F_FFRN": [0x1218],
    "F_FNEW": [
        0x17F4,
        0x181C,
        0x185C,
        0x1894,
        0x18A4,
        0x18B0,
        0x18BC,
        0x18D4,
        0x18EC,
        0x18FC,
        0x190C,
        0x1918,
        0x1928,
        0x1934,
        0x1940,
        0x194C,
        0x1958,
    ],
    "F_FOUN": [0x1818, 0x1878],
    "F_I017": [0x1128],
    "F_I025": [0x1128],
    "F_I037": [0x1158, 0x1178],
    "F_I039": [0x1258, 0x1278],
    "F_I045": [0x1158],
    "F_I047": [0x1158],
    "F_I049": [0x1124],
    "F_I057": [0x1124],
    "F_I065": [0x1474, 0x14E0],
    "F_I066": [0x1114],
    "F_I067": [0x1114],
    "F_I068": [0x1114],
    "F_I069": [0x1114],
    "F_I070": [0x111C],
    "F_I071": [0x1220, 0x122C, 0x1254],
    "F_I105": [0x141C, 0x142C, 0x1440, 0x1450, 0x1460, 0x1498, 0x14A8, 0x14B4, 0x14C4, 0x14D4, 0x14F8],
    "F_I106": [0x1108, 0x1138],
    "F_I107": [0x1220, 0x1230, 0x1238, 0x1240, 0x1248, 0x1250, 0x1258, 0x1260],
    "F_I108": [0x1220],
    "F_I109": [0x1114],
    "F_I110": [0x1218, 0x1230],
    "F_IBRL": [0x1118],
    "F_IBRN": [0x123C],
    "F_IIFW": [0x1108],
    "F_INIT": [0x172C, 0x1784, 0x1808],
    "F_SQRT": [0x110C],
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
    "F_ZDPD": [0x111C],
    "F_ZRPR": [0x1118],
}
o_align: dict[str, list[Cmd3Args]] = {
    "F_DASI": [0x1056],
    "F_T001": [0x1705, 0x1709, 0x18A9, 0x1976],
    "F_FNEW": [0x17B9, 0x17BD, 0x17C1, 0x17C5, 0x17C9, 0x1801, 0x1809],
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
    "F_FNEW": [
        (0x10CA, 37),
        (0x1307, 4),
        (0x13A9, 4),
        (0x142C, 4),
        (0x1714, 20),
        (0x1764, 21),
    ],
    "F_FOUN": [(0x106A, 5), (0x18D0, 6), (0x18EB, 8, 0x18EC), (0x1A28, 20, 0x1A2C), (0x1A2C, 20)],
    "F_I066": [(0x1023, 2)],
    "F_I067": [(0x1023, 2)],
    "F_I068": [(0x1023, 2)],
    "F_I069": [(0x1023, 2)],
    "F_I070": [(0x1023, 4)],
    "F_I071": [(0x1023, 6)],
    "F_IBRL": [(0x1042, 6)],
    "F_IBRN": [(0x1060, 18)],
    "F_IMSD": [(0x1208, 5, 0x1210), (0x120C, 5, 0x1210), (0x1230, 5, 0x1238), (0x1234, 5, 0x1238), (0x125C, 5, 0x1260)],
    "F_IMSR": [(0x1208, 3, 0x120C), (0x1214, 3, 0x1218), (0x1220, 3, 0x1224)],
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
            if mod.name not in ("F77_IOERR", "F77_INIT"):
                d.config.auto_string_length = 0

            acorn.data_panos(d)

            _ = make_string(d, 0x1000, 12)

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
