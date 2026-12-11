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
o_byte: dict[str, list[Cmd3Args]] = {
    "WHETSTONE": [(0x1700, 18 * 8, "c_HEADRS")],
    "POUT": [(0x1400, 18 * 8, "c_HEADRS")],
}
o_word: dict[str, list[Cmd3Args]] = {}
o_dword: dict[str, list[Cmd3Args]] = {
    "WHETSTONE": [0x1154, 0x1158, (0x1600, 1, "c_STIME")],
    "WHETS": [0x1714, 0x1718, 0x171C, 0x1720, 0x1724, 0x1728, 0x172C, 0x1730],
    "INITSEC": [(0x1108, 2), (0x1200, 1, "c_STIME")],
    "POUT": [0x116C, 0x1170],
    "SECOND": [(0x110C, 2), (0x1200, 1, "c_STIME")],
}
o_float: dict[str, list[Cmd3Args]] = {
    "WHETSTONE": [
        (0x1500, 1, "c_T"),
        (0x1504, 1, "c_T1"),
        (0x1508, 1, "c_T2"),
        (0x150C, 4, "ca_E"),
        (0x151C, 1, "c_J"),
        (0x1520, 1, "c_K"),
        (0x1524, 1, "c_L"),
        (0x1528, 1, "c_WIPS"),
        (0x152C, 1, "c_CHECK"),
        (0x1530, 1, "c_SECTOT"),
        (0x1534, 8, "ca_TIMELP"),
        (0x1554, 8, "ca_OPS"),
        (0x1574, 8, "ca_FLOPS"),
        (0x1594, 8, "ca_RESULT"),
    ],
    "WHETS": [
        (0x1B00, 1, "c_T"),
        (0x1B04, 1, "c_T1"),
        (0x1B08, 1, "c_T2"),
        (0x1B0C, 4, "ca_E"),
        (0x1B1C, 1, "c_J"),
        (0x1B20, 1, "c_K"),
        (0x1B24, 1, "c_L"),
        (0x1B28, 1, "c_WIPS"),
        (0x1B2C, 1, "c_CHECK"),
        (0x1B30, 1, "c_SECTOT"),
        (0x1B34, 8, "ca_TIMELP"),
        (0x1B54, 8, "ca_OPS"),
        (0x1B74, 8, "ca_FLOPS"),
        (0x1B94, 8, "ca_RESULT"),
    ],
    "P3": [
        (0x1200, 1, "c_T"),
        (0x1204, 1, "c_T1"),
        (0x1208, 1, "c_T2"),
    ],
    "PA": [
        (0x1200, 1, "c_T"),
        (0x1204, 1, "c_T1"),
        (0x1208, 1, "c_T2"),
    ],
    "PO": [
        (0x1200, 1, "c_T"),
        (0x1204, 1, "c_T1"),
        (0x1208, 1, "c_T2"),
        (0x120C, 4, "ca_E"),
        (0x121C, 1, "c_J"),
        (0x1220, 1, "c_K"),
        (0x1224, 1, "c_L"),
    ],
    "POUT": [
        (0x1300, 1, "c_T"),
        (0x1304, 1, "c_T1"),
        (0x1308, 1, "c_T2"),
        (0x130C, 4, "ca_E"),
        (0x131C, 1, "c_J"),
        (0x1320, 1, "c_K"),
        (0x1324, 1, "c_L"),
        (0x1328, 1, "c_WIPS"),
        (0x132C, 1, "c_CHECK"),
        (0x1330, 1, "c_SECTOT"),
        (0x1334, 8, "ca_TIMELP"),
        (0x1354, 8, "ca_OPS"),
        (0x1374, 8, "ca_FLOPS"),
        (0x1394, 8, "ca_RESULT"),
    ],
}
o_double: dict[str, list[Cmd3Args]] = {}
o_string: dict[str, list[Cmd3Args]] = {}
o_pstring: dict[str, list[Cmd2Args]] = {}
o_cstring: dict[str, list[Cmd2Args]] = {}
o_fstring: dict[str, list[Cmd2Args]] = {
    "WHETSTONE": [0x13D4, 0x13DC, 0x13E4, 0x13EC, 0x13F4, 0x13FC, 0x1404, 0x140C],
    "WHETS": [0x1944, 0x196C, 0x1990, 0x19B4, 0x1A04, 0x1A38, 0x1A5C, 0x1A80],
    "POUT": [0x123C, 0x1244],
}
o_align: dict[str, list[Cmd3Args]] = {
    "WHETSTONE": [0x1152],
    "WHETS": [0x1713],
    "POUT": [0x116B],
}
o_indexdata: dict[str, list[Cmd4Args]] = {
    "WHETS": [(0x1B04, 4, 0x1B0C)],
    "PO": [(0x1208, 4, 0x120C)],
    "POUT": [
        (0x1330, 8, 0x1334),
        (0x1350, 8, 0x1354),
        (0x1370, 8, 0x1374),
        (0x1390, 8, 0x1394),
        (0x13EE, 144, 0x1400),
    ],
}
o_indextarget: dict[str, list[Cmd4Args]] = {}


def main() -> None:
    """Disassemble file."""
    in_file: str = "whets.aof"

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
