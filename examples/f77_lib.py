"""Disassemble f77.lib."""

from pathlib import Path

from n32dis.dis import DisN32
from n32dis.formats.n32 import AOF

o_word: dict[str, list[int]] = {
    "F77_IOSYS": [0x17F6, 0x17F8, 0x17FA, 0x17FC, 0x1926, 0x1928, 0x192A, 0x192C],
}
o_dword: dict[str, list[int]] = {
    "F77_INIT": [0x141C],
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
    "F_FINN": [0x1210],
}
o_float: dict[str, list[int]] = {
    "F_DLOG": [0x1114],
    "F_CLOG": [0x111C],
}
o_double: dict[str, list[int]] = {
    "F77_MATH-SUP": [0x10A2],
}
o_string: dict[str, list[tuple[int, int]]] = {
    "F77_IOERR": [(0x138D, 3), (0x1390, 8)],
}
o_pstring: dict[str, list[int]] = {
    "F77_INIT": [0x11BA, 0x11BD, 0x11BF, 0x11C2],
}
o_fstring: dict[str, list[int]] = {
    "F_ZDPD": [0x10D4],
    "F_ZRPR": [0x10B5],
    "F_DEXP": [0x11F5],
    "F_DLOG": [0x1143],
    "F_CABS": [0x113E],
    "F_DACO": [0x10BF],
    "F_DASI": [0x1082],
    "F_FINN": [0x12A2, 0x12EE, 0x12FA, 0x1302, 0x1322, 0x133A, 0x1352, 0x1366, 0x139A],
}


def main() -> None:
    """Disassemble file."""
    in_file = "f77.lib"

    root = Path(__file__).parent
    out_dir = root / "out" / in_file.replace(".", "_")
    out_dir.mkdir(parents=True, exist_ok=True)

    a = AOF(file_path=root / in_file)
    a.split_modules(out_dir)

    for m in a.modules.values():
        if m.length:
            print(m.name)

            d = DisN32(m)
            # d.include_hexdump = False
            # d.dump_cf = False
            # d.debug = True

            for i in o_word.get(m.name, []):
                _ = d.make_word(i)
            for i in o_dword.get(m.name, []):
                _ = d.make_dword(i)
            for i in o_float.get(m.name, []):
                _ = d.make_float(i)
            for i in o_double.get(m.name, []):
                _ = d.make_double(i)
            for i in o_string.get(m.name, []):
                _ = d.make_string(*i)
            for i in o_pstring.get(m.name, []):
                _ = d.make_pstring(i)
            for i in o_fstring.get(m.name, []):
                _ = d.make_fstring(i)

            if m.name == "F_ZCPI":
                _ = d.make_float(0x1084, 2)

            out = d.dis()
            print(d.get_notes())
            print()

            out_file: Path = out_dir / (m.name + ".asm")
            _ = out_file.write_text(out)


if __name__ == "__main__":
    main()
