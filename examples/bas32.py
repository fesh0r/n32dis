"""Disassembler test."""

from pathlib import Path

from n32dis.dis import (
    Cmd2Args,
    Cmd3Args,
    Cmd4Args,
    DisRefABC,
    N32Dis,
    make_byte,
    make_cstring,
    make_entry,
    make_indexdata,
    make_label,
    make_nonentry,
    make_string,
)
from n32dis.formats.n32 import ABSFile

o_entries: list[Cmd2Args] = [
    0x2E66,
    0x2E72,
    0x2E94,
    0x2EB4,
    0x2FAE,
    0x2FE3,
    0x2FFF,
    0x3019,
    0x303C,
    0x3106,
    0x3120,
    0x3156,
    0x317D,
    0x31A8,
    0x31D2,
    0x31F0,
    0x3278,
    0x329A,
    0x32C5,
    0x3301,
    0x3327,
    0x3355,
    0x3375,
    0x339F,
    0x33B7,
    0x33D2,
    0x33EA,
    0x3403,
    0x346E,
    0x34B1,
    0x34EA,
]
o_nonentries: list[int] = [
    0x4743,
]
o_label: list[Cmd2Args] = []
o_string: list[Cmd3Args] = [
    (0x2961, 77),
    (0x29AE, 1),
    (0x29B6, 1),
    (0x29CF, 1),
    (0x29D9, 1),
    (0x29DF, 1),
    (0x29E1, 22),
    (0x29F7, 3),
    (0x29FC, 8),
    (0x2A04, 1),
    (0x2A1D, 3),
    (0x2A20, 8),
    (0x2A28, 1),
    (0x2A30, 1),
    (0x2A32, 1),
    (0x2E52, 1),
    (0x2E5F, 1),
    (0x2E61, 1),
    (0x2E63, 1),
    (0x2E65, 1),
]
o_indexdata: list[Cmd4Args] = []


def brk_sub(address: int, d: DisRefABC) -> int | None:
    """Subroutine callback for bas32 brk.

    :param address: current pc
    :type address: int
    :param d: disassembler instance
    :type d: DisRefABC
    :return: next pc
    :rtype: int|None
    """
    _ = make_byte(d, address)
    _ = make_cstring(d, address + 1)
    return None


def main() -> None:
    """Disassemble file."""
    base: int = 0x200
    entry: int = 0x204
    in_file: str = "bas32.abs"

    root_dir: Path = Path(__file__).parent
    out_dir: Path = root_dir / "out"
    out_file: Path = out_dir / (in_file.replace(".", "_") + ".asm")
    out_dir.mkdir(parents=True, exist_ok=True)

    m: ABSFile = ABSFile(base, entry, file_path=root_dir / in_file)

    d: N32Dis = N32Dis(m)
    # d.debug = True
    # d.dump_cf = False
    # d.include_hexdump = False

    d.add_sub_callback(0x2DB9, brk_sub)

    for i in o_entries:
        make_entry(d, i)
    for i in o_nonentries:
        make_nonentry(d, i)
    for i in o_label:
        make_label(d, i)
    for i in o_string:
        _ = make_string(d, i)
    for i in o_indexdata:
        make_indexdata(d, i)

    out: str = d.dis()
    print(d.get_notes())
    print()

    _ = out_file.write_text(out)


if __name__ == "__main__":
    main()
