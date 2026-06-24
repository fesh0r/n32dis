"""Disassemble PandoraV2_00.rom."""

from pathlib import Path

from n32dis.dis import Cmd2Args, Cmd4Args, N32Dis, make_entry, make_indexdata, make_label, make_nonentry, pstring_sub
from n32dis.formats.n32 import ABSFile

o_entries: list[Cmd2Args] = [
    0xF00219,
    0xF00284,
    0xF0017C,
]
o_nonentries: list[int] = []
o_label: list[Cmd2Args] = []
o_indexdata: list[Cmd4Args] = [
    (0xF000FF, 3),
    (0xF00000, 0),
]


def main() -> None:
    """Disassemble file."""
    base: int = 0xF0_0000
    entry: int = 0xF0_0000
    in_file: str = "PandoraV2_00.rom"

    root_dir: Path = Path(__file__).parent
    out_dir: Path = root_dir / "out"
    out_file: Path = out_dir / (in_file.replace(".", "_") + ".asm")
    out_dir.mkdir(parents=True, exist_ok=True)

    m: ABSFile = ABSFile(base, entry, file_path=root_dir / in_file)

    d: N32Dis = N32Dis(m)
    # d.debug = True
    d.dump_cf = False
    # d.include_hexdump = False

    d.add_sub_callback(0xF00153, pstring_sub)

    for i in o_entries:
        make_entry(d, i)
    for i in o_nonentries:
        make_nonentry(d, i)
    for i in o_label:
        make_label(d, i)
    for i in o_indexdata:
        make_indexdata(d, i)

    out: str = d.dis()
    print(d.get_notes())
    print()

    _ = out_file.write_text(out)


if __name__ == "__main__":
    main()
