"""Disassemble rep_test.bin."""

from pathlib import Path
from typing import TYPE_CHECKING

from n32dis.commands import make_byte, make_dword, make_entry, make_label, make_nonentry, make_word
from n32dis.n32.dis import N32Dis
from n32dis.n32.loader.absfile import ABSFile

if TYPE_CHECKING:
    from n32dis.commands import Cmd2Args, Cmd3Args

o_entries: list[Cmd2Args] = []
o_nonentries: list[int] = []
o_label: list[Cmd2Args] = []
o_byte: list[Cmd3Args] = [
    # (0x2000, 32),
    # (0x2020, 32),
    # (0x2040, 32),
]
o_word: list[Cmd3Args] = [
    (0x2000, 16),
    (0x2020, 16),
    (0x2040, 16),
]
o_dword: list[Cmd3Args] = [
    # (0x2000, 8),
    # (0x2020, 8),
    # (0x2040, 8),
]


def main() -> None:
    """Disassemble file."""
    base: int = 0x2000
    in_file: str = "rep_test.bin"

    root_dir: Path = Path(__file__).parent
    out_dir: Path = root_dir / "out"
    out_file: Path = out_dir / (in_file.replace(".", "_") + ".asm")
    out_dir.mkdir(parents=True, exist_ok=True)

    d: N32Dis = N32Dis(loader=ABSFile(base, None, file_path=root_dir / in_file))
    # d.config.hexdump = False
    # d.config.notes = False
    # d.config.dump_cf = False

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

    out: str = d.dis()
    print(d.get_notes())
    print()

    _ = out_file.write_text(out)


if __name__ == "__main__":
    main()
