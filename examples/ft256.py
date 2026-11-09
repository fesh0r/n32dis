"""Disassemble ft256.bin."""

from pathlib import Path
from typing import TYPE_CHECKING

from n32dis.commands import make_entry, make_label, make_nonentry
from n32dis.m6502.dis import M6502Dis
from n32dis.m6502.loader.bin64kfile import Bin64KFile

if TYPE_CHECKING:
    from n32dis.commands import Cmd2Args

o_entries: list[Cmd2Args] = [
    (0x2000, "print_char_jmp"),
    (0x2003, "print_str_jmp"),
    (0x2006, "print_crlf_jmp"),
    (0x2009, "init_font_jmp"),
    (0x200C, "init_screen_jmp"),
    (0x2053, "print_char"),
    (0x223F, "print_str"),
    (0x200F, "print_crlf"),
    (0x21EF, "init_font"),
    (0x2229, "init_screen"),
]
o_nonentries: list[int] = []
o_label: list[Cmd2Args] = []


def main() -> None:
    """Disassemble file."""
    base: int = 0x2000
    in_file: str = "ft256.bin"

    root_dir: Path = Path(__file__).parent
    out_dir: Path = root_dir / "out"
    out_file: Path = out_dir / (in_file.replace(".", "_") + ".asm")
    out_dir.mkdir(parents=True, exist_ok=True)

    d: M6502Dis = M6502Dis(loader=Bin64KFile())
    # d.include_notes = False
    # d.dump_cf = False
    # d.include_hexdump = False

    _ = d.add_data(base, file_path=root_dir / in_file)

    for i in o_entries:
        make_entry(d, i)
    for i in o_nonentries:
        make_nonentry(d, i)
    for i in o_label:
        make_label(d, i)

    out: str = d.dis()
    print(d.get_notes())
    print()

    _ = out_file.write_text(out)


if __name__ == "__main__":
    main()
