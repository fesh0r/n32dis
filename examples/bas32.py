"""Disassembler test."""

from pathlib import Path

from n32dis.dis import N32Dis, noreturn_sub
from n32dis.formats.n32 import ABSFile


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

    d.add_sub_callback("j_2DB9", noreturn_sub)
    d.add_nonentry(0x4743)

    out: str = d.dis()
    print(d.get_notes())
    print()

    _ = out_file.write_text(out)


if __name__ == "__main__":
    main()
