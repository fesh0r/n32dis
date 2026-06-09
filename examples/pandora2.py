"""Disassemble PandoraV2_00.rom."""

from pathlib import Path

from n32dis.dis import N32Dis, make_entry, pstring_sub
from n32dis.formats.n32 import ABSFile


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

    d.add_sub_callback("j_F00153", pstring_sub)

    make_entry(d, 0xF00219)
    make_entry(d, 0xF00284)
    make_entry(d, 0xF0017C)

    out: str = d.dis()
    print(d.get_notes())
    print()

    _ = out_file.write_text(out)


if __name__ == "__main__":
    main()
