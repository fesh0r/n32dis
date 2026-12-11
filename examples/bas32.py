"""Disassembler test."""

from pathlib import Path
from typing import TYPE_CHECKING

from n32dis.classification import CfError
from n32dis.classifications import StringCf
from n32dis.commands import (
    make_address,
    make_align,
    make_byte,
    make_cstring,
    make_dword,
    make_entry,
    make_label,
    make_nonentry,
    make_offset_data,
    make_pstring,
    make_string,
    make_word,
)
from n32dis.formatter import char_fmt, uhex_fmt
from n32dis.n32.commands import make_indexdata, make_indextarget
from n32dis.n32.data import acorn
from n32dis.n32.dis import N32Dis
from n32dis.n32.loader.absfile import ABSFile
from n32dis.util import int_from_bytes

if TYPE_CHECKING:
    from n32dis.base import DisRefABC
    from n32dis.commands import Cmd2Args, Cmd3Args, Cmd4Args

o_entries: list[Cmd2Args] = [
    0x2D76,
    0x2D7C,
    (0x5DC, "editor_entry"),
    0x1771,
]
o_nonentries: list[int] = [
    0x4743,
    0x511B,
]
o_label: list[Cmd2Args] = [
    (0x0808, "CONTROL"),
    (0x038C, "INTEXT"),
    (0x16B2, "CALCINTEXT"),
    (0x1EB9, "TRANSSUB"),
    (0x1FE2, "DELBLOCK"),
    (0x1FFD, "DELBLOCK10"),
]
o_byte: list[Cmd3Args] = []
o_word: list[Cmd3Args] = []
o_dword: list[Cmd3Args] = []
o_afloat: list[int] = [
    0x60B7,
    0x612B,
    0x62A7,
    0x62AC,
    0x62B1,
    0x62B6,
    0x62BB,
    0x63A1,
]
o_afloat_array: list[int] = [
    0x6130,
    0x622E,
    0x62C0,
    0x63A6,
]
o_string: list[Cmd3Args] = [
    (0x22C4, 43),
    (0x242E, 5),
    (0x2961, 77),
    (0x29AE, 1),
    (0x29B6, 1),
    (0x29CF, 1),
    (0x29D9, 1),
    (0x29DB, 4),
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
o_pstring: list[Cmd2Args] = [0x22B3, 0x15CF, 0x15D3, 0x15D7]
o_cstring: list[Cmd2Args] = []
o_align2: list[int] = [
    0x21AF,
    0x2B99,
    0x2BAB,
    0x2BD1,
    0x2C03,
    0x2C0D,
    0x2C89,
    0x375D,
    0x376B,
    0x377D,
    0x38A7,
    0x38C9,
    0x3917,
    0x3983,
    0x39F7,
    0x3A01,
    0x3A17,
    0x3B3D,
    0x3B47,
    0x3B5F,
    0x3BA9,
    0x3CA7,
    0x3CBD,
    0x3CCF,
    0x3D09,
    0x3EBF,
    0x3F3D,
    0x3F8D,
    0x3F99,
    0x40A1,
    0x40B5,
    0x40CD,
    0x43A1,
    0x450D,
    0x4533,
    0x454B,
    0x45BB,
    0x45DF,
    0x45E5,
    0x460D,
    0x46BB,
    0x46C5,
    0x46CF,
    0x46E7,
    0x4729,
    0x4743,
    0x491F,
    0x4957,
    0x49EF,
    0x4A1D,
    0x4A49,
    0x4A51,
    0x4A85,
    0x4B07,
    0x4B5D,
    0x4B81,
    0x4BA1,
    0x4BAB,
    0x4BEF,
    0x4C01,
    0x4CB7,
    0x4D09,
    0x4DBB,
    0x4DEF,
    0x4F2D,
    0x4F5F,
    0x4F99,
    0x5037,
    0x50EF,
    0x511B,
    0x5171,
    0x5185,
    0x5209,
    0x520F,
    0x5267,
    0x5271,
    0x52B3,
    0x52BD,
    0x52D3,
    0x52F5,
    0x5313,
    0x531F,
    0x532D,
    0x5373,
    0x53CD,
    0x5481,
    0x5493,
    0x54A1,
    0x54A7,
    0x54DB,
    0x5533,
    0x555B,
    0x557B,
    0x57A9,
    0x57B9,
    0x57C9,
    0x57DB,
    0x57E7,
    0x59A7,
    0x59BD,
    0x59F7,
    0x5A33,
    0x5A39,
    0x5A51,
    0x5A6D,
    0x5A8D,
    0x5AC7,
    0x5B03,
    0x5B59,
    0x5B9B,
    0x5BDB,
    0x5BF1,
    0x5C3B,
    0x5CA5,
    0x5CCD,
    0x5CD3,
    0x5CD9,
    0x5D3D,
    0x5D77,
    0x5DB3,
    0x5DDB,
    0x5E15,
    0x5FC7,
    0x5FD7,
    0x6051,
    0x6061,
    0x65DB,
    0x65E7,
    0x6669,
    0x6677,
    0x6693,
    0x66CB,
]
o_indexdata: list[Cmd4Args] = [
    (0x21EF, 128, 0x22EF),
    (0x2918, 114, 0x2A34),
    (0x2C08, 5),
    (0x3F11, 5),
    (0x4751, 256),
    (0x4A86, 6, 0x4A8A),
    (0x51FD, 5),
    (0x5A1B, 5),
    (0x827, 64),
    (0x5CC, 8),
    (0x5D4, 8),
    (0x230, 30),
    (0x232, 30, 0x230),
    (0x233, 30, 0x230),
    (0x270, 30),
    (0x274, 30, 0x270),
    (0x2EE, 30),
    (0x2F0, 30, 0x2EE),
    (0x335, 29, 0x336),
    (0x336, 29),
    (0x35B, 30, 0x35C),
    (0x35C, 30),
    (0x38F, 5),
    (0x394, 5, 0x38F),
    (0x396, 0x200),
    (0x15C3, 3),
    (0x15CF, 3),
]
o_indextarget: list[Cmd4Args] = []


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


def make_histring(d: DisRefABC, address: Cmd2Args, name: str | None = None) -> tuple[int, str]:
    """Make a hi terminated string classification.

    :param d: DisRefABC instance
    :type d: DisRefABC
    :param address: address or tuple
    :type address: Cmd2Args
    :param name: label name
    :type name: str, optional
    :return: tuple of length and string
    :rtype: tuple[int,str]
    """
    if isinstance(address, tuple):
        if len(address) == 2:
            address, name = address
        else:
            (address,) = address
    msg: str
    length: int = 0
    cur_string: str = ""
    while True:
        cur_char: int = d.get_byte(address + length)
        if cur_char > 127:
            break
        cur_string += chr(cur_char)
        length += 1
    if length < 1:
        msg = f"HiString empty: 0x{address:04X}"
        raise CfError(msg)
    if not d.is_all_init(address, length):
        msg = f"HiString has UNINIT: 0x{address:04X}:0x{address + length:04X}"
        raise CfError(msg)
    if name is not None:
        d.add_label(address, name)
    d.add_cf(address, StringCf(length))
    return length, cur_string


def main() -> None:
    """Disassemble file."""
    base: int = 0x200
    entry: int = 0x204
    in_file: str = "bas32_clean.abs"

    root_dir: Path = Path(__file__).parent
    out_dir: Path = root_dir / "out"
    out_file: Path = out_dir / (in_file.replace(".", "_") + ".asm")
    out_dir.mkdir(parents=True, exist_ok=True)

    d: N32Dis = N32Dis(loader=ABSFile(base, entry, file_path=root_dir / in_file, extra_size=0x4C0))
    # d.config.hexdump = False
    # d.config.notes = False
    # d.config.dump_cf = False

    acorn.data_pandora(d)

    d.add_sub_callback(0x2DB9, brk_sub)

    # editor entrypoint
    _ = make_address(d, 4, 0x200)
    _ = make_offset_data(d, 4, 0x15C3, 0x15CF, 3)

    # keyword table
    _ = make_offset_data(d, 2, 0x22EF, 0x23EF, 128)
    for i in range(0x22EF, 0x23EF, 2):
        target = int_from_bytes(d.get_bytes(i, 2)) + 0x23EF
        if target != 0x23F2:
            l, s = make_histring(d, target)
            s = s.replace("$", "_")
            s = s.replace("(", "_")
            d.add_label(target, f"kw_{s}")
            _ = make_byte(d, target + l, 2)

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
    for i in o_afloat:
        _ = make_byte(d, i, 5)
    for i in o_afloat_array:
        _ = make_byte(d, i)
        c = d.get_byte(i)
        for j in range(c + 1):
            _ = make_byte(d, i + 1 + j * 5, 5)
    for i in o_string:
        _ = make_string(d, i)
    for i in o_pstring:
        _ = make_pstring(d, i)
    for i in o_cstring:
        _ = make_cstring(d, i)
    for i in o_align2:
        _ = make_align(d, i, 2)
    for i in o_indexdata:
        make_indexdata(d, i)
    for i in o_indextarget:
        make_indextarget(d, i)

    d.add_fmt(0x2240, char_fmt, 0)
    d.add_fmt(0x2931, char_fmt, 0)
    d.add_fmt(0x293A, char_fmt, 0)
    d.add_fmt(0x55C8, uhex_fmt, 0)
    d.add_fmt(0x55D1, uhex_fmt, 0)
    d.add_fmt(0x55DA, uhex_fmt, 0)
    d.add_fmt(0x55E3, uhex_fmt, 0)
    d.add_fmt(0x55EC, uhex_fmt, 0)
    d.add_fmt(0x55F5, uhex_fmt, 0)
    d.add_fmt(0x55FE, uhex_fmt, 0)
    d.add_fmt(0x5607, uhex_fmt, 0)
    d.add_fmt(0x5610, uhex_fmt, 0)
    d.add_fmt(0x5619, uhex_fmt, 0)
    d.add_fmt(0x5622, uhex_fmt, 0)
    d.add_fmt(0x562B, uhex_fmt, 0)
    d.add_fmt(0x5634, uhex_fmt, 0)

    out: str = d.dis()
    print(d.get_notes())
    print()

    _ = out_file.write_text(out)


if __name__ == "__main__":
    main()
