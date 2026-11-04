"""Acorn N32 platform data."""

from typing import TYPE_CHECKING

from n32dis.callbacks import noreturn_sub, pstring_sub
from n32dis.n32.base import N32DisRefABC

if TYPE_CHECKING:
    from n32dis.base import DisRefABC

PANDORA_SVC: dict[int, str] = {
    0: "OS_INDIR",
    1: "OS_WRCH",
    2: "OS_STRING",
    3: "OS_ASCI",
    4: "OS_NEWL",
    5: "OS_RDCH",
    6: "OS_BYTE",
    7: "OS_WORD",
    8: "OS_CLI",
    10: "OS_FILE",
    11: "OS_FIND",
    12: "OS_ARGS",
    13: "OS_BGET",
    14: "OS_BPUT",
    15: "OS_GBPB",
    17: "OS_EXIT",
    18: "OS_DEBUG",
    20: "OS_ESCAPE",
    21: "OS_INLINE",
    30: "OS_HANDLER",
    31: "OS_ERROR",
    32: "OS_SVR",
    33: "OS_ABORT",
    40: "OS_SETVDT",
    50: "OS_SPLIT",
    51: "OS_ENTRY",
    52: "OS_VERSION",
    53: "OS_SETVDU",
    54: "OS_CONFIG",
    55: "OS_PRIV",
    56: "OS_NOLOAD",
    57: "OS_CONTROL",
}
PANDORA_NORETURN: list[str] = [
    "OS_EXIT",
    "OS_ABORT",
]
PANDORA_PSTRING: list[str] = [
    "OS_INLINE",
]
PANDORA_IO: dict[int, str] = {
    0xFF_FFF0: "TUBE_R1S_lo",
    0xFF_FFF2: "TUBE_R1D_lo",
    0xFF_FFF4: "TUBE_R2S_lo",
    0xFF_FFF6: "TUBE_R2D_lo",
    0xFF_FFF8: "TUBE_R3S_lo",
    0xFF_FFFA: "TUBE_R3D_lo",
    0xFF_FFFC: "TUBE_R4S_lo",
    0xFF_FFFE: "TUBE_R4D_lo",
    0xFFFF_FFF0: "TUBE_R1S",
    0xFFFF_FFF2: "TUBE_R1D",
    0xFFFF_FFF4: "TUBE_R2S",
    0xFFFF_FFF6: "TUBE_R2D",
    0xFFFF_FFF8: "TUBE_R3S",
    0xFFFF_FFFA: "TUBE_R3D",
    0xFFFF_FFFC: "TUBE_R4S",
    0xFFFF_FFFE: "TUBE_R4D",
}
PANOS_NORETURN: list[str] = [
    "_F_HANDLER",
    "_F_ZSTP",
    "_STOP",
    "_IMP___SIGNAL",
]


def data_pandora(d: DisRefABC, *, include_io: bool = True) -> None:
    """Pandora platform data.

    :param d: disassembler instance
    :type d: DisRefABC
    :param include_io: Include MMIO regions
    :type include_io: bool, optional
    """
    assert isinstance(d, N32DisRefABC)
    svc: int
    name: str
    for svc, name in PANDORA_SVC.items():
        d.add_svc(svc, name)
    for name in PANDORA_NORETURN:
        d.add_sub_callback(name, noreturn_sub)
    for name in PANDORA_PSTRING:
        d.add_sub_callback(name, pstring_sub)
    if include_io:
        d.add_label_region(0xFF_FFF0, 16)
        d.add_label_region(0xFFFF_FFF0, 16, force=True)
        address: int
        for address, name in PANDORA_IO.items():
            d.add_label(address, name)


def data_panos(d: DisRefABC, *, include_io: bool = False) -> None:
    """Panos platform data.

    :param d: disassembler instance
    :type d: DisRefABC
    :param include_io: Include MMIO regions
    :type include_io: bool, optional
    """
    assert isinstance(d, N32DisRefABC)
    data_pandora(d, include_io=include_io)
    name: str
    for name in PANOS_NORETURN:
        d.add_sub_callback(name, noreturn_sub)
