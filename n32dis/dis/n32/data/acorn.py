"""Acorn N32 platform data."""

from n32dis.dis import DisRefABC
from n32dis.dis.callbacks import noreturn_sub, pstring_sub
from n32dis.dis.n32.base import N32DisRefABC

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
PANOS_NORETURN: list[str] = [
    "_F_HANDLER",
    "_F_ZSTP",
    "_STOP",
    "_IMP___SIGNAL",
]


def data_pandora(d: DisRefABC) -> None:
    """Pandora platform data.

    :param d: disassembler instance
    :type d: DisRefABC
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


def data_panos(d: DisRefABC) -> None:
    """Panos platform data.

    :param d: disassembler instance
    :type d: DisRefABC
    """
    assert isinstance(d, N32DisRefABC)
    data_pandora(d)
    name: str
    for name in PANOS_NORETURN:
        d.add_sub_callback(name, noreturn_sub)
