"""N32 disassembler."""

from .callbacks import noreturn_pstring_sub, noreturn_sub, pstring_sub
from .dis_n32 import DisN32

__all__ = ["DisN32", "noreturn_pstring_sub", "noreturn_sub", "pstring_sub"]
