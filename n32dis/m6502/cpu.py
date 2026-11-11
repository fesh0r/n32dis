"""M6502 cpu class."""

import enum
from typing import TYPE_CHECKING, override

from n32dis.cpu import (
    CondJumpOpcode,
    CpuBase,
    JsrOpcode,
    JumpOpcode,
    Opcode,
    OperandBase,
    OperandType,
    StopOpcode,
    UndError,
)
from n32dis.util import cn, offset_sign_pc, sign_extend8

if TYPE_CHECKING:
    from n32dis.base import DisRefABC, MemorySpaceABC, OpcodeABC

ADDRESS_BITS: int = 16
"""Size of address space in bits."""


class M6502Variant(enum.Enum):
    """M6502 variant enum."""

    NMOS = enum.auto()
    CMOS = enum.auto()
    ROCKWELL = enum.auto()
    ILLEGAL = enum.auto()


class M6502Cpu(CpuBase):
    """M6502 CPU class."""

    def __init__(self, *, mem: MemorySpaceABC, variant: M6502Variant = M6502Variant.NMOS) -> None:
        """Initialise M6502Dis, providing memory dump.

        :param mem: instance of MemorySpaceABC
        :type mem: MemorySpaceABC, optional
        :param variant: 6502 variant
        :type variant: M6502Variant, optional
        """
        super().__init__(mem=mem)
        self._variant: M6502Variant = variant
        """Processor variant."""

    @property
    @override
    def address_bits(self) -> int:
        """Get size of CPU address space in bits.

        :return: address space bits
        :rtype: int
        """
        return ADDRESS_BITS

    @override
    def disassemble_single(self, address: int) -> OpcodeABC:
        """Disassemble single instruction at given address.

        :param address: address to disassemble
        :type address: int
        """
        opcode: OpcodeABC | None
        self.pc: int = address
        self.offset: int = 0
        op8: int = self.fetch_byte()
        if opcode := self._decode_nmos(op8):
            return opcode
        if self._variant in {M6502Variant.CMOS, M6502Variant.ROCKWELL}:
            if opcode := self._decode_cmos(op8):
                return opcode
        if self._variant == M6502Variant.ROCKWELL:
            if opcode := self._decode_rockwell(op8):
                return opcode
        if self._variant == M6502Variant.ILLEGAL:
            if opcode := self._decode_illegal(op8):
                return opcode
        msg = "Unknown opcode"
        raise UndError(op8, self.pc, msg)

    def _decode_nmos(self, op8: int) -> OpcodeABC | None:
        """Decode NMOS 6502 instruction."""
        match op8:
            case 0x00:
                return StopOpcode(1, "BRK", [])
            case 0x20:
                return JsrOpcode(3, "JSR", [self._op_abs()], t=0)
            case 0x40:
                return StopOpcode(1, "RTI", [])
            case 0x60:
                return StopOpcode(1, "RTS", [])
            case 0xA0:
                return Opcode(2, "LDY", [self._op_imm()])
            case 0xC0:
                return Opcode(2, "CPY", [self._op_imm()])
            case 0xE0:
                return Opcode(2, "CPX", [self._op_imm()])

            case 0x24:
                return Opcode(2, "BIT", [self._op_zp()])
            case 0x84:
                return Opcode(2, "STY", [self._op_zp()])
            case 0xA4:
                return Opcode(2, "LDY", [self._op_zp()])
            case 0xC4:
                return Opcode(2, "CPY", [self._op_zp()])
            case 0xE4:
                return Opcode(2, "CPX", [self._op_zp()])

            case 0x08:
                return Opcode(1, "PHP", [])
            case 0x28:
                return Opcode(1, "PLP", [])
            case 0x48:
                return Opcode(1, "PHA", [])
            case 0x68:
                return Opcode(1, "PLA", [])
            case 0x88:
                return Opcode(1, "DEY", [])
            case 0xA8:
                return Opcode(1, "TAY", [])
            case 0xC8:
                return Opcode(1, "INY", [])
            case 0xE8:
                return Opcode(1, "INX", [])

            case 0x2C:
                return Opcode(3, "BIT", [self._op_abs()])
            case 0x4C:
                return JumpOpcode(3, "JMP", [self._op_abs()], t=0)
            case 0x6C:
                return JumpOpcode(3, "JMP", [self._op_indabs()], t=0)
            case 0x8C:
                return Opcode(3, "STY", [self._op_abs()])
            case 0xAC:
                return Opcode(3, "LDY", [self._op_abs()])
            case 0xCC:
                return Opcode(3, "CPY", [self._op_abs()])
            case 0xEC:
                return Opcode(3, "CPX", [self._op_abs()])

            case 0x10:
                return CondJumpOpcode(2, "BPL", [self._op_rel()], t=0)
            case 0x30:
                return CondJumpOpcode(2, "BMI", [self._op_rel()], t=0)
            case 0x50:
                return CondJumpOpcode(2, "BVC", [self._op_rel()], t=0)
            case 0x70:
                return CondJumpOpcode(2, "BVS", [self._op_rel()], t=0)
            case 0x90:
                return CondJumpOpcode(2, "BCC", [self._op_rel()], t=0)
            case 0xB0:
                return CondJumpOpcode(2, "BCS", [self._op_rel()], t=0)
            case 0xD0:
                return CondJumpOpcode(2, "BNE", [self._op_rel()], t=0)
            case 0xF0:
                return CondJumpOpcode(2, "BEQ", [self._op_rel()], t=0)

            case 0x94:
                return Opcode(2, "STY", [self._op_zpx()])
            case 0xB4:
                return Opcode(2, "LDY", [self._op_zpx()])

            case 0x18:
                return Opcode(1, "CLC", [])
            case 0x38:
                return Opcode(1, "SEC", [])
            case 0x58:
                return Opcode(1, "CLI", [])
            case 0x78:
                return Opcode(1, "SEI", [])
            case 0x98:
                return Opcode(1, "TYA", [])
            case 0xB8:
                return Opcode(1, "CLV", [])
            case 0xD8:
                return Opcode(1, "CLD", [])
            case 0xF8:
                return Opcode(1, "SED", [])

            case 0xBC:
                return Opcode(3, "LDY", [self._op_absx()])

            case 0x01:
                return Opcode(2, "ORA", [self._op_indx()])
            case 0x21:
                return Opcode(2, "AND", [self._op_indx()])
            case 0x41:
                return Opcode(2, "EOR", [self._op_indx()])
            case 0x61:
                return Opcode(2, "ADC", [self._op_indx()])
            case 0x81:
                return Opcode(2, "STA", [self._op_indx()])
            case 0xA1:
                return Opcode(2, "LDA", [self._op_indx()])
            case 0xC1:
                return Opcode(2, "CMP", [self._op_indx()])
            case 0xE1:
                return Opcode(2, "SBC", [self._op_indx()])

            case 0x05:
                return Opcode(2, "ORA", [self._op_zp()])
            case 0x25:
                return Opcode(2, "AND", [self._op_zp()])
            case 0x45:
                return Opcode(2, "EOR", [self._op_zp()])
            case 0x65:
                return Opcode(2, "ADC", [self._op_zp()])
            case 0x85:
                return Opcode(2, "STA", [self._op_zp()])
            case 0xA5:
                return Opcode(2, "LDA", [self._op_zp()])
            case 0xC5:
                return Opcode(2, "CMP", [self._op_zp()])
            case 0xE5:
                return Opcode(2, "SBC", [self._op_zp()])

            case 0x09:
                return Opcode(2, "ORA", [self._op_imm()])
            case 0x29:
                return Opcode(2, "AND", [self._op_imm()])
            case 0x49:
                return Opcode(2, "EOR", [self._op_imm()])
            case 0x69:
                return Opcode(2, "ADC", [self._op_imm()])
            case 0xA9:
                return Opcode(2, "LDA", [self._op_imm()])
            case 0xC9:
                return Opcode(2, "CMP", [self._op_imm()])
            case 0xE9:
                return Opcode(2, "SBC", [self._op_imm()])

            case 0x0D:
                return Opcode(3, "ORA", [self._op_abs()])
            case 0x2D:
                return Opcode(3, "AND", [self._op_abs()])
            case 0x4D:
                return Opcode(3, "EOR", [self._op_abs()])
            case 0x6D:
                return Opcode(3, "ADC", [self._op_abs()])
            case 0x8D:
                return Opcode(3, "STA", [self._op_abs()])
            case 0xAD:
                return Opcode(3, "LDA", [self._op_abs()])
            case 0xCD:
                return Opcode(3, "CMP", [self._op_abs()])
            case 0xED:
                return Opcode(3, "SBC", [self._op_abs()])

            case 0x11:
                return Opcode(2, "ORA", [self._op_indy()])
            case 0x31:
                return Opcode(2, "AND", [self._op_indy()])
            case 0x51:
                return Opcode(2, "EOR", [self._op_indy()])
            case 0x71:
                return Opcode(2, "ADC", [self._op_indy()])
            case 0x91:
                return Opcode(2, "STA", [self._op_indy()])
            case 0xB1:
                return Opcode(2, "LDA", [self._op_indy()])
            case 0xD1:
                return Opcode(2, "CMP", [self._op_indy()])
            case 0xF1:
                return Opcode(2, "SBC", [self._op_indy()])

            case 0x15:
                return Opcode(2, "ORA", [self._op_zpx()])
            case 0x35:
                return Opcode(2, "AND", [self._op_zpx()])
            case 0x55:
                return Opcode(2, "EOR", [self._op_zpx()])
            case 0x75:
                return Opcode(2, "ADC", [self._op_zpx()])
            case 0x95:
                return Opcode(2, "STA", [self._op_zpx()])
            case 0xB5:
                return Opcode(2, "LDA", [self._op_zpx()])
            case 0xD5:
                return Opcode(2, "CMP", [self._op_zpx()])
            case 0xF5:
                return Opcode(2, "SBC", [self._op_zpx()])

            case 0x19:
                return Opcode(3, "ORA", [self._op_absy()])
            case 0x39:
                return Opcode(3, "AND", [self._op_absy()])
            case 0x59:
                return Opcode(3, "EOR", [self._op_absy()])
            case 0x79:
                return Opcode(3, "ADC", [self._op_absy()])
            case 0x99:
                return Opcode(3, "STA", [self._op_absy()])
            case 0xB9:
                return Opcode(3, "LDA", [self._op_absy()])
            case 0xD9:
                return Opcode(3, "CMP", [self._op_absy()])
            case 0xF9:
                return Opcode(3, "SBC", [self._op_absy()])

            case 0x1D:
                return Opcode(3, "ORA", [self._op_absx()])
            case 0x3D:
                return Opcode(3, "AND", [self._op_absx()])
            case 0x5D:
                return Opcode(3, "EOR", [self._op_absx()])
            case 0x7D:
                return Opcode(3, "ADC", [self._op_absx()])
            case 0x9D:
                return Opcode(3, "STA", [self._op_absx()])
            case 0xBD:
                return Opcode(3, "LDA", [self._op_absx()])
            case 0xDD:
                return Opcode(3, "CMP", [self._op_absx()])
            case 0xFD:
                return Opcode(3, "SBC", [self._op_absx()])

            case 0xA2:
                return Opcode(2, "LDX", [self._op_imm()])

            case 0x06:
                return Opcode(2, "ASL", [self._op_zp()])
            case 0x26:
                return Opcode(2, "ROL", [self._op_zp()])
            case 0x46:
                return Opcode(2, "LSR", [self._op_zp()])
            case 0x66:
                return Opcode(2, "ROR", [self._op_zp()])
            case 0x86:
                return Opcode(2, "STX", [self._op_zp()])
            case 0xA6:
                return Opcode(2, "LDX", [self._op_zp()])
            case 0xC6:
                return Opcode(2, "DEC", [self._op_zp()])
            case 0xE6:
                return Opcode(2, "INC", [self._op_zp()])

            case 0x0A:
                return Opcode(1, "ASL", [self._op_acc()])
            case 0x2A:
                return Opcode(1, "ROL", [self._op_acc()])
            case 0x4A:
                return Opcode(1, "LSR", [self._op_acc()])
            case 0x6A:
                return Opcode(1, "ROR", [self._op_acc()])
            case 0x8A:
                return Opcode(1, "TXA", [])
            case 0xAA:
                return Opcode(1, "TAX", [])
            case 0xCA:
                return Opcode(1, "DEX", [])
            case 0xEA:
                return Opcode(1, "NOP", [])

            case 0x0E:
                return Opcode(3, "ASL", [self._op_abs()])
            case 0x2E:
                return Opcode(3, "ROL", [self._op_abs()])
            case 0x4E:
                return Opcode(3, "LSR", [self._op_abs()])
            case 0x6E:
                return Opcode(3, "ROR", [self._op_abs()])
            case 0x8E:
                return Opcode(3, "STX", [self._op_abs()])
            case 0xAE:
                return Opcode(3, "LDX", [self._op_abs()])
            case 0xCE:
                return Opcode(3, "DEC", [self._op_abs()])
            case 0xEE:
                return Opcode(3, "INC", [self._op_abs()])

            case 0x16:
                return Opcode(2, "ASL", [self._op_zpx()])
            case 0x36:
                return Opcode(2, "ROL", [self._op_zpx()])
            case 0x56:
                return Opcode(2, "LSR", [self._op_zpx()])
            case 0x76:
                return Opcode(2, "ROR", [self._op_zpx()])
            case 0x96:
                return Opcode(2, "STX", [self._op_zpy()])
            case 0xB6:
                return Opcode(2, "LDX", [self._op_zpy()])
            case 0xD6:
                return Opcode(2, "DEC", [self._op_zpx()])
            case 0xF6:
                return Opcode(2, "INC", [self._op_zpx()])

            case 0x9A:
                return Opcode(1, "TXS", [])
            case 0xBA:
                return Opcode(1, "TSX", [])

            case 0x1E:
                return Opcode(3, "ASL", [self._op_absx()])
            case 0x3E:
                return Opcode(3, "ROL", [self._op_absx()])
            case 0x5E:
                return Opcode(3, "LSR", [self._op_absx()])
            case 0x7E:
                return Opcode(3, "ROR", [self._op_absx()])
            case 0xBE:
                return Opcode(3, "LDX", [self._op_absy()])
            case 0xDE:
                return Opcode(3, "DEC", [self._op_absx()])
            case 0xFE:
                return Opcode(3, "INC", [self._op_absx()])

            case _:
                return None

    def _decode_cmos(self, op8: int) -> OpcodeABC | None:
        """Decode CMOS 6502 instruction."""
        match op8:
            case 0x80:
                return JumpOpcode(2, "BRA", [self._op_rel()], t=0)

            case 0x04:
                return Opcode(2, "TSB", [self._op_zp()])
            case 0x64:
                return Opcode(2, "STZ", [self._op_zp()])

            case 0x0C:
                return Opcode(3, "TSB", [self._op_abs()])

            case 0x14:
                return Opcode(2, "TRB", [self._op_zp()])
            case 0x24:
                return Opcode(2, "BIT", [self._op_zpx()])
            case 0x64:
                return Opcode(2, "STZ", [self._op_zpx()])

            case 0x1C:
                return Opcode(3, "TRB", [self._op_abs()])
            case 0x3C:
                return Opcode(3, "BIT", [self._op_absx()])
            case 0x7C:
                return JumpOpcode(3, "JMP", [self._op_indabsx()], t=0)
            case 0x9C:
                return Opcode(3, "STZ", [self._op_abs()])

            case 0x89:
                return Opcode(2, "BIT", [self._op_imm()])

            case 0x12:
                return Opcode(2, "ORA", [self._op_ind()])
            case 0x32:
                return Opcode(2, "AND", [self._op_ind()])
            case 0x52:
                return Opcode(2, "EOR", [self._op_ind()])
            case 0x72:
                return Opcode(2, "ADC", [self._op_ind()])
            case 0x92:
                return Opcode(2, "STA", [self._op_ind()])
            case 0xB2:
                return Opcode(2, "LDA", [self._op_ind()])
            case 0xD2:
                return Opcode(2, "CMP", [self._op_ind()])
            case 0xF2:
                return Opcode(2, "SBC", [self._op_ind()])

            case 0x1A:
                return Opcode(1, "INC", [self._op_acc()])
            case 0x3A:
                return Opcode(1, "DEC", [self._op_acc()])
            case 0x5A:
                return Opcode(1, "PHY", [])
            case 0x7A:
                return Opcode(1, "PLY", [])
            case 0xDA:
                return Opcode(1, "PHX", [])
            case 0xFA:
                return Opcode(1, "PLX", [])

            case 0x9E:
                return Opcode(3, "STZ", [self._op_absx()])

            case _:
                return None

    def _decode_rockwell(self, op8: int) -> OpcodeABC | None:
        """Decode ROCKWELL 6502 instruction."""
        match op8:
            case 0x07:
                return Opcode(2, "RMB0", [self._op_zp()])
            case 0x17:
                return Opcode(2, "RMB1", [self._op_zp()])
            case 0x27:
                return Opcode(2, "RMB2", [self._op_zp()])
            case 0x37:
                return Opcode(2, "RMB3", [self._op_zp()])
            case 0x47:
                return Opcode(2, "RMB4", [self._op_zp()])
            case 0x57:
                return Opcode(2, "RMB5", [self._op_zp()])
            case 0x67:
                return Opcode(2, "RMB6", [self._op_zp()])
            case 0x77:
                return Opcode(2, "RMB7", [self._op_zp()])

            case 0x87:
                return Opcode(2, "SMB0", [self._op_zp()])
            case 0x97:
                return Opcode(2, "SMB1", [self._op_zp()])
            case 0xA7:
                return Opcode(2, "SMB2", [self._op_zp()])
            case 0xB7:
                return Opcode(2, "SMB3", [self._op_zp()])
            case 0xC7:
                return Opcode(2, "SMB4", [self._op_zp()])
            case 0xD7:
                return Opcode(2, "SMB5", [self._op_zp()])
            case 0xE7:
                return Opcode(2, "SMB6", [self._op_zp()])
            case 0xF7:
                return Opcode(2, "SMB7", [self._op_zp()])

            case 0x0F:
                return JumpOpcode(3, "BBR0", [self._op_zp(), self._op_rel(3)], t=1)
            case 0x1F:
                return JumpOpcode(3, "BBR1", [self._op_zp(), self._op_rel(3)], t=1)
            case 0x2F:
                return JumpOpcode(3, "BBR2", [self._op_zp(), self._op_rel(3)], t=1)
            case 0x3F:
                return JumpOpcode(3, "BBR3", [self._op_zp(), self._op_rel(3)], t=1)
            case 0x4F:
                return JumpOpcode(3, "BBR4", [self._op_zp(), self._op_rel(3)], t=1)
            case 0x5F:
                return JumpOpcode(3, "BBR5", [self._op_zp(), self._op_rel(3)], t=1)
            case 0x6F:
                return JumpOpcode(3, "BBR6", [self._op_zp(), self._op_rel(3)], t=1)
            case 0x7F:
                return JumpOpcode(3, "BBR7", [self._op_zp(), self._op_rel(3)], t=1)

            case 0x8F:
                return JumpOpcode(3, "BBS0", [self._op_zp(), self._op_rel(3)], t=1)
            case 0x9F:
                return JumpOpcode(3, "BBS1", [self._op_zp(), self._op_rel(3)], t=1)
            case 0xAF:
                return JumpOpcode(3, "BBS2", [self._op_zp(), self._op_rel(3)], t=1)
            case 0xBF:
                return JumpOpcode(3, "BBS3", [self._op_zp(), self._op_rel(3)], t=1)
            case 0xCF:
                return JumpOpcode(3, "BBS4", [self._op_zp(), self._op_rel(3)], t=1)
            case 0xDF:
                return JumpOpcode(3, "BBS5", [self._op_zp(), self._op_rel(3)], t=1)
            case 0xEF:
                return JumpOpcode(3, "BBS6", [self._op_zp(), self._op_rel(3)], t=1)
            case 0xFF:
                return JumpOpcode(3, "BBS7", [self._op_zp(), self._op_rel(3)], t=1)

            case _:
                return None

    def _decode_illegal(self, op8: int) -> OpcodeABC | None:
        """Decode ILLEGAL 6502 instruction."""
        match op8:
            case 0x9C:
                return Opcode(3, "SHY", [self._op_absx()])

            case 0x9E:
                return Opcode(3, "SHY", [self._op_absy()])

            case 0x03:
                return Opcode(2, "SLO", [self._op_indx()])
            case 0x23:
                return Opcode(2, "RLA", [self._op_indx()])
            case 0x43:
                return Opcode(2, "SRE", [self._op_indx()])
            case 0x63:
                return Opcode(2, "RRA", [self._op_indx()])
            case 0x83:
                return Opcode(2, "SAX", [self._op_indx()])
            case 0xA3:
                return Opcode(2, "LAX", [self._op_indx()])
            case 0xC3:
                return Opcode(2, "DCP", [self._op_indx()])
            case 0xE3:
                return Opcode(2, "ISC", [self._op_indx()])

            case 0x07:
                return Opcode(2, "SLO", [self._op_zp()])
            case 0x27:
                return Opcode(2, "RLA", [self._op_zp()])
            case 0x47:
                return Opcode(2, "SRE", [self._op_zp()])
            case 0x67:
                return Opcode(2, "RRA", [self._op_zp()])
            case 0x87:
                return Opcode(2, "SAX", [self._op_zp()])
            case 0xA7:
                return Opcode(2, "LAX", [self._op_zp()])
            case 0xC7:
                return Opcode(2, "DCP", [self._op_zp()])
            case 0xE7:
                return Opcode(2, "ISC", [self._op_zp()])

            case 0x0B:
                return Opcode(2, "ANC", [self._op_imm()])
            case 0x2B:
                return Opcode(2, "ANC", [self._op_imm()])
            case 0x4B:
                return Opcode(2, "ASR", [self._op_imm()])
            case 0x6B:
                return Opcode(2, "ARR", [self._op_imm()])
            case 0x8B:
                return Opcode(2, "XAA", [self._op_imm()])
            case 0xAB:
                return Opcode(2, "LAX", [self._op_imm()])
            case 0xCB:
                return Opcode(2, "SBX", [self._op_imm()])
            case 0xEB:
                return Opcode(2, "SBCi", [self._op_imm()])

            case 0x0F:
                return Opcode(3, "SLO", [self._op_abs()])
            case 0x2F:
                return Opcode(3, "RLA", [self._op_abs()])
            case 0x4F:
                return Opcode(3, "SRE", [self._op_abs()])
            case 0x6F:
                return Opcode(3, "RRA", [self._op_abs()])
            case 0x8F:
                return Opcode(3, "SAX", [self._op_abs()])
            case 0xAF:
                return Opcode(3, "LAX", [self._op_abs()])
            case 0xCF:
                return Opcode(3, "DCP", [self._op_abs()])
            case 0xEF:
                return Opcode(3, "ISC", [self._op_abs()])

            case 0x13:
                return Opcode(2, "SLO", [self._op_indy()])
            case 0x33:
                return Opcode(2, "RLA", [self._op_indy()])
            case 0x53:
                return Opcode(2, "SRE", [self._op_indy()])
            case 0x73:
                return Opcode(2, "RRA", [self._op_indy()])
            case 0x93:
                return Opcode(2, "SHA", [self._op_indy()])
            case 0xB3:
                return Opcode(2, "LAX", [self._op_indy()])
            case 0xD3:
                return Opcode(2, "DCP", [self._op_indy()])
            case 0xF3:
                return Opcode(2, "ISC", [self._op_indy()])

            case 0x17:
                return Opcode(2, "SLO", [self._op_zpx()])
            case 0x37:
                return Opcode(2, "RLA", [self._op_zpx()])
            case 0x57:
                return Opcode(2, "SRE", [self._op_zpx()])
            case 0x77:
                return Opcode(2, "RRA", [self._op_zpx()])
            case 0x97:
                return Opcode(2, "SAX", [self._op_zpx()])
            case 0xB7:
                return Opcode(2, "LAX", [self._op_zpx()])
            case 0xD7:
                return Opcode(2, "DCP", [self._op_zpx()])
            case 0xF7:
                return Opcode(2, "ISC", [self._op_zpx()])

            case 0x18:
                return Opcode(3, "SLO", [self._op_absy()])
            case 0x38:
                return Opcode(3, "RLA", [self._op_absy()])
            case 0x58:
                return Opcode(3, "SRE", [self._op_absy()])
            case 0x78:
                return Opcode(3, "RRA", [self._op_absy()])
            case 0x98:
                return Opcode(3, "SHS", [self._op_absy()])
            case 0xB8:
                return Opcode(3, "LAS", [self._op_absy()])
            case 0xD8:
                return Opcode(3, "DCP", [self._op_absy()])
            case 0xF8:
                return Opcode(3, "ISC", [self._op_absy()])

            case 0x18:
                return Opcode(3, "SLO", [self._op_absx()])
            case 0x38:
                return Opcode(3, "RLA", [self._op_absx()])
            case 0x58:
                return Opcode(3, "SRE", [self._op_absx()])
            case 0x78:
                return Opcode(3, "RRA", [self._op_absx()])
            case 0x98:
                return Opcode(3, "SHA", [self._op_absx()])
            case 0xB8:
                return Opcode(3, "LAX", [self._op_absx()])
            case 0xD8:
                return Opcode(3, "DCP", [self._op_absx()])
            case 0xF8:
                return Opcode(3, "ISC", [self._op_absx()])

            case _:
                return None

    def _op_acc(self) -> OperandBase:
        """Accumulator addressing mode."""
        return AccOperand()

    def _op_imm(self) -> OperandBase:
        """Immediate addressing mode."""
        op: int = self.fetch_byte()
        return ImmOperand(op)

    def _op_rel(self, opcode_size: int = 2) -> OperandBase:
        """Relative addressing mode."""
        op: int = sign_extend8(self.fetch_byte())
        return RelOperand(op, opcode_size=opcode_size)

    def _op_zpx(self) -> OperandBase:
        """Zero page X addressing mode."""
        op: int = self.fetch_byte()
        return ZpXOperand(op)

    def _op_zpy(self) -> OperandBase:
        """Zero page Y addressing mode."""
        op: int = self.fetch_byte()
        return ZpYOperand(op)

    def _op_abs(self) -> OperandBase:
        """Absolute addressing mode."""
        op: int = int.from_bytes(self.fetch_bytes(2), byteorder="little")
        return AbsOperand(op)

    def _op_absx(self) -> OperandBase:
        """Absolute X addressing mode."""
        op: int = int.from_bytes(self.fetch_bytes(2), byteorder="little")
        return AbsXOperand(op)

    def _op_absy(self) -> OperandBase:
        """Absolute Y addressing mode."""
        op: int = int.from_bytes(self.fetch_bytes(2), byteorder="little")
        return AbsYOperand(op)

    def _op_ind(self) -> OperandBase:
        """Indirect zero page addressing mode."""
        op: int = self.fetch_byte()
        return IndOperand(op)

    def _op_indx(self) -> OperandBase:
        """Indirect zero page X addressing mode."""
        op: int = self.fetch_byte()
        return IndXOperand(op)

    def _op_indy(self) -> OperandBase:
        """Indirect zero page Y addressing mode."""
        op: int = self.fetch_byte()
        return IndYOperand(op)

    def _op_indabs(self) -> OperandBase:
        """Absolute indirect addressing mode."""
        op: int = int.from_bytes(self.fetch_bytes(2), byteorder="little")
        return IndAbsOperand(op)

    def _op_zp(self) -> OperandBase:
        """Zero page addressing mode."""
        op: int = self.fetch_byte()
        return ZpOperand(op)

    def _op_indabsx(self) -> OperandBase:
        """Absolute indirect X addressing mode."""
        op: int = int.from_bytes(self.fetch_bytes(2), byteorder="little")
        return IndAbsXOperand(op)


class AccOperand(OperandBase):
    """Accumulator operand."""

    def __init__(self) -> None:
        """Initialise AccOperand."""
        super().__init__(v=0)

    @override
    def __repr__(self) -> str:
        return f"{cn(self)}(t={self.type})"

    @override
    def __str__(self) -> str:
        return "A"


class ImmOperand(OperandBase):
    """Immediate operand."""

    def __init__(self, v: int, *, t: OperandType = OperandType.DATA) -> None:
        """Initialise ZpOperand.

        :param v: value
        :type v: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        assert 0 <= v <= 0xFF
        super().__init__(v, t=t)

    @override
    def __str__(self) -> str:
        return f"#&{self.value:02X}"


class RelOperand(OperandBase):
    """Relative Operand class."""

    def __init__(self, v: int, *, t: OperandType = OperandType.ADDRESS, opcode_size: int = 2) -> None:
        """Initialise RelOperand.

        :param v: value
        :type v: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        assert -128 <= v <= 127
        super().__init__(v, t=t)
        self.opcode_size: int = opcode_size
        """Size of opcode, for PC offset."""

    @override
    def __str__(self) -> str:
        return f"*{offset_sign_pc(self.value)}"

    @override
    def target(self, address: int, d: DisRefABC) -> int | None:
        """Return target address of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: target address
        :rtype: int|None
        """
        assert self._address == address
        assert self._address is not None
        return self._address + self.opcode_size + self.value

    @override
    def emit(self, address: int, d: DisRefABC) -> str:
        """Emit string representation of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: string representation of operand
        :rtype: str
        """
        assert self._address == address
        assert self._address is not None
        target: int | None = self.target(self._address, d)
        assert target is not None
        label: str | None
        if label := d.get_label(target):
            return label
        return f"&{target:04X}"


class ZpOperand(OperandBase):
    """Zero page Operand class."""

    def __init__(self, v: int, *, t: OperandType = OperandType.ADDRESS) -> None:
        """Initialise ZpOperand.

        :param v: value
        :type v: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        assert 0 <= v <= 0xFF
        super().__init__(v, t=t)

    @override
    def __str__(self) -> str:
        return f"&{self.value:02X}"

    @override
    def target(self, address: int, d: DisRefABC) -> int | None:
        """Return target address of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: target address
        :rtype: int|None
        """
        assert self._address == address
        assert self._address is not None
        return self.value

    @override
    def emit(self, address: int, d: DisRefABC) -> str:
        """Emit string representation of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: string representation of operand
        :rtype: str
        """
        assert self._address == address
        assert self._address is not None
        target: int | None = self.target(self._address, d)
        assert target is not None
        label: str | None
        if label := d.get_label(target):
            return label
        return f"&{target:02X}"


class ZpXOperand(OperandBase):
    """Zero page X Operand class."""

    def __init__(self, v: int, *, t: OperandType = OperandType.ADDRESS) -> None:
        """Initialise ZpXOperand.

        :param v: value
        :type v: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        assert 0 <= v <= 0xFF
        super().__init__(v, t=t)

    @override
    def __str__(self) -> str:
        return f"&{self.value:02X},X"

    @override
    def target_indirect(self, address: int, d: DisRefABC) -> int | None:
        """Return indirect target address of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: indirect target address
        :rtype: int|None
        """
        assert self._address == address
        assert self._address is not None
        return self.value

    @override
    def emit(self, address: int, d: DisRefABC) -> str:
        """Emit string representation of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: string representation of operand
        :rtype: str
        """
        assert self._address == address
        assert self._address is not None
        target: int | None = self.target_indirect(self._address, d)
        assert target is not None
        label: str | None
        if label := d.get_label(target):
            return f"{label},X"
        return f"&{target:02X},X"


class ZpYOperand(OperandBase):
    """Zero page Y Operand class."""

    def __init__(self, v: int, *, t: OperandType = OperandType.ADDRESS) -> None:
        """Initialise ZpYOperand.

        :param v: value
        :type v: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        assert 0 <= v <= 0xFF
        super().__init__(v, t=t)

    @override
    def __str__(self) -> str:
        return f"&{self.value:02X},Y"

    @override
    def target_indirect(self, address: int, d: DisRefABC) -> int | None:
        """Return indirect target address of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: indirect target address
        :rtype: int|None
        """
        assert self._address == address
        assert self._address is not None
        return self.value

    @override
    def emit(self, address: int, d: DisRefABC) -> str:
        """Emit string representation of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: string representation of operand
        :rtype: str
        """
        assert self._address == address
        assert self._address is not None
        target: int | None = self.target_indirect(self._address, d)
        assert target is not None
        label: str | None
        if label := d.get_label(target):
            return f"{label},Y"
        return f"&{target:02X},Y"


class AbsOperand(OperandBase):
    """Absolute Operand class."""

    def __init__(self, v: int, *, t: OperandType = OperandType.ADDRESS) -> None:
        """Initialise AbsOperand.

        :param v: value
        :type v: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        assert 0 <= v <= 0xFFFF
        super().__init__(v, t=t)

    @override
    def __str__(self) -> str:
        return f"&{self.value:04X}"

    @override
    def target(self, address: int, d: DisRefABC) -> int | None:
        """Return target address of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: target address
        :rtype: int|None
        """
        assert self._address == address
        assert self._address is not None
        return self.value

    @override
    def emit(self, address: int, d: DisRefABC) -> str:
        """Emit string representation of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: string representation of operand
        :rtype: str
        """
        assert self._address == address
        assert self._address is not None
        target: int | None = self.target(self._address, d)
        assert target is not None
        label: str | None
        if label := d.get_label(target):
            return label
        return f"&{target:04X}"


class AbsXOperand(OperandBase):
    """Absolute X Operand class."""

    def __init__(self, v: int, *, t: OperandType = OperandType.ADDRESS) -> None:
        """Initialise AbsXOperand.

        :param v: value
        :type v: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        assert 0 <= v <= 0xFFFF
        super().__init__(v, t=t)

    @override
    def __str__(self) -> str:
        return f"&{self.value:04X},X"

    @override
    def target_indirect(self, address: int, d: DisRefABC) -> int | None:
        """Return indirect target address of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: indirect target address
        :rtype: int|None
        """
        assert self._address == address
        assert self._address is not None
        return self.value

    @override
    def emit(self, address: int, d: DisRefABC) -> str:
        """Emit string representation of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: string representation of operand
        :rtype: str
        """
        assert self._address == address
        assert self._address is not None
        target: int | None = self.target_indirect(self._address, d)
        assert target is not None
        label: str | None
        if label := d.get_label(target):
            return f"{label},X"
        return f"&{target:04X},X"


class AbsYOperand(OperandBase):
    """Absolute Y Operand class."""

    def __init__(self, v: int, *, t: OperandType = OperandType.ADDRESS) -> None:
        """Initialise AbsYOperand.

        :param v: value
        :type v: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        assert 0 <= v <= 0xFFFF
        super().__init__(v, t=t)

    @override
    def __str__(self) -> str:
        return f"&{self.value:04X},Y"

    @override
    def target_indirect(self, address: int, d: DisRefABC) -> int | None:
        """Return indirect target address of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: indirect target address
        :rtype: int|None
        """
        assert self._address == address
        assert self._address is not None
        return self.value

    @override
    def emit(self, address: int, d: DisRefABC) -> str:
        """Emit string representation of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: string representation of operand
        :rtype: str
        """
        assert self._address == address
        assert self._address is not None
        target: int | None = self.target_indirect(self._address, d)
        assert target is not None
        label: str | None
        if label := d.get_label(target):
            return f"{label},Y"
        return f"&{target:04X},Y"


class IndXOperand(OperandBase):
    """Indirect zero page X Operand class."""

    def __init__(self, v: int, *, t: OperandType = OperandType.ADDRESS) -> None:
        """Initialise IndXOperand.

        :param v: value
        :type v: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        assert 0 <= v <= 0xFF
        super().__init__(v, t=t)

    @override
    def __str__(self) -> str:
        return f"(&{self.value:02X},X)"

    @override
    def target_indirect(self, address: int, d: DisRefABC) -> int | None:
        """Return indirect target address of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: indirect target address
        :rtype: int|None
        """
        assert self._address == address
        assert self._address is not None
        return self.value

    @override
    def emit(self, address: int, d: DisRefABC) -> str:
        """Emit string representation of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: string representation of operand
        :rtype: str
        """
        assert self._address == address
        assert self._address is not None
        target: int | None = self.target_indirect(self._address, d)
        assert target is not None
        label: str | None
        if label := d.get_label(target):
            return f"({label},X)"
        return f"(&{target:02X},X)"


class IndYOperand(OperandBase):
    """Indirect zero page Y Operand class."""

    def __init__(self, v: int, *, t: OperandType = OperandType.ADDRESS) -> None:
        """Initialise IndYOperand.

        :param v: value
        :type v: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        assert 0 <= v <= 0xFF
        super().__init__(v, t=t)

    @override
    def __str__(self) -> str:
        return f"(&{self.value:02X}),Y"

    @override
    def target_indirect(self, address: int, d: DisRefABC) -> int | None:
        """Return indirect target address of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: indirect target address
        :rtype: int|None
        """
        assert self._address == address
        assert self._address is not None
        return self.value

    @override
    def emit(self, address: int, d: DisRefABC) -> str:
        """Emit string representation of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: string representation of operand
        :rtype: str
        """
        assert self._address == address
        assert self._address is not None
        target: int | None = self.target_indirect(self._address, d)
        assert target is not None
        label: str | None
        if label := d.get_label(target):
            return f"({label}),Y"
        return f"(&{target:02X}),Y"


class IndAbsOperand(OperandBase):
    """Indirect absolute Operand class."""

    def __init__(self, v: int, *, t: OperandType = OperandType.ADDRESS) -> None:
        """Initialise IndAbsOperand.

        :param v: value
        :type v: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        assert 0 <= v <= 0xFFFF
        super().__init__(v, t=t)

    @override
    def __str__(self) -> str:
        return f"&{self.value:04X}"

    @override
    def target_indirect(self, address: int, d: DisRefABC) -> int | None:
        """Return indirect target address of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: indirect target address
        :rtype: int|None
        """
        assert self._address == address
        assert self._address is not None
        return self.value

    @override
    def emit(self, address: int, d: DisRefABC) -> str:
        """Emit string representation of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: string representation of operand
        :rtype: str
        """
        assert self._address == address
        assert self._address is not None
        target: int | None = self.target_indirect(self._address, d)
        assert target is not None
        label: str | None
        if label := d.get_label(target):
            return f"({label})"
        return f"(&{target:04X})"


class IndOperand(OperandBase):
    """Indirect zero page Operand class."""

    def __init__(self, v: int, *, t: OperandType = OperandType.ADDRESS) -> None:
        """Initialise IndOperand.

        :param v: value
        :type v: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        assert 0 <= v <= 0xFF
        super().__init__(v, t=t)

    @override
    def __str__(self) -> str:
        return f"(&{self.value:02X})"

    @override
    def target_indirect(self, address: int, d: DisRefABC) -> int | None:
        """Return indirect target address of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: indirect target address
        :rtype: int|None
        """
        assert self._address == address
        assert self._address is not None
        return self.value

    @override
    def emit(self, address: int, d: DisRefABC) -> str:
        """Emit string representation of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: string representation of operand
        :rtype: str
        """
        assert self._address == address
        assert self._address is not None
        target: int | None = self.target_indirect(self._address, d)
        assert target is not None
        label: str | None
        if label := d.get_label(target):
            return f"({label})"
        return f"(&{target:02X})"


class IndAbsXOperand(OperandBase):
    """Indirect absolute X Operand class."""

    def __init__(self, v: int, *, t: OperandType = OperandType.ADDRESS) -> None:
        """Initialise IndAbsXOperand.

        :param v: value
        :type v: int
        :param t: operand data type
        :type t: OperandType, optional
        """
        assert 0 <= v <= 0xFFFF
        super().__init__(v, t=t)

    @override
    def __str__(self) -> str:
        return f"(&{self.value:04X},X)"

    @override
    def target_indirect(self, address: int, d: DisRefABC) -> int | None:
        """Return indirect target address of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: indirect target address
        :rtype: int|None
        """
        assert self._address == address
        assert self._address is not None
        return self.value

    @override
    def emit(self, address: int, d: DisRefABC) -> str:
        """Emit string representation of operand.

        :param address: address of base opcode
        :type address: int
        :param d: disassembler instance
        :type d: DisRefABC
        :return: string representation of operand
        :rtype: str
        """
        assert self._address == address
        assert self._address is not None
        target: int | None = self.target_indirect(self._address, d)
        assert target is not None
        label: str | None
        if label := d.get_label(target):
            return f"({label},X)"
        return f"(&{target:04X},X)"
