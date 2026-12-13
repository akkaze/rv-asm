from enum import Enum, auto


class Opcode(Enum):
    """Typed instruction operation used throughout the simulator."""

    LUI = auto()
    AUIPC = auto()
    JAL = auto()
    JALR = auto()
    BEQ = auto()
    BNE = auto()
    BLT = auto()
    BGE = auto()
    BLTU = auto()
    BGEU = auto()
    LB = auto()
    LH = auto()
    LW = auto()
    LBU = auto()
    LHU = auto()
    SB = auto()
    SH = auto()
    SW = auto()
    ADDI = auto()
    SLTI = auto()
    SLTIU = auto()
    XORI = auto()
    ORI = auto()
    ANDI = auto()
    SLLI = auto()
    SRLI = auto()
    SRAI = auto()
    ADD = auto()
    SUB = auto()
    SLL = auto()
    SLT = auto()
    SLTU = auto()
    XOR = auto()
    SRL = auto()
    SRA = auto()
    OR = auto()
    AND = auto()
    MUL = auto()
    MULH = auto()
    MULHSU = auto()
    MULHU = auto()
    DIV = auto()
    DIVU = auto()
    REM = auto()
    REMU = auto()
    FENCE = auto()
    ECALL = auto()
    EBREAK = auto()

    VSETVLI = auto()
    VSETIVLI = auto()
    VSETVL = auto()
    VADD_VV = auto()
    VADD_VX = auto()
    VADD_VI = auto()
    VSUB_VV = auto()
    VSUB_VX = auto()
    VSUB_VI = auto()
    VMUL_VV = auto()
    VMUL_VX = auto()
    VMV_V_I = auto()
    VMV_V_X = auto()
    VLE32_V = auto()
    VSE32_V = auto()

    @property
    def mnemonic(self):
        """Assembly spelling; text exists only at assembler/disassembly edges."""
        return self.name.lower().replace('_', '.')

    @classmethod
    def parse(cls, mnemonic):
        """Return the Opcode for an assembly mnemonic."""
        try:
            return _BY_MNEMONIC[mnemonic]
        except KeyError:
            raise ValueError('unknown mnemonic %r' % mnemonic) from None

    def __str__(self):
        return self.mnemonic


_BY_MNEMONIC = {opcode.mnemonic: opcode for opcode in Opcode}
