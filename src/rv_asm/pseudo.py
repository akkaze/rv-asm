from enum import Enum, auto

from rv_asm.opcode import Opcode


class Pseudo(Enum):
    """Assembler-only mnemonics that expand to real instructions."""

    LI = auto()
    LA = auto()
    MV = auto()
    NOP = auto()
    NOT = auto()
    NEG = auto()
    B = auto()
    J = auto()
    JR = auto()
    RET = auto()
    BEQZ = auto()
    BNEZ = auto()
    BLEZ = auto()
    BGEZ = auto()
    BLTZ = auto()
    BGTZ = auto()
    BGT = auto()
    BLE = auto()
    BGTU = auto()
    BLEU = auto()
    SEQZ = auto()
    SNEZ = auto()
    SLTZ = auto()
    SGTZ = auto()
    SGT = auto()
    SGTU = auto()
    CALL = auto()
    TAIL = auto()
    SEXT_B = auto()
    SEXT_H = auto()
    ZEXT_B = auto()
    ZEXT_H = auto()

    @property
    def mnemonic(self):
        return self.name.lower().replace('_', '.')

    def __str__(self):
        return self.mnemonic


INVERTED_BRANCHES = {
    Pseudo.BGT: Opcode.BLT,
    Pseudo.BLE: Opcode.BGE,
    Pseudo.BGTU: Opcode.BLTU,
    Pseudo.BLEU: Opcode.BGEU,
}

# True means the source register is the first branch operand.
ZERO_BRANCHES = {
    Pseudo.BEQZ: (Opcode.BEQ, True),
    Pseudo.BNEZ: (Opcode.BNE, True),
    Pseudo.BLTZ: (Opcode.BLT, True),
    Pseudo.BGEZ: (Opcode.BGE, True),
    Pseudo.BLEZ: (Opcode.BGE, False),
    Pseudo.BGTZ: (Opcode.BLT, False),
}

_BY_MNEMONIC = {pseudo.mnemonic: pseudo for pseudo in Pseudo}


def parse(mnemonic):
    """Return the Pseudo for a mnemonic, or None when it is not a pseudo."""
    return _BY_MNEMONIC.get(mnemonic)
