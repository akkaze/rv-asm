from enum import Enum, auto

from rv_asm.opcode import Opcode


class Pseudo(Enum):
    """Assembler-only mnemonics that expand to real instructions."""

    LI = auto()
    LA = auto()
    MV = auto()
    BNEZ = auto()
    BEQZ = auto()
    J = auto()
    NOP = auto()
    NOT = auto()
    NEG = auto()
    RET = auto()
    BGT = auto()
    BLE = auto()
    BGTU = auto()
    BLEU = auto()

    @property
    def mnemonic(self):
        return self.name.lower()

    def __str__(self):
        return self.mnemonic


INVERTED_BRANCHES = {
    Pseudo.BGT: Opcode.BLT,
    Pseudo.BLE: Opcode.BGE,
    Pseudo.BGTU: Opcode.BLTU,
    Pseudo.BLEU: Opcode.BGEU,
}

_BY_MNEMONIC = {pseudo.mnemonic: pseudo for pseudo in Pseudo}


def parse(mnemonic):
    """Return the Pseudo for a mnemonic, or None when it is not a pseudo."""
    return _BY_MNEMONIC.get(mnemonic)
