from enum import Enum


class Directives(Enum):
    """Assembler directives, named after RARS Directives."""

    DATA = 'data'
    TEXT = 'text'
    SECTION = 'section'
    GLOBL = 'globl'
    GLOBAL = 'global'
    TYPE = 'type'
    SIZE = 'size'
    OPTION = 'option'
    ATTRIBUTE = 'attribute'
    ALIGN = 'align'
    P2ALIGN = 'p2align'
    WORD = 'word'
    HALF = 'half'
    SHORT = 'short'
    BYTE = 'byte'
    ZERO = 'zero'
    SPACE = 'space'
    ASCII = 'ascii'
    ASCIZ = 'asciz'
    STRING = 'string'

    @classmethod
    def parse(cls, name):
        try:
            return cls(name.lower())
        except ValueError:
            return None


IGNORED = frozenset((
    Directives.GLOBL, Directives.GLOBAL, Directives.TYPE,
    Directives.SIZE, Directives.OPTION, Directives.ATTRIBUTE,
))
DATA_WIDTHS = {
    Directives.WORD: 4,
    Directives.HALF: 2,
    Directives.SHORT: 2,
    Directives.BYTE: 1,
}
STRINGS = frozenset((
    Directives.ASCII, Directives.ASCIZ, Directives.STRING,
))
