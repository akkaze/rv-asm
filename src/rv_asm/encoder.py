import re

from rv_asm.source import SourceError

REGISTERS = {
    'zero': 0, 'ra': 1, 'sp': 2, 'gp': 3, 'tp': 4,
    't0': 5, 't1': 6, 't2': 7, 's0': 8, 'fp': 8, 's1': 9,
    'a0': 10, 'a1': 11, 'a2': 12, 'a3': 13, 'a4': 14, 'a5': 15,
    'a6': 16, 'a7': 17, 's2': 18, 's3': 19, 's4': 20, 's5': 21,
    's6': 22, 's7': 23, 's8': 24, 's9': 25, 's10': 26, 's11': 27,
    't3': 28, 't4': 29, 't5': 30, 't6': 31,
}
REGISTERS.update({'x%d' % index: index for index in range(32)})
VECTOR_REGISTERS = {'v%d' % index: index for index in range(32)}

R_OPS = {
    'add': (0, 0x00), 'sub': (0, 0x20), 'sll': (1, 0x00),
    'slt': (2, 0x00), 'sltu': (3, 0x00), 'xor': (4, 0x00),
    'srl': (5, 0x00), 'sra': (5, 0x20), 'or': (6, 0x00),
    'and': (7, 0x00),
    'mul': (0, 0x01), 'mulh': (1, 0x01), 'mulhsu': (2, 0x01),
    'mulhu': (3, 0x01), 'div': (4, 0x01), 'divu': (5, 0x01),
    'rem': (6, 0x01), 'remu': (7, 0x01),
}
I_OPS = {
    'addi': 0, 'slti': 2, 'sltiu': 3, 'xori': 4, 'ori': 6, 'andi': 7,
}
SHIFT_OPS = {'slli': (1, 0x00), 'srli': (5, 0x00), 'srai': (5, 0x20)}
LOAD_OPS = {'lb': 0, 'lh': 1, 'lw': 2, 'lbu': 4, 'lhu': 5}
STORE_OPS = {'sb': 0, 'sh': 1, 'sw': 2}
BRANCH_OPS = {'beq': 0, 'bne': 1, 'blt': 4, 'bge': 5, 'bltu': 6, 'bgeu': 7}
U_OPS = {'lui': 0x37, 'auipc': 0x17}
VECTOR_ALU_OPS = {
    'vadd.vv': (0x00, 0, 'vv'), 'vadd.vx': (0x00, 4, 'vx'),
    'vadd.vi': (0x00, 3, 'vi'),
    'vsub.vv': (0x02, 0, 'vv'), 'vsub.vx': (0x02, 4, 'vx'),
    'vsub.vi': (0x02, 3, 'vi'),
    'vmul.vv': (0x25, 2, 'vv'), 'vmul.vx': (0x25, 6, 'vx'),
    'vmv.v.i': (0x17, 3, 'vi'), 'vmv.v.x': (0x17, 4, 'vx'),
}
MEMORY_RE = re.compile(r'^(.*)\(\s*([A-Za-z0-9_.$]+)\s*\)$')
INTEGER_RE = re.compile(r'^[+-]?(?:0x[0-9a-fA-F]+|\d+)$')


def register(token):
    token = token.strip().lower()
    if token not in REGISTERS:
        raise SourceError('unknown register %r' % token)
    return REGISTERS[token]


def vector_register(token):
    token = token.strip().lower()
    if token not in VECTOR_REGISTERS:
        raise SourceError('unknown vector register %r' % token)
    return VECTOR_REGISTERS[token]


def encode_vsetvli(rd, rs1, vtype):
    if not 0 <= vtype <= 0xff:
        raise SourceError('unsupported vtype 0x%x' % vtype)
    return (((vtype & 0x7ff) << 20) | (register(rs1) << 15)
            | (7 << 12) | (register(rd) << 7) | 0x57)


def encode_vsetivli(rd, uimm, vtype):
    if not 0 <= uimm < 32:
        raise SourceError('vsetivli AVL %d out of range' % uimm)
    if not 0 <= vtype <= 0x3ff:
        raise SourceError('unsupported vtype 0x%x' % vtype)
    return ((0b11 << 30) | ((vtype & 0x3ff) << 20)
            | ((uimm & 0x1f) << 15) | (7 << 12)
            | (register(rd) << 7) | 0x57)


def encode_vsetvl(rd, rs1, rs2):
    return ((0x40 << 25) | (register(rs2) << 20)
            | (register(rs1) << 15) | (7 << 12)
            | (register(rd) << 7) | 0x57)


def encode_vector_alu(mnemonic, vd, first, second):
    funct6, funct3, kind = VECTOR_ALU_OPS[mnemonic]
    vd = vector_register(vd)
    if mnemonic == 'vmv.v.i':
        source = _signed_immediate(second)
        vs2 = 0
    elif mnemonic == 'vmv.v.x':
        source = register(second)
        vs2 = 0
    else:
        vs2 = vector_register(first)
        if kind == 'vv':
            source = vector_register(second)
        elif kind == 'vx':
            source = register(second)
        else:
            source = _signed_immediate(second)
    return ((funct6 << 26) | (1 << 25) | (vs2 << 20)
            | (source << 15) | (funct3 << 12) | (vd << 7) | 0x57)


def _signed_immediate(token):
    value = immediate(token)
    if not -16 <= value < 16:
        raise SourceError('vector immediate %d out of range' % value)
    return value & 0x1f


def encode_vector_load(vd, offset, base):
    if offset != 0:
        raise SourceError('vle32.v only supports a zero byte offset')
    return ((1 << 25) | (register(base) << 15) | (6 << 12)
            | (vector_register(vd) << 7) | 0x07)


def encode_vector_store(vs3, offset, base):
    if offset != 0:
        raise SourceError('vse32.v only supports a zero byte offset')
    return ((1 << 25) | (register(base) << 15) | (6 << 12)
            | (vector_register(vs3) << 7) | 0x27)


def immediate(token):
    token = token.strip().replace('_', '')
    if not INTEGER_RE.match(token):
        raise SourceError('expected an integer, got %r' % token)
    return int(token, 0)


def memory_operand(token):
    match = MEMORY_RE.match(token.strip())
    if not match:
        raise SourceError('expected offset(register), got %r' % token)
    offset = match.group(1).strip()
    value = 0 if not offset else immediate(offset)
    return value, match.group(2)


def encode_r(mnemonic, rd, rs1, rs2):
    funct3, funct7 = R_OPS[mnemonic]
    return ((funct7 << 25) | (register(rs2) << 20) | (register(rs1) << 15)
            | (funct3 << 12) | (register(rd) << 7) | 0x33)


def encode_i_op(mnemonic, rd, rs1, value):
    funct3 = I_OPS[mnemonic]
    return _i_word(register(rd), funct3, register(rs1), value, 0x13)


def encode_shift(mnemonic, rd, rs1, shamt):
    funct3, funct7 = SHIFT_OPS[mnemonic]
    if not 0 <= shamt < 32:
        raise SourceError('shift amount %d out of range' % shamt)
    value = (funct7 << 5) | shamt
    return _i_word(register(rd), funct3, register(rs1), value, 0x13)


def encode_load(mnemonic, rd, offset, rs1):
    return _i_word(register(rd), LOAD_OPS[mnemonic], register(rs1),
                   offset, 0x03)


def encode_store(mnemonic, rs2, offset, rs1):
    funct3 = STORE_OPS[mnemonic]
    if not -(1 << 11) <= offset < (1 << 11):
        raise SourceError('store offset %d out of range' % offset)
    value = offset & 0xfff
    return (((value >> 5) << 25) | (register(rs2) << 20)
            | (register(rs1) << 15) | (funct3 << 12)
            | ((value & 0x1f) << 7) | 0x23)


def encode_branch(mnemonic, rs1, rs2, offset):
    if offset % 2 or not -(1 << 12) <= offset < (1 << 12):
        raise SourceError('branch offset %d out of range' % offset)
    value = offset & 0x1fff
    return (((value >> 12) << 31) | (((value >> 5) & 0x3f) << 25)
            | (register(rs2) << 20) | (register(rs1) << 15)
            | (BRANCH_OPS[mnemonic] << 12)
            | (((value >> 1) & 0xf) << 8) | (((value >> 11) & 1) << 7)
            | 0x63)


def encode_u(mnemonic, rd, value):
    return (((value & 0xfffff) << 12) | (register(rd) << 7)
            | U_OPS[mnemonic])


def encode_jal(rd, offset):
    if offset % 2 or not -(1 << 20) <= offset < (1 << 20):
        raise SourceError('jump offset %d out of range' % offset)
    value = offset & 0x1fffff
    return (((value >> 20) << 31) | (((value >> 1) & 0x3ff) << 21)
            | (((value >> 11) & 1) << 20) | (((value >> 12) & 0xff) << 12)
            | (register(rd) << 7) | 0x6f)


def encode_jalr(rd, rs1, value):
    return _i_word(register(rd), 0, register(rs1), value, 0x67)


def encode_system(mnemonic):
    return {'ecall': 0x00000073, 'ebreak': 0x00100073}[mnemonic]


def _i_word(rd, funct3, rs1, value, opcode):
    if not -(1 << 11) <= value < (1 << 11):
        raise SourceError('immediate %d out of range' % value)
    return (((value & 0xfff) << 20) | (rs1 << 15) | (funct3 << 12)
            | (rd << 7) | opcode)
