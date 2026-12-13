from dataclasses import dataclass, field
from pathlib import Path

from rv_asm import encoder, pseudo
from rv_asm.elf import write_elf
from rv_asm.pseudo import INVERTED_BRANCHES, ZERO_BRANCHES, Pseudo
from rv_asm.source import SourceError, parse_source
from rv_asm.opcode import Opcode

TEXT_BASE = 0x11000
DATA_BASE = 0x20000
WORD_BYTES = 4


@dataclass
class AssembledProgram:
    text: bytes
    data: bytes
    entry: int
    labels: dict = field(default_factory=dict)
    text_base: int = TEXT_BASE
    data_base: int = DATA_BASE


def assemble_source(source, text_base=TEXT_BASE, data_base=DATA_BASE):
    """Assemble RV32IM source text into an in-memory program image."""
    parsed = parse_source(source)
    text_labels, text_size = _layout(parsed, text_base)
    duplicate = set(text_labels) & set(parsed.data_labels)
    if duplicate:
        raise SourceError('duplicate label %s' % sorted(duplicate)[0])
    labels = dict(text_labels)
    labels.update({name: data_base + offset
                   for name, offset in parsed.data_labels.items()})

    words = _encode_text(parsed, labels)
    if len(words) * WORD_BYTES != text_size:
        raise SourceError('internal layout mismatch: %d bytes encoded, '
                          '%d bytes expected'
                          % (len(words) * WORD_BYTES, text_size))

    text = b''.join(word.to_bytes(WORD_BYTES, 'little') for word in words)
    entry = labels.get('_start', text_base)
    return AssembledProgram(text=text, data=bytes(parsed.data), entry=entry,
                            labels=labels, text_base=text_base,
                            data_base=data_base)


def assemble_file(source_path, output_path=None, text_base=TEXT_BASE,
                  data_base=DATA_BASE):
    """Assemble a .S file and write an ELF32 executable."""
    source_path = Path(source_path)
    if output_path is None:
        output_path = source_path.with_suffix('.elf')
    program = assemble_source(source_path.read_text(), text_base, data_base)
    write_elf(output_path, program)
    return program


def _layout(parsed, text_base):
    labels = {}
    address = text_base
    for item in parsed.text:
        if item.kind == 'label':
            if item.value in labels:
                raise SourceError('line %d: duplicate label %s'
                                  % (item.line, item.value))
            labels[item.value] = address
            item.address = address
            item.size = 0
        elif item.kind == 'align':
            aligned = _align_up(address, item.value)
            if aligned % WORD_BYTES:
                raise SourceError('line %d: text alignment %d is not a '
                                  'multiple of 4' % (item.line, item.value))
            item.address = aligned
            item.size = aligned - address
            address = aligned
        else:
            item.address = address
            item.size = WORD_BYTES * _instruction_words(item.value)
            address += item.size
    return labels, address - text_base


def _instruction_words(line):
    mnemonic, operands = _split_instruction(line)
    if mnemonic is Pseudo.LI:
        _expect(mnemonic, operands, 2)
        return _li_words(encoder.immediate(operands[1]))
    if mnemonic is Pseudo.LA:
        _expect(mnemonic, operands, 2)
        return 2
    if mnemonic in (Pseudo.CALL, Pseudo.TAIL):
        return 2
    if mnemonic in (Pseudo.SEXT_B, Pseudo.SEXT_H, Pseudo.ZEXT_H):
        return 2
    return 1


def _li_words(value):
    value = _signed32(value)
    return 1 if -(1 << 11) <= value < (1 << 11) else 2


def _encode_text(parsed, labels):
    words = []
    address = None
    for item in parsed.text:
        if item.kind == 'label':
            continue
        if item.kind == 'align':
            for _ in range(item.size // WORD_BYTES):
                words.append(encoder.encode_i_op(Opcode.ADDI, 'x0', 'x0', 0))
            address = item.address + item.size
            continue
        if address is None:
            address = item.address
        if address != item.address:
            raise SourceError('line %d: internal address mismatch'
                              % item.line)
        for mnemonic, operands in _expand(item.value, item.address, labels):
            words.append(_encode(mnemonic, operands, address, labels))
            address += WORD_BYTES
    return words


def _expand(line, address, labels):
    mnemonic, operands = _split_instruction(line)
    if mnemonic is Pseudo.LI:
        _expect(mnemonic, operands, 2)
        return _load_immediate(operands[0], encoder.immediate(operands[1]))
    if mnemonic is Pseudo.LA:
        _expect(mnemonic, operands, 2)
        return _load_immediate(operands[0], _label(operands[1], labels),
                               force_two=True)
    if mnemonic is Pseudo.MV:
        _expect(mnemonic, operands, 2)
        return [(Opcode.ADDI, [operands[0], operands[1], '0'])]
    if mnemonic is Pseudo.BNEZ:
        _expect(mnemonic, operands, 2)
        return [(Opcode.BNE, [operands[0], 'x0', operands[1]])]
    if mnemonic is Pseudo.BEQZ:
        _expect(mnemonic, operands, 2)
        return [(Opcode.BEQ, [operands[0], 'x0', operands[1]])]
    if mnemonic is Pseudo.J:
        _expect(mnemonic, operands, 1)
        return [(Opcode.JAL, ['x0', operands[0]])]
    if mnemonic is Pseudo.NOP:
        _expect(mnemonic, operands, 0)
        return [(Opcode.ADDI, ['x0', 'x0', '0'])]
    if mnemonic is Pseudo.NOT:
        _expect(mnemonic, operands, 2)
        return [(Opcode.XORI, [operands[0], operands[1], '-1'])]
    if mnemonic is Pseudo.NEG:
        _expect(mnemonic, operands, 2)
        return [(Opcode.SUB, [operands[0], 'x0', operands[1]])]
    if mnemonic is Pseudo.RET:
        _expect(mnemonic, operands, 0)
        return [(Opcode.JALR, ['x0', 'x1', '0'])]
    if mnemonic in INVERTED_BRANCHES:
        _expect(mnemonic, operands, 3)
        return [(INVERTED_BRANCHES[mnemonic],
                 [operands[1], operands[0], operands[2]])]
    if mnemonic in ZERO_BRANCHES:
        _expect(mnemonic, operands, 2)
        opcode, register_first = ZERO_BRANCHES[mnemonic]
        register, label = operands
        pair = [register, 'x0'] if register_first else ['x0', register]
        return [(opcode, pair + [label])]
    if mnemonic is Pseudo.B:
        _expect(mnemonic, operands, 1)
        return [(Opcode.JAL, ['x0', operands[0]])]
    if mnemonic is Pseudo.JR:
        _expect(mnemonic, operands, 1)
        return [(Opcode.JALR, ['x0', operands[0], '0'])]
    if mnemonic is Pseudo.SEQZ:
        _expect(mnemonic, operands, 2)
        return [(Opcode.SLTIU, [operands[0], operands[1], '1'])]
    if mnemonic is Pseudo.SNEZ:
        _expect(mnemonic, operands, 2)
        return [(Opcode.SLTU, [operands[0], 'x0', operands[1]])]
    if mnemonic is Pseudo.SLTZ:
        _expect(mnemonic, operands, 2)
        return [(Opcode.SLT, [operands[0], operands[1], 'x0'])]
    if mnemonic is Pseudo.SGTZ:
        _expect(mnemonic, operands, 2)
        return [(Opcode.SLT, [operands[0], 'x0', operands[1]])]
    if mnemonic in (Pseudo.SGT, Pseudo.SGTU):
        _expect(mnemonic, operands, 3)
        opcode = Opcode.SLT if mnemonic is Pseudo.SGT else Opcode.SLTU
        return [(opcode, [operands[0], operands[2], operands[1]])]
    if mnemonic is Pseudo.SEXT_B:
        _expect(mnemonic, operands, 2)
        return _shift_pair(Opcode.SLLI, Opcode.SRAI, operands, 24)
    if mnemonic is Pseudo.SEXT_H:
        _expect(mnemonic, operands, 2)
        return _shift_pair(Opcode.SLLI, Opcode.SRAI, operands, 16)
    if mnemonic is Pseudo.ZEXT_B:
        _expect(mnemonic, operands, 2)
        return [(Opcode.ANDI, [operands[0], operands[1], '255'])]
    if mnemonic is Pseudo.ZEXT_H:
        _expect(mnemonic, operands, 2)
        return _shift_pair(Opcode.SLLI, Opcode.SRLI, operands, 16)
    if mnemonic in (Pseudo.CALL, Pseudo.TAIL):
        _expect(mnemonic, operands, 1)
        delta = _label(operands[0], labels) - address
        if not -(1 << 19) <= delta < (1 << 19):
            raise SourceError('%s target out of range' % mnemonic)
        upper = (delta + 0x800) >> 12
        lower = delta - (upper << 12)
        link = 'x1' if mnemonic is Pseudo.CALL else 'x0'
        return [(Opcode.AUIPC, ['x6', str(upper)]),
                (Opcode.JALR, [link, 'x6', str(lower)])]
    if mnemonic is Opcode.JAL and len(operands) == 1:
        return [(Opcode.JAL, ['x1', operands[0]])]
    return [(mnemonic, operands)]


def _encode(mnemonic, operands, address, labels):
    if mnemonic in encoder.VECTOR_ALU_OPS:
        if mnemonic in (Opcode.VMV_V_I, Opcode.VMV_V_X):
            _expect(mnemonic, operands, 2)
            return encoder.encode_vector_alu(mnemonic, operands[0], None,
                                             operands[1])
        _expect(mnemonic, operands, 3)
        return encoder.encode_vector_alu(mnemonic, operands[0], operands[1],
                                         operands[2])

    if mnemonic in (Opcode.VLE32_V, Opcode.VSE32_V):
        _expect(mnemonic, operands, 2)
        offset, base = encoder.memory_operand(operands[1])
        if mnemonic is Opcode.VLE32_V:
            return encoder.encode_vector_load(operands[0], offset, base)
        return encoder.encode_vector_store(operands[0], offset, base)

    if mnemonic is Opcode.VSETVLI:
        if len(operands) < 4:
            raise SourceError('vsetvli expects rd, rs1 and a vtype')
        return encoder.encode_vsetvli(operands[0], operands[1],
                                      _vtype(operands[2:], mnemonic))
    if mnemonic is Opcode.VSETIVLI:
        if len(operands) < 4:
            raise SourceError('vsetivli expects rd, AVL and a vtype')
        return encoder.encode_vsetivli(operands[0],
                                       encoder.immediate(operands[1]),
                                       _vtype(operands[2:], mnemonic))
    if mnemonic is Opcode.VSETVL:
        _expect(mnemonic, operands, 3)
        return encoder.encode_vsetvl(*operands[:3])

    if mnemonic in encoder.R_OPS:
        _expect(mnemonic, operands, 3)
        return encoder.encode_r(mnemonic, *operands)

    if mnemonic in encoder.I_OPS:
        _expect(mnemonic, operands, 3)
        return encoder.encode_i_op(mnemonic, operands[0], operands[1],
                                   encoder.immediate(operands[2]))

    if mnemonic in encoder.SHIFT_OPS:
        _expect(mnemonic, operands, 3)
        return encoder.encode_shift(mnemonic, operands[0], operands[1],
                                    encoder.immediate(operands[2]))

    if mnemonic in encoder.LOAD_OPS:
        _expect(mnemonic, operands, 2)
        offset, base = encoder.memory_operand(operands[1])
        return encoder.encode_load(mnemonic, operands[0], offset, base)

    if mnemonic in encoder.STORE_OPS:
        _expect(mnemonic, operands, 2)
        offset, base = encoder.memory_operand(operands[1])
        return encoder.encode_store(mnemonic, operands[0], offset, base)

    if mnemonic in encoder.BRANCH_OPS:
        _expect(mnemonic, operands, 3)
        target = _target(operands[2], labels)
        return encoder.encode_branch(mnemonic, operands[0], operands[1],
                                     target - address)

    if mnemonic in encoder.U_OPS:
        _expect(mnemonic, operands, 2)
        return encoder.encode_u(mnemonic, operands[0],
                                encoder.immediate(operands[1]))

    if mnemonic is Opcode.JAL:
        _expect(mnemonic, operands, 2)
        return encoder.encode_jal(operands[0],
                                  _target(operands[1], labels) - address)

    if mnemonic is Opcode.JALR:
        if len(operands) == 2:
            offset, base = encoder.memory_operand(operands[1])
            return encoder.encode_jalr(operands[0], base, offset)
        _expect(mnemonic, operands, 3)
        return encoder.encode_jalr(operands[0], operands[1],
                                   encoder.immediate(operands[2]))

    if mnemonic in encoder.SYSTEM_OPS:
        _expect(mnemonic, operands, 0)
        return encoder.encode_system(mnemonic)

    if mnemonic is Opcode.FENCE:
        _expect(mnemonic, operands, 0)
        return 0x0ff0000f

    raise SourceError('unsupported instruction %s' % mnemonic)


def _vtype(tokens, mnemonic):
    tokens = [token.lower() for token in tokens]
    vsew = {'e8': 0, 'e16': 1, 'e32': 2, 'e64': 3}.get(tokens[0])
    vlmul = {'m1': 0, 'm2': 1, 'm4': 2, 'm8': 3}.get(
        tokens[1] if len(tokens) > 1 else '')
    if vsew is None or vlmul is None:
        raise SourceError('%s expects a vtype such as e32, m1, ta, ma'
                          % mnemonic)
    if vsew != 2 or vlmul != 0:
        raise SourceError('%s: only e32, m1 is supported' % mnemonic)
    flags = set(tokens[2:])
    unknown = flags - {'ta', 'tu', 'ma', 'mu'}
    if unknown:
        raise SourceError('%s: unsupported vtype flag %s'
                          % (mnemonic, sorted(unknown)[0]))
    vta = 1 if 'ta' in flags or 'tu' not in flags else 0
    vma = 1 if 'ma' in flags or 'mu' not in flags else 0
    return (vma << 7) | (vta << 6) | (vsew << 3) | vlmul


def _shift_pair(first, second, operands, amount):
    rd, rs = operands
    return [(first, [rd, rs, str(amount)]),
            (second, [rd, rd, str(amount)])]


def _load_immediate(rd, value, force_two=False):
    value = _signed32(value)
    if not force_two and -(1 << 11) <= value < (1 << 11):
        return [(Opcode.ADDI, [rd, 'x0', str(value)])]
    upper = (value + 0x800) >> 12
    lower = value - (upper << 12)
    return [(Opcode.LUI, [rd, str(upper & 0xfffff)]),
            (Opcode.ADDI, [rd, rd, str(lower)])]


def _signed32(value):
    if not -(1 << 31) <= value < (1 << 32):
        raise SourceError('immediate %d does not fit in 32 bits' % value)
    return value - (1 << 32) if value >= (1 << 31) else value


def _label(name, labels):
    if name not in labels:
        raise SourceError('unknown label %s' % name)
    return labels[name]


def _target(operand, labels):
    if operand in labels:
        return labels[operand]
    return encoder.immediate(operand)


def _split_instruction(line):
    parts = line.replace(',', ' ').split()
    if not parts:
        raise SourceError('empty instruction')
    return _parse_mnemonic(parts[0]), parts[1:]


def _parse_mnemonic(token):
    token = token.lower()
    pseudo_mnemonic = pseudo.parse(token)
    if pseudo_mnemonic is not None:
        return pseudo_mnemonic
    try:
        return Opcode.parse(token)
    except ValueError:
        raise SourceError('unsupported instruction %s' % token) from None


def _expect(mnemonic, operands, count):
    if len(operands) != count:
        raise SourceError('%s expects %d operands, got %d'
                          % (mnemonic, count, len(operands)))


def _align_up(value, alignment):
    return (value + alignment - 1) // alignment * alignment
