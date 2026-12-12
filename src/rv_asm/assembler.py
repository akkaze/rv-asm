from dataclasses import dataclass, field
from pathlib import Path

from rv_asm import encoder
from rv_asm.elf import write_elf
from rv_asm.source import SourceError, parse_source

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
    if mnemonic == 'li':
        _expect(mnemonic, operands, 2)
        return _li_words(encoder.immediate(operands[1]))
    if mnemonic == 'la':
        _expect(mnemonic, operands, 2)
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
                words.append(encoder.encode_i_op('addi', 'x0', 'x0', 0))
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
    if mnemonic == 'li':
        _expect(mnemonic, operands, 2)
        return _load_immediate(operands[0], encoder.immediate(operands[1]))
    if mnemonic == 'la':
        _expect(mnemonic, operands, 2)
        return _load_immediate(operands[0], _label(operands[1], labels),
                               force_two=True)
    if mnemonic == 'mv':
        _expect(mnemonic, operands, 2)
        return [('addi', [operands[0], operands[1], '0'])]
    if mnemonic == 'bnez':
        _expect(mnemonic, operands, 2)
        return [('bne', [operands[0], 'x0', operands[1]])]
    if mnemonic == 'beqz':
        _expect(mnemonic, operands, 2)
        return [('beq', [operands[0], 'x0', operands[1]])]
    if mnemonic == 'j':
        _expect(mnemonic, operands, 1)
        return [('jal', ['x0', operands[0]])]
    if mnemonic == 'jal':
        if len(operands) == 1:
            return [('jal', ['x1', operands[0]])]
        return [(mnemonic, operands)]
    if mnemonic == 'nop':
        _expect(mnemonic, operands, 0)
        return [('addi', ['x0', 'x0', '0'])]
    if mnemonic == 'not':
        _expect(mnemonic, operands, 2)
        return [('xori', [operands[0], operands[1], '-1'])]
    if mnemonic == 'neg':
        _expect(mnemonic, operands, 2)
        return [('sub', [operands[0], 'x0', operands[1]])]
    if mnemonic == 'ret':
        _expect(mnemonic, operands, 0)
        return [('jalr', ['x0', 'x1', '0'])]
    if mnemonic in ('bgt', 'ble', 'bgtu', 'bleu'):
        _expect(mnemonic, operands, 3)
        swapped = {'bgt': 'blt', 'ble': 'bge',
                   'bgtu': 'bltu', 'bleu': 'bgeu'}[mnemonic]
        return [(swapped, [operands[1], operands[0], operands[2]])]
    return [(mnemonic, operands)]


def _encode(mnemonic, operands, address, labels):
    if mnemonic in encoder.VECTOR_ALU_OPS:
        if mnemonic in ('vmv.v.i', 'vmv.v.x'):
            _expect(mnemonic, operands, 2)
            return encoder.encode_vector_alu(mnemonic, operands[0], None,
                                             operands[1])
        _expect(mnemonic, operands, 3)
        return encoder.encode_vector_alu(mnemonic, operands[0], operands[1],
                                         operands[2])

    if mnemonic in ('vle32.v', 'vse32.v'):
        _expect(mnemonic, operands, 2)
        offset, base = encoder.memory_operand(operands[1])
        if mnemonic == 'vle32.v':
            return encoder.encode_vector_load(operands[0], offset, base)
        return encoder.encode_vector_store(operands[0], offset, base)

    if mnemonic == 'vsetvli':
        if len(operands) < 4:
            raise SourceError('vsetvli expects rd, rs1 and a vtype')
        return encoder.encode_vsetvli(operands[0], operands[1],
                                      _vtype(operands[2:], mnemonic))
    if mnemonic == 'vsetivli':
        if len(operands) < 4:
            raise SourceError('vsetivli expects rd, AVL and a vtype')
        return encoder.encode_vsetivli(operands[0],
                                       encoder.immediate(operands[1]),
                                       _vtype(operands[2:], mnemonic))
    if mnemonic == 'vsetvl':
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

    if mnemonic == 'jal':
        _expect(mnemonic, operands, 2)
        return encoder.encode_jal(operands[0],
                                  _target(operands[1], labels) - address)

    if mnemonic == 'jalr':
        if len(operands) == 2:
            offset, base = encoder.memory_operand(operands[1])
            return encoder.encode_jalr(operands[0], base, offset)
        _expect(mnemonic, operands, 3)
        return encoder.encode_jalr(operands[0], operands[1],
                                   encoder.immediate(operands[2]))

    if mnemonic in ('ecall', 'ebreak'):
        _expect(mnemonic, operands, 0)
        return encoder.encode_system(mnemonic)

    if mnemonic == 'fence':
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


def _load_immediate(rd, value, force_two=False):
    value = _signed32(value)
    if not force_two and -(1 << 11) <= value < (1 << 11):
        return [('addi', [rd, 'x0', str(value)])]
    upper = (value + 0x800) >> 12
    lower = value - (upper << 12)
    return [('lui', [rd, str(upper & 0xfffff)]),
            ('addi', [rd, rd, str(lower)])]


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
    return parts[0].lower(), parts[1:]


def _expect(mnemonic, operands, count):
    if len(operands) != count:
        raise SourceError('%s expects %d operands, got %d'
                          % (mnemonic, count, len(operands)))


def _align_up(value, alignment):
    return (value + alignment - 1) // alignment * alignment
