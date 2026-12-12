import re
from dataclasses import dataclass, field

LABEL_RE = re.compile(r'^\s*([A-Za-z_.$][\w.$]*):\s*(.*)$')
DIRECTIVE_RE = re.compile(r'^\s*\.([A-Za-z_][\w.]*)\s*(.*)$')
WORD_RE = re.compile(r'^[+-]?(?:0x[0-9a-fA-F]+|\d+)$')


class SourceError(ValueError):
    pass


@dataclass
class TextItem:
    kind: str
    value: object
    line: int
    address: int = 0
    size: int = 0


@dataclass
class ParsedSource:
    text: list = field(default_factory=list)
    data: bytearray = field(default_factory=bytearray)
    data_labels: dict = field(default_factory=dict)


def parse_source(source):
    """Parse RV32 assembly into text items and raw data bytes."""
    parsed = ParsedSource()
    section = 'text'
    for line_number, raw in enumerate(source.splitlines(), 1):
        line = _strip_comment(raw)
        if not line:
            continue

        label = LABEL_RE.match(line)
        if label:
            name = label.group(1)
            if section == 'data':
                if name in parsed.data_labels:
                    raise SourceError('line %d: duplicate label %s'
                                      % (line_number, name))
                parsed.data_labels[name] = len(parsed.data)
            else:
                parsed.text.append(TextItem('label', name, line_number))
            line = label.group(2).strip()
            if not line:
                continue

        directive = DIRECTIVE_RE.match(line)
        if directive:
            section = _directive(parsed, section, directive.group(1),
                                 directive.group(2).strip(), line_number)
            continue
        if section != 'text':
            raise SourceError('line %d: instruction outside .text section'
                              % line_number)
        parsed.text.append(TextItem('instruction', line, line_number))
    return parsed


def _directive(parsed, section, name, arguments, line_number):
    if name in ('text', 'section'):
        target = arguments.split(',')[0].strip()
        if name == 'text' or target in ('.text', 'text'):
            return 'text'
        if target in ('.data', 'data', '.sdata', '.sbss', '.bss'):
            return 'data'
        raise SourceError('line %d: unsupported section %s'
                          % (line_number, target))
    if name == 'data':
        return 'data'
    if name in ('globl', 'global', 'type', 'size', 'option', 'attribute'):
        return section
    if name in ('align', 'p2align'):
        if not arguments:
            raise SourceError('line %d: .%s requires an argument'
                              % (line_number, name))
        exponent = _parse_integer(arguments)
        if exponent < 0:
            raise SourceError('line %d: negative alignment' % line_number)
        alignment = 1 << exponent
        if section == 'text':
            parsed.text.append(TextItem('align', alignment, line_number))
        else:
            while len(parsed.data) % alignment:
                parsed.data.append(0)
        return section
    if name in ('word', 'half', 'byte', 'short', 'zero', 'space'):
        if section != 'data':
            raise SourceError('line %d: .%s outside .data section'
                              % (line_number, name))
        if name in ('zero', 'space'):
            count = _parse_integer(arguments)
            if count < 0:
                raise SourceError('line %d: negative .%s size'
                                  % (line_number, name))
            parsed.data.extend(b'\x00' * count)
            return section
        width = {'byte': 1, 'half': 2, 'short': 2, 'word': 4}[name]
        for value in _split_values(arguments, line_number):
            value = _parse_integer(value)
            if not -(1 << (8 * width - 1)) <= value < (1 << (8 * width)):
                raise SourceError('line %d: value %d does not fit in .%s'
                                  % (line_number, value, name))
            parsed.data.extend((value & ((1 << (8 * width)) - 1))
                               .to_bytes(width, 'little'))
        return section
    raise SourceError('line %d: unsupported directive .%s'
                      % (line_number, name))


def _split_values(arguments, line_number):
    if not arguments:
        raise SourceError('line %d: data directive requires values'
                          % line_number)
    values = [value.strip() for value in arguments.split(',')]
    if any(not value for value in values):
        raise SourceError('line %d: empty value in data directive'
                          % line_number)
    return values


def _parse_integer(token):
    token = token.strip().replace('_', '')
    if not WORD_RE.match(token):
        raise SourceError('expected an integer, got %r' % token)
    return int(token, 0)


def _strip_comment(line):
    for marker in ('#', '//'):
        position = line.find(marker)
        if position >= 0:
            line = line[:position]
    return line.strip()
