import re
from dataclasses import dataclass, field

from rv_asm.directives import (DATA_WIDTHS, IGNORED, STRINGS, Directives)

LABEL_RE = re.compile(r'^\s*([A-Za-z_.$][\w.$]*):\s*(.*)$')
DIRECTIVE_RE = re.compile(r'^\s*\.([A-Za-z_][\w.]*)\s*(.*)$')
WORD_RE = re.compile(r'^[+-]?(?:0x[0-9a-fA-F]+|\d+)$')
ESCAPES = {
    'n': '\n', 't': '\t', 'r': '\r', '0': '\0',
    '\\': '\\', '"': '"', "'": "'",
}


class SourceError(ValueError):
    pass


@dataclass
class SourceLine:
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
                parsed.text.append(SourceLine('label', name, line_number))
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
        parsed.text.append(SourceLine('instruction', line, line_number))
    return parsed


def _directive(parsed, section, name, arguments, line_number):
    directive = Directives.parse(name)
    if directive is None:
        raise SourceError('line %d: unsupported directive .%s'
                          % (line_number, name))

    if directive is Directives.TEXT:
        return 'text'
    if directive is Directives.DATA:
        return 'data'
    if directive is Directives.SECTION:
        target = arguments.split(',')[0].strip()
        if target in ('.text', 'text'):
            return 'text'
        if target in ('.data', 'data', '.sdata', '.sbss', '.bss'):
            return 'data'
        raise SourceError('line %d: unsupported section %s'
                          % (line_number, target))
    if directive in IGNORED:
        return section
    if directive in (Directives.ALIGN, Directives.P2ALIGN):
        if not arguments:
            raise SourceError('line %d: .%s requires an argument'
                              % (line_number, name))
        exponent = _parse_integer(arguments)
        if exponent < 0:
            raise SourceError('line %d: negative alignment' % line_number)
        alignment = 1 << exponent
        if section == 'text':
            parsed.text.append(SourceLine('align', alignment, line_number))
        else:
            while len(parsed.data) % alignment:
                parsed.data.append(0)
        return section
    if directive in STRINGS:
        if section != 'data':
            raise SourceError('line %d: .%s outside .data section'
                              % (line_number, name))
        parsed.data.extend(_string_literal(arguments, line_number)
                           .encode('utf-8'))
        if directive is not Directives.ASCII:
            parsed.data.append(0)
        return section
    if directive in (Directives.ZERO, Directives.SPACE):
        if section != 'data':
            raise SourceError('line %d: .%s outside .data section'
                              % (line_number, name))
        count = _parse_integer(arguments)
        if count < 0:
            raise SourceError('line %d: negative .%s size'
                              % (line_number, name))
        parsed.data.extend(b'\x00' * count)
        return section
    if directive in DATA_WIDTHS:
        if section != 'data':
            raise SourceError('line %d: .%s outside .data section'
                              % (line_number, name))
        width = DATA_WIDTHS[directive]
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


def _string_literal(arguments, line_number):
    arguments = arguments.strip()
    if not arguments.startswith('"'):
        raise SourceError('line %d: expected a quoted string' % line_number)
    characters = []
    index = 1
    while index < len(arguments):
        character = arguments[index]
        if character == '"':
            if arguments[index + 1:].strip():
                raise SourceError('line %d: text after string literal'
                                  % line_number)
            return ''.join(characters)
        if character == '\\':
            index += 1
            if index == len(arguments):
                break
            escape = arguments[index]
            if escape not in ESCAPES:
                raise SourceError('line %d: unsupported escape \\%s'
                                  % (line_number, escape))
            characters.append(ESCAPES[escape])
        else:
            characters.append(character)
        index += 1
    raise SourceError('line %d: unterminated string literal' % line_number)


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
    """Remove comments while preserving # and // inside string literals."""
    characters = []
    quoted = False
    escaped = False
    index = 0
    while index < len(line):
        character = line[index]
        if quoted:
            characters.append(character)
            if escaped:
                escaped = False
            elif character == '\\':
                escaped = True
            elif character == '"':
                quoted = False
            index += 1
            continue
        if character == '"':
            quoted = True
            characters.append(character)
            index += 1
            continue
        if character == '#' or line[index:index + 2] == '//':
            break
        characters.append(character)
        index += 1
    return ''.join(characters).strip()
