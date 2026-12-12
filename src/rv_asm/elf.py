import struct
from pathlib import Path

from elftools.elf.elffile import ELFFile

ELF_HEADER = struct.Struct('<16sHHIIIIIHHHHHH')
PROGRAM_HEADER = struct.Struct('<IIIIIIII')

ET_EXEC = 2
EM_RISCV = 243
PT_LOAD = 1
PF_X = 1
PF_W = 2
PF_R = 4
PAGE_SIZE = 0x1000
TEXT_OFFSET = 0x1000


def write_elf(path, program):
    """Write a minimal ELF32 little-endian RISC-V executable."""
    text = program.text
    data = program.data
    data_offset = _align_up(TEXT_OFFSET + len(text), PAGE_SIZE)
    n_headers = 2 if data else 1

    ident = b'\x7fELF' + bytes((1, 1, 1, 0)) + b'\x00' * 8
    header = ELF_HEADER.pack(
        ident, ET_EXEC, EM_RISCV, 1, program.entry,
        ELF_HEADER.size, 0, 0,
        ELF_HEADER.size, PROGRAM_HEADER.size, n_headers, 0, 0, 0)

    headers = [PROGRAM_HEADER.pack(
        PT_LOAD, TEXT_OFFSET, program.text_base, program.text_base,
        len(text), len(text), PF_R | PF_X, PAGE_SIZE)]
    if data:
        headers.append(PROGRAM_HEADER.pack(
            PT_LOAD, data_offset, program.data_base, program.data_base,
            len(data), len(data), PF_R | PF_W, PAGE_SIZE))

    path = Path(path)
    with path.open('wb') as elf:
        elf.write(header)
        elf.write(b''.join(headers))
        elf.write(b'\x00' * (TEXT_OFFSET - elf.tell()))
        elf.write(text)
        if data:
            elf.write(b'\x00' * (data_offset - elf.tell()))
            elf.write(data)
    verify_elf(path, program)


def verify_elf(path, program):
    """Use pyelftools to validate the emitted ELF and program headers."""
    with Path(path).open('rb') as elf_file:
        elf = ELFFile(elf_file)
        header = elf.header
        if elf.elfclass != 32 or not elf.little_endian:
            raise ValueError('generated image is not a little-endian ELF32')
        expected_header = {
            'e_type': 'ET_EXEC',
            'e_machine': 'EM_RISCV',
            'e_version': 'EV_CURRENT',
            'e_entry': program.entry,
            'e_ehsize': ELF_HEADER.size,
            'e_phoff': ELF_HEADER.size,
            'e_phentsize': PROGRAM_HEADER.size,
            'e_phnum': 2 if program.data else 1,
        }
        for field, expected in expected_header.items():
            if header[field] != expected:
                raise ValueError('generated ELF header %s is %r, expected %r'
                                 % (field, header[field], expected))
        if elf.num_sections() != 0:
            raise ValueError('generated image unexpectedly contains sections')

        segments = list(elf.iter_segments())
        if len(segments) != expected_header['e_phnum']:
            raise ValueError('generated segment count does not match e_phnum')
        _verify_segment(segments[0], 'text', TEXT_OFFSET,
                        program.text_base, program.text, PF_R | PF_X)
        if program.data:
            data_offset = _align_up(TEXT_OFFSET + len(program.text), PAGE_SIZE)
            _verify_segment(segments[1], 'data', data_offset,
                            program.data_base, program.data, PF_R | PF_W)


def _verify_segment(segment, name, offset, address, contents, flags):
    header = segment.header
    expected_header = {
        'p_type': 'PT_LOAD',
        'p_offset': offset,
        'p_vaddr': address,
        'p_paddr': address,
        'p_filesz': len(contents),
        'p_memsz': len(contents),
        'p_flags': flags,
        'p_align': PAGE_SIZE,
    }
    for field, expected in expected_header.items():
        if header[field] != expected:
            raise ValueError('generated %s segment %s is %r, expected %r'
                             % (name, field, header[field], expected))
    if segment.data() != contents:
        raise ValueError('generated %s segment contents do not match the program'
                         % name)


def _align_up(value, alignment):
    return (value + alignment - 1) // alignment * alignment
