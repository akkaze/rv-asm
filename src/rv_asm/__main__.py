import argparse
from pathlib import Path

from rv_asm.assembler import DATA_BASE, TEXT_BASE, assemble_file


def main():
    parser = argparse.ArgumentParser(
        description='Assemble RV32IM source into an ELF32 executable.')
    parser.add_argument('source', type=Path, help='input .S file')
    parser.add_argument('-o', '--output', type=Path,
                        help='output ELF path (default: input with .elf)')
    parser.add_argument('--text-base', type=lambda value: int(value, 0),
                        default=TEXT_BASE)
    parser.add_argument('--data-base', type=lambda value: int(value, 0),
                        default=DATA_BASE)
    args = parser.parse_args()

    output = args.output or args.source.with_suffix('.elf')
    program = assemble_file(args.source, output, args.text_base,
                            args.data_base)
    print('assembled %s -> %s (text=%d bytes, data=%d bytes, entry=0x%08x)'
          % (args.source, output, len(program.text), len(program.data),
             program.entry))


if __name__ == '__main__':
    main()
