import struct
import tempfile
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile

from rv_asm import assemble_file, assemble_source
from rv_asm.elf import ELF_HEADER, verify_elf


def words(program):
    return list(struct.unpack('<%dI' % (len(program.text) // 4),
                              program.text))


class TestAssembler(unittest.TestCase):

    def test_known_encodings(self):
        source = """
            .section .text
        _start:
            addi x1, x0, 5
            sw x1, 4(x2)
            beq x1, x2, target
            addi x0, x0, 0
        target:
            ebreak
        """
        program = assemble_source(source)
        self.assertEqual(words(program), [
            0x00500093,
            0x00112223,
            0x00208463,
            0x00000013,
            0x00100073,
        ])

    def test_li_and_la(self):
        source = """
            .section .text
        _start:
            li x1, 5
            li x2, 0x20000
            la x3, value
            ebreak
            .data
            .align 2
        value:
            .word 0x12345678
        """
        program = assemble_source(source)
        self.assertEqual(words(program), [
            0x00500093,
            0x00020137,
            0x00010113,
            0x000201b7,
            0x00018193,
            0x00100073,
        ])
        self.assertEqual(program.labels['value'], 0x20000)
        self.assertEqual(struct.unpack('<I', program.data)[0], 0x12345678)
        self.assertEqual(program.entry, 0x11000)

    def test_pseudo_branch_and_jump(self):
        source = """
            .section .text
        _start:
            bnez x1, done
            j done
            addi x0, x0, 0
        done:
            ebreak
        """
        program = assemble_source(source)
        self.assertEqual(words(program), [
            0x00009663,
            0x0080006f,
            0x00000013,
            0x00100073,
        ])

    def test_elf_roundtrip(self):
        source = """
            .section .text
        _start:
            li x1, 7
            ebreak
            .data
            .align 2
        result:
            .word 42
        """
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'program.elf'
            assemble_file_from_source(source, output)
            with output.open('rb') as elf_file:
                elf = ELFFile(elf_file)
                self.assertEqual(elf.header['e_entry'], 0x11000)
                segments = [segment for segment in elf.iter_segments()
                            if segment.header['p_type'] == 'PT_LOAD']
                self.assertEqual(len(segments), 2)
                text, data = segments
                self.assertEqual(text.header['p_vaddr'], 0x11000)
                self.assertEqual(text.data(),
                                 struct.pack('<II', 0x00700093, 0x00100073))
                self.assertEqual(data.header['p_vaddr'], 0x20000)
                self.assertEqual(data.data(), struct.pack('<I', 42))

    def test_elf_verification_rejects_bad_segment_address(self):
        source = """
            .section .text
        _start:
            ebreak
        """
        program = assemble_source(source)
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'program.elf'
            assemble_file_from_source(source, output)
            with output.open('r+b') as elf_file:
                elf_file.seek(ELF_HEADER.size + 8)
                elf_file.write(struct.pack('<I', program.text_base + 4))
            with self.assertRaisesRegex(ValueError, 'p_vaddr'):
                verify_elf(output, program)


    def test_rars_compare_pseudos(self):
        source = """
            .section .text
        _start:
            seqz x5, x6
            snez x5, x6
            sltz x5, x6
            sgtz x5, x6
            sgt x5, x6, x7
            sgtu x5, x6, x7
            ebreak
        """
        program = assemble_source(source)
        self.assertEqual(words(program), [
            0x00133293,
            0x006032b3,
            0x000322b3,
            0x006022b3,
            0x0063a2b3,
            0x0063b2b3,
            0x00100073,
        ])

    def test_rars_branch_pseudos(self):
        source = """
            .section .text
        _start:
            beqz x1, target
            bnez x1, target
            bltz x1, target
            bgez x1, target
            blez x1, target
            bgtz x1, target
            b target
        target:
            ebreak
        """
        program = assemble_source(source)
        self.assertEqual(words(program), [
            0x00008e63,
            0x00009c63,
            0x0000ca63,
            0x0000d863,
            0x00105663,
            0x00104463,
            0x0040006f,
            0x00100073,
        ])

    def test_rars_extend_pseudos(self):
        source = """
            .section .text
        _start:
            sext.b x5, x6
            sext.h x5, x6
            zext.b x5, x6
            zext.h x5, x6
            ebreak
        """
        program = assemble_source(source)
        self.assertEqual(words(program), [
            0x01831293,
            0x4182d293,
            0x01031293,
            0x4102d293,
            0x0ff37293,
            0x01031293,
            0x0102d293,
            0x00100073,
        ])

    def test_rars_call_and_tail(self):
        source = """
            .section .text
        _start:
            call target
            tail target
        target:
            ebreak
        """
        program = assemble_source(source)
        self.assertEqual(words(program), [
            0x00000317,
            0x010300e7,
            0x00000317,
            0x00830067,
            0x00100073,
        ])

    def test_rars_string_directives(self):
        source = '''
            .data
        msg:
            .ascii "hi # there\\n"
            .asciz "ok"
            .string "x"
        '''
        program = assemble_source(source)
        self.assertEqual(program.data, b'hi # there\nok\x00x\x00')
        self.assertEqual(program.labels['msg'], 0x20000)


def assemble_file_from_source(source, output):
    with tempfile.NamedTemporaryFile('w', suffix='.S', delete=False) as file:
        file.write(source)
        path = Path(file.name)
    try:
        return assemble_file(path, output)
    finally:
        path.unlink()
