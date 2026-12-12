import struct
import unittest

from rv_asm import assemble_source


def words(program):
    return list(struct.unpack('<%dI' % (len(program.text) // 4),
                              program.text))


class TestVectorAssembler(unittest.TestCase):

    def test_vector_encodings(self):
        source = """
        _start:
            vsetivli t0, 4, e32, m1, ta, ma
            vle32.v v1, (a0)
            vadd.vv v3, v1, v2
            vadd.vx v4, v1, a2
            vadd.vi v5, v1, 7
            vsub.vv v6, v1, v2
            vmul.vv v7, v1, v2
            vmv.v.i v8, 9
            vmv.v.x v9, a3
            vse32.v v3, (a4)
        """
        self.assertEqual(words(assemble_source(source)), [
            0xcd0272d7,
            0x02056087,
            0x021101d7,
            0x02164257,
            0x0213b2d7,
            0x0a110357,
            0x961123d7,
            0x5e04b457,
            0x5e06c4d7,
            0x020761a7,
        ])

    def test_rejects_unsupported_vtype(self):
        with self.assertRaises(ValueError):
            assemble_source('_start:\n vsetivli t0, 4, e8, m1, ta, ma\n')


if __name__ == '__main__':
    unittest.main()
