import unittest

from ssi_psi_crypto import (
    deserialize_compressed,
    hash_to_curve,
    is_valid_point,
    random_scalar,
    scalar_mul,
    self_test,
    serialize_compressed,
)


class RFC9380P256Tests(unittest.TestCase):
    def test_rfc_vector_and_commutativity(self):
        self_test()

    def test_serialization_roundtrip(self):
        p = hash_to_curve(b"roundtrip")
        self.assertEqual(deserialize_compressed(serialize_compressed(p)), p)

    def test_reexponentiation_commutes(self):
        p = hash_to_curve(b"claim")
        a, b = random_scalar(), random_scalar()
        self.assertEqual(scalar_mul(scalar_mul(p, a), b), scalar_mul(scalar_mul(p, b), a))

    def test_rejects_invalid_point(self):
        self.assertFalse(is_valid_point((1, 1)))
        with self.assertRaises(ValueError):
            scalar_mul((1, 1), random_scalar())


if __name__ == "__main__":
    unittest.main()
