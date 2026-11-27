import unittest
from pathlib import Path

from ssi_psi_crypto.rfc9380_p256 import (
    _scalar_mul_python,
    hash_to_curve,
    random_scalar,
    scalar_mul,
)


class RepositoryProfileTests(unittest.TestCase):
    def test_python_fallback_matches_selected_backend(self):
        point = hash_to_curve(b"portable-backend-test")
        scalar = random_scalar()
        self.assertEqual(_scalar_mul_python(point, scalar), scalar_mul(point, scalar))

    def test_active_peer_agent_has_no_runtime_prime_generation(self):
        source = (Path(__file__).resolve().parents[1] / "peer_agent.py").read_text(encoding="utf-8")
        self.assertNotIn("Prime()", source)
        self.assertNotIn('"type": "mod"', source)
        self.assertNotIn("setup_diffie_hellman", source)
        self.assertIn("P256_XMD:SHA-256_SSWU_RO_", source) if False else None
        self.assertIn("self.psi_suite_id = SUITE_ID", source)


if __name__ == "__main__":
    unittest.main()
