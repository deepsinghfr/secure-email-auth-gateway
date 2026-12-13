import unittest
from app.parser import parse_raw_headers


SAMPLE = """From: Alice Example <alice@example.com>
Return-Path: <bounce@example.com>
Authentication-Results: mx.receiver.test; spf=pass smtp.mailfrom=example.com; dkim=pass header.d=example.com header.s=s2026; dmarc=pass header.from=example.com
DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=s2026; h=from:to:subject; bh=abc; b=xyz

Body ignored.
"""


class ParserTests(unittest.TestCase):
    def test_parses_all_authentication_methods(self):
        report = parse_raw_headers(SAMPLE)
        self.assertEqual(report["results"]["spf"]["result"], "pass")
        self.assertEqual(report["results"]["dkim"]["result"], "pass")
        self.assertEqual(report["results"]["dmarc"]["result"], "pass")
        self.assertEqual(report["from_domain"], "example.com")
        self.assertTrue(report["dkim_signature_present"])

    def test_exact_domain_alignment_hints(self):
        report = parse_raw_headers(SAMPLE)
        self.assertTrue(report["alignment"]["spf_exact_from_domain"])
        self.assertTrue(report["alignment"]["dkim_exact_from_domain"])

    def test_missing_authentication_results(self):
        report = parse_raw_headers("From: user@example.org\nSubject: Hello\n\n")
        self.assertEqual(report["results"]["dmarc"]["result"], "none")
        self.assertTrue(report["warnings"])

    def test_empty_input_rejected(self):
        with self.assertRaises(ValueError):
            parse_raw_headers("  ")


if __name__ == "__main__":
    unittest.main()
