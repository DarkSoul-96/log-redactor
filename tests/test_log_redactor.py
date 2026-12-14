import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from log_redactor import main, redact  # noqa: E402


class RedactTests(unittest.TestCase):
    def test_email(self):
        out, counts = redact("login failed for sara.ahmed@example.com today")
        self.assertNotIn("sara.ahmed", out)
        self.assertIn("[REDACTED:email]", out)
        self.assertEqual(counts["email"], 1)

    def test_keep_emails(self):
        out, counts = redact("mail a@b.co", keep_emails=True)
        self.assertIn("a@b.co", out)
        self.assertEqual(counts["email"], 0)

    def test_ipv4_and_invalid_ipv4(self):
        out, counts = redact("from 192.168.1.20 and version 999.1.1.1 here")
        self.assertIn("[REDACTED:ipv4]", out)
        self.assertIn("999.1.1.1", out)  # not a real address, left alone
        self.assertEqual(counts["ipv4"], 1)

    def test_keep_ips(self):
        out, _ = redact("from 10.0.0.5", keep_ips=True)
        self.assertIn("10.0.0.5", out)

    def test_ipv6(self):
        out, counts = redact("peer 2001:db8:85a3::8a2e:370:7334 connected")
        self.assertNotIn("2001:db8", out)
        self.assertEqual(counts["ipv6"], 1)

    def test_password_assignment_keeps_key(self):
        out, counts = redact("connecting password=hunter2secret host=db")
        self.assertIn("password=[REDACTED:secret]", out)
        self.assertNotIn("hunter2secret", out)
        self.assertEqual(counts["secret"], 1)

    def test_quoted_api_key(self):
        out, _ = redact('api_key: "abc123def456"')
        self.assertNotIn("abc123def456", out)

    def test_bearer_token(self):
        out, counts = redact("Authorization: Bearer abcDEF123456._-xyz")
        self.assertIn("Bearer [REDACTED:bearer-token]", out)
        self.assertNotIn("abcDEF123456", out)
        self.assertEqual(counts["bearer-token"], 1)

    def test_jwt(self):
        jwt = ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
               "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
               "dozjgNryP4J3jVmNHl0w5N_XgL0n3AAAAA")
        out, counts = redact(f"token seen {jwt} end")
        self.assertNotIn(jwt, out)
        self.assertEqual(counts["jwt"], 1)

    def test_known_tokens(self):
        out, counts = redact("aws AKIAIOSFODNN7EXAMPLE gh ghp_" + "A" * 36)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", out)
        self.assertNotIn("ghp_", out)
        self.assertEqual(counts["token"], 2)

    def test_card_number_luhn(self):
        out, counts = redact("paid with 4242 4242 4242 4242 ok")
        self.assertIn("[REDACTED:card]", out)
        self.assertEqual(counts["card"], 1)

    def test_non_card_digits_kept(self):
        out, counts = redact("order 1234 5678 9012 3456 shipped")
        self.assertIn("1234 5678 9012 3456", out)  # fails Luhn
        self.assertEqual(counts["card"], 0)

    def test_mac_and_home_path(self):
        out, counts = redact("nic aa:bb:cc:dd:ee:ff file /home/mohamed/app.log")
        self.assertIn("[REDACTED:mac]", out)
        self.assertIn("/home/[REDACTED:username]/app.log", out)
        self.assertEqual(counts["mac"], 1)
        self.assertEqual(counts["username"], 1)

    def test_private_key_block(self):
        text = ("-----BEGIN RSA PRIVATE KEY-----\nMIIsecret\n"
                "-----END RSA PRIVATE KEY-----")
        out, counts = redact(text)
        self.assertNotIn("MIIsecret", out)
        self.assertEqual(counts["private-key"], 1)

    def test_clean_text_unchanged(self):
        text = "2026-12-14 INFO server started on port 8080 in 3 seconds\n"
        out, counts = redact(text)
        self.assertEqual(out, text)
        self.assertEqual(sum(counts.values()), 0)

    def test_check_exit_codes(self):
        import io
        from unittest.mock import patch
        with patch("sys.stdin", io.StringIO("mail a@b.co\n")):
            self.assertEqual(main(["--check"]), 1)
        with patch("sys.stdin", io.StringIO("all clean here\n")):
            self.assertEqual(main(["--check"]), 0)

    def test_missing_file_exit_2(self):
        self.assertEqual(main(["/nonexistent/nope.log"]), 2)


if __name__ == "__main__":
    unittest.main()
