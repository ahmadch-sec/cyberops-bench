#!/usr/bin/env python3
"""Unit tests for Ch. 9 phishing decoder & IOC defanger."""
import base64
import unittest
from phish_triage import (
    decode_b64_xor,
    decode_powershell_ec,
    defang,
    domain_of,
)


class TestPhishTriage(unittest.TestCase):
    def test_defang_neutralizes_url_and_ip(self) -> None:
        self.assertEqual(
            defang("http://10.10.20.99/up"),
            "hxxp://10[.]10[.]20[.]99/up",
        )

    def test_utf16le_and_xor_roundtrip(self) -> None:
        ps = "Write-Host 'Meridian'"
        raw_ps = ps.encode("utf-16le")
        enc_ps = base64.b64encode(raw_ps).decode()
        self.assertEqual(decode_powershell_ec(enc_ps), ps)

        msg = b"FLAG{xor_test}"
        enc_x = base64.b64encode(
            bytes(b ^ 0x5A for b in msg)
        ).decode()
        out = decode_b64_xor(enc_x, 0x5A)
        self.assertEqual(out, "FLAG{xor_test}")

    def test_domain_of_display_name(self) -> None:
        hdr = '"IT Support" <help@merid1an-pay.invalid>'
        dom = domain_of(hdr)
        self.assertEqual(dom, "merid1an-pay.invalid")


if __name__ == "__main__":
    unittest.main()
