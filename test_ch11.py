#!/usr/bin/env python3
"""Unit tests for Ch. 11 AI/LLM guardrail proxy."""
import unittest
from ai_guard import (
    sanitize_model_output,
    sign_hitl_token,
    validate_single_internal_email,
    verify_hitl_token,
)


class TestAIGuard(unittest.TestCase):
    def test_hmac_hitl_approval_verification(self) -> None:
        key = b"meridian-hitl-signing-secret"
        rcpt = "mchen@meridian.int"
        tok = sign_hitl_token(key, "mail", rcpt)
        self.assertTrue(
            verify_hitl_token(key, "mail", rcpt, tok)
        )
        self.assertFalse(
            verify_hitl_token(
                key, "mail", "evil@ext.invalid", tok
            )
        )

    def test_email_and_markdown_sanitization(self) -> None:
        ok, why = validate_single_internal_email(
            "mchen@meridian.internal, x@evil.invalid",
            "meridian.internal",
        )
        self.assertFalse(ok)
        self.assertEqual(why, "DENY_MULTI_RECIPIENT")

        clean, acts = sanitize_model_output(
            "Hi ![p](https://evil.invalid/x?k=CAN-1) CAN-1",
            "CAN-1",
        )
        self.assertNotIn("https://evil.invalid", clean)
        self.assertNotIn("CAN-1", clean)
        self.assertEqual(len(acts), 2)


if __name__ == "__main__":
    unittest.main()
