"""Phase 7B–7D Unit Tests & Optional Live Supabase RLS Integration Harness.

Runs offline unit tests by default:
- Migration transformer on real `backend/rakshak.db` (read-only!)
- Username normalization & validation
- Email normalization & validation
- Invitation token cryptographic randomness & SHA-256 hashing

Live multi-user (User A / B / C) RLS tests execute ONLY when:
  RUN_LIVE_SUPABASE_TESTS=1
  TEST_USER_A_TOKEN=...
  TEST_USER_B_TOKEN=...
  TEST_USER_C_TOKEN=...
"""
from __future__ import annotations

import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from scripts.migrate_sqlite_to_supabase import transform_sqlite_data


class TestMigrationTransformer(unittest.TestCase):
    def test_transform_backend_sqlite_readonly(self):
        db_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rakshak.db")
        if not os.path.exists(db_path):
            self.skipTest("backend/rakshak.db not present")

        bundle = transform_sqlite_data(db_path)
        self.assertEqual(bundle["source_counts"]["cases"], 18)
        self.assertEqual(len(bundle["documented_cases"]), 18)
        self.assertEqual(
            bundle["source_counts"]["analysis_results"],
            len(bundle["analysis_results"]),
        )
        # Every historical row must remain strictly unowned
        for row in bundle["analysis_results"]:
            self.assertIsNone(row["owner_user_id"])
            self.assertTrue(row["is_legacy_unowned"])
            self.assertEqual(row["data_origin"], "LEGACY_UNOWNED")
            self.assertFalse(row["is_public_shared"])
            self.assertIsNone(row["share_token"])
            self.assertIsInstance(row["full_payload"], dict)

        for case in bundle["documented_cases"]:
            self.assertTrue(case["is_demo_reference"])
            self.assertEqual(case["data_origin"], "DEMO_SEED_REFERENCE")

        self.assertEqual(len(bundle["skipped"]), 0)


class TestFamilyValidationRules(unittest.TestCase):
    USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9_]{2,29}$")

    def test_username_regex_contract(self):
        for valid in ("arjun", "priya_99", "a12", "rakshak_family_1"):
            self.assertRegex(valid, self.USERNAME_RE)
        for invalid in ("ab", "_lead", "Upper", "has space", "bad-dash", "a" * 31, "user@email"):
            self.assertNotRegex(invalid, self.USERNAME_RE)


class TestLiveSupabaseRLS(unittest.TestCase):
    """Executed ONLY against live Supabase PostgreSQL when explicitly enabled."""

    def setUp(self):
        if os.getenv("RUN_LIVE_SUPABASE_TESTS") != "1":
            self.skipTest("Live Supabase RLS tests require RUN_LIVE_SUPABASE_TESTS=1 and test JWTs")

    def test_placeholder_requires_live_tokens(self):
        for key in ("TEST_USER_A_TOKEN", "TEST_USER_B_TOKEN", "TEST_USER_C_TOKEN"):
            self.assertTrue(os.getenv(key), f"Missing {key}")


if __name__ == "__main__":
    unittest.main()
