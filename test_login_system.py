"""Automated checks for the VirtualWorks Task 5 login system."""
import tempfile
import unittest
from pathlib import Path
import login_system as ls


class LoginSystemTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.old_log = ls.LOG_FILE
        self.old_users = ls.users
        self.old_now = ls.now
        ls.LOG_FILE = str(Path(self.temp_dir.name) / "login_attempts.log")
        ls.users = {}
        self.clock = [1000.0]
        ls.now = lambda: self.clock[0]
        ls.add_user("demo", "Practice-Only-Pass-1")
        ls.add_user("second", "Second-Practice-Pass-2")

    def tearDown(self):
        ls.LOG_FILE = self.old_log
        ls.users = self.old_users
        ls.now = self.old_now
        self.temp_dir.cleanup()

    def test_01_correct_login(self):
        self.assertEqual(ls.login("demo", "Practice-Only-Pass-1"), "Welcome, demo!")
        self.assertEqual(ls.users["demo"]["failed"], 0)

    def test_02_two_wrong_attempts(self):
        self.assertEqual(ls.login("demo", "bad"), ls.SAME_MESSAGE)
        self.assertEqual(ls.login("demo", "bad"), ls.SAME_MESSAGE)
        self.assertEqual(ls.users["demo"]["failed"], 2)
        self.assertEqual(ls.users["demo"]["locked_until"], 0.0)

    def test_03_success_resets_counter(self):
        ls.login("demo", "bad")
        ls.login("demo", "bad")
        self.assertEqual(ls.login("demo", "Practice-Only-Pass-1"), "Welcome, demo!")
        self.assertEqual(ls.users["demo"]["failed"], 0)

    def test_04_three_wrong_attempts_lock(self):
        ls.login("demo", "bad")
        ls.login("demo", "bad")
        result = ls.login("demo", "bad")
        self.assertIn("locked for 300 seconds", result)
        self.assertEqual(ls.users["demo"]["locked_until"], 1300.0)

    def test_05_correct_password_refused_during_lock(self):
        for _ in range(3):
            ls.login("demo", "bad")
        result = ls.login("demo", "Practice-Only-Pass-1")
        self.assertIn("Account locked", result)
        self.assertIn("300 seconds", result)

    def test_06_login_after_lock_expires(self):
        for _ in range(3):
            ls.login("demo", "bad")
        self.clock[0] += 5 * 60 + 1
        self.assertEqual(ls.login("demo", "Practice-Only-Pass-1"), "Welcome, demo!")

    def test_07_unknown_user_same_message(self):
        self.assertEqual(ls.login("missing-user", "anything"), ls.SAME_MESSAGE)

    def test_08_only_salt_and_hash_stored(self):
        record = ls.users["demo"]
        self.assertEqual(set(record), {"salt", "hash", "failed", "locked_until"})
        self.assertNotIn("password", record)
        self.assertNotEqual(record["hash"], b"Practice-Only-Pass-1")

    def test_09_log_format_and_no_password(self):
        ls.login("demo", "bad")
        ls.login("demo", "Practice-Only-Pass-1")
        content = Path(ls.LOG_FILE).read_text(encoding="utf-8")
        self.assertIn("username=demo result=FAILURE", content)
        self.assertIn("username=demo result=SUCCESS", content)
        self.assertNotIn("Practice-Only-Pass-1", content)
        self.assertNotIn("bad", content)

    def test_10_lock_is_per_user(self):
        for _ in range(3):
            ls.login("demo", "bad")
        self.assertEqual(ls.login("second", "Second-Practice-Pass-2"),
                         "Welcome, second!")


if __name__ == "__main__":
    unittest.main(verbosity=2)
