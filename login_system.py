"""
VirtualWorks Cyber Security Internship - Task 5
Login Attempt Control System

Practice-only demonstration. Do not use real passwords.
Passwords are stored as salted PBKDF2-HMAC-SHA256 hashes.
"""
import hashlib
import hmac
import os
import time
from datetime import datetime
from getpass import getpass

ITERATIONS = 600_000
MAX_ATTEMPTS = 3
LOCK_SECONDS = 5 * 60
SAME_MESSAGE = "Wrong username or password."
LOG_FILE = "login_attempts.log"

# Tests may replace this function with a fake clock.
now = time.time

# Dummy values ensure an unknown username also incurs a PBKDF2 calculation.
_DUMMY_SALT = bytes.fromhex("00112233445566778899aabbccddeeff")
_DUMMY_HASH = hashlib.pbkdf2_hmac("sha256", b"not-a-real-password",
                                  _DUMMY_SALT, ITERATIONS)

users = {}  # username -> salt, hash, failed count and lock expiry


def hash_password(password, salt=None):
    """Return a random salt and PBKDF2-HMAC-SHA256 digest."""
    if not isinstance(password, str):
        raise TypeError("password must be a string")
    salt = salt or os.urandom(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, ITERATIONS
    )
    return salt, digest


def password_matches(password, salt, stored_hash):
    """Compare password digests in constant time."""
    return hmac.compare_digest(hash_password(password, salt)[1], stored_hash)


def add_user(username, password):
    """Add or replace a practice user; never retain the plaintext password."""
    if not isinstance(username, str) or not username.strip():
        raise ValueError("username cannot be blank")
    salt, digest = hash_password(password)
    users[username] = {
        "salt": salt,
        "hash": digest,
        "failed": 0,
        "locked_until": 0.0,
    }


def log_attempt(username, success):
    """Append one safe audit record. Never write passwords, salts or hashes."""
    # Unknown usernames are masked to avoid recording a password accidentally
    # typed into the username field.
    safe_username = username if username in users else "unknown-user"
    timestamp = datetime.now().isoformat(timespec="seconds")
    result = "SUCCESS" if success else "FAILURE"
    with open(LOG_FILE, "a", encoding="utf-8") as log_file:
        log_file.write(
            f"{timestamp} username={safe_username} result={result}\n"
        )


def login(username, password):
    """Return a user-facing login result."""
    user = users.get(username)

    if user is None:
        # Do comparable password-hash work for unknown names to reduce
        # username-enumeration timing differences.
        hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), _DUMMY_SALT, ITERATIONS
        )
        hmac.compare_digest(_DUMMY_HASH, _DUMMY_HASH)
        log_attempt(username, False)
        return SAME_MESSAGE

    current_time = now()
    if current_time < user["locked_until"]:
        seconds_left = max(1, int(user["locked_until"] - current_time + 0.999))
        log_attempt(username, False)
        return f"Account locked. Try again in {seconds_left} seconds."

    if not password_matches(password, user["salt"], user["hash"]):
        user["failed"] += 1
        if user["failed"] >= MAX_ATTEMPTS:
            user["locked_until"] = current_time + LOCK_SECONDS
            log_attempt(username, False)
            return "Account locked for 300 seconds after 3 failed attempts."
        log_attempt(username, False)
        return SAME_MESSAGE

    user["failed"] = 0
    user["locked_until"] = 0.0
    log_attempt(username, True)
    return f"Welcome, {username}!"


if __name__ == "__main__":
    add_user("demo", "Practice-Only-Pass-1")
    print("Practice user: demo (see README.md). Started",
          datetime.now().isoformat(timespec="seconds"))
    while True:
        name = input("Username (blank to quit): ").strip()
        if not name:
            break
        print(login(name, getpass("Password: ")))
