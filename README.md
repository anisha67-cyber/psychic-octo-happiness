# VirtualWorks Cyber Security Internship — Task 5
## Login Attempt Control System

### Overview
A Python practice login system demonstrating salted password hashing, failed-login limits, temporary account lockout, safe audit logging and automated tests.

### Security and behavior rules
- Passwords are stored as random 16-byte salts and PBKDF2-HMAC-SHA256 digests (600,000 iterations); plaintext passwords are not stored.
- Three consecutive incorrect passwords lock that account for 5 minutes (300 seconds).
- A correct password is refused while the account is locked. The response reports the remaining lock time.
- A successful login resets that user's failed-attempt counter and lock expiry.
- Unknown usernames and wrong passwords return the same message: `Wrong username or password.`
- Unknown usernames also trigger a dummy PBKDF2 calculation to reduce timing differences.
- Every attempt is appended to `login_attempts.log` with an ISO 8601 timestamp, a safe username field and SUCCESS/FAILURE. Passwords, salts and hashes are never logged. Unknown names are masked as `unknown-user`.
- Lockout state is maintained separately for each user.

### Files
- `login_system.py` — completed application.
- `test_login_system.py` — automated 10-test suite.
- `login_attempts.log` — runtime audit log; created when the program is used.
- `test_plan.md`, `logging_notes.md`, `README_source.txt` — original VirtualWorks task references.

### Requirements
Python 3.8 or later. No third-party packages are required.

### Run the program
```bash
python login_system.py
```
Practice username: `demo`
Practice-only password: `Practice-Only-Pass-1`

This is a made-up training password. Never enter a password used on a real account.

### Run the automated tests
```bash
python -m unittest -v test_login_system.py
```
The tests use a replaceable fake clock, so the five-minute lock is tested without waiting five minutes. The test suite writes its temporary log to a temporary directory and does not overwrite the user's application log.

### Test results
The 10 automated checks cover:
1. Correct login and zero counter.
2. Two incorrect attempts without lockout.
3. Successful login resets the counter.
4. Third incorrect attempt locks the account for 300 seconds.
5. Correct password is refused during lockout.
6. Login works after the lock expires.
7. Unknown username gets the same generic error.
8. User records contain salt/hash and account state, not plaintext password.
9. Log contains timestamp, username and result, but no passwords.
10. Locking one account does not lock another.

See `test_results.txt` for the actual run output generated for this package.

### Limitations
This is an educational, in-memory demonstration, not a production authentication service. User records and lock state reset when the program restarts. A production system also needs persistent protected storage, secure transport, rate limiting, recovery procedures, secret management and operational monitoring.
