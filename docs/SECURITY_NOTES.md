# Instructor Security Notes

This document contains the cheat sheet for all intentionally placed vulnerabilities in the system.

## Data Storage & Encryption
- **Plaintext Storage**: Sensitive PII (Social Insurance Number, Credit Card Number, CVV) are stored in plaintext in the SQLite database.
- **Weak Hashing**: Passwords use MD5 hashing with no salt (`backend/main.py`), making them susceptible to rainbow tables and fast cracking.
- **OWASP**: A02:2021-Cryptographic Failures

## Logging & Exposure
- **Verbose Logging**: Sensitive information such as plain text passwords, session tokens, registration PII, and backend SQL queries are sent to stdout using `print()` (`backend/main.py`).
- **Verbose Errors**: Unhandled exceptions in the FastAPI backend return full stack traces and SQL execution errors to the requesting client.
- **OWASP**: A09:2021-Security Logging and Monitoring Failures

## Authentication & Session Management
- **GET Request Credentials**: The login process passes emails and passwords to the backend using GET query parameters, exposing them in URL history and proxy logs.
- **Tokens in URL**: Fallbacks are in place to allow JWTs to be completely passed via URL string (`?token=...`), violating transport security.
- **No Rate Limiting**: Passwords can be brute-forced as there is no lockout or rate limiting mechanism.
- **OWASP**: A07:2021-Identification and Authentication Failures

## API & Database Issues
- **SQL Injection (SQLi)**: Every database interaction in `database.py` and `main.py` utilizes inline Python f-strings rather than parameterized queries, allowing SQLi attacks (e.g., in Login, Profile lookup, Update Profile).
- **Mass Assignment**: The registration process inserts fields directly as supplied by the client without whitelisting.
- **OWASP**: A03:2021-Injection

## Configuration & Security Misconfiguration
- **Hardcoded Secrets**: The API contains a `settings.py` file tracked in Git that contains the database credentials, application `SECRET_KEY`, and Debug mode flags.
- **Hardcoded Third-Party API Key**: The application simulates checking IP reputation by hardcoding an AbuseIPDB API key (`4cf5c7349133089`) directly in the source code.
- **OWASP**: A05:2021-Security Misconfiguration

## Network & Privacy
- **HTTP Only**: No TLS is used, making all transport communication susceptible to man-in-the-middle attacks.
- **Excessive Data Collection**: Forms collect PII that is never actually needed for the function of the application (SIN, Credit Card).
- **OWASP**: A02:2021-Cryptographic Failures, Data Minimization failures.

## Cross-Site Scripting (XSS)
- **Reflected and Stored XSS**: The Flask templates intentionally use `| safe` when displaying parameters or use basic templating over untrusted backend error messages (`/about?name=<script>`). 
- **OWASP**: A03:2021-Injection (XSS)
