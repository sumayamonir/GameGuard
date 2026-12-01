# GameGuard

## Risk-Based Authentication System for Online Gaming Account Security

MAC246 - Advanced Network Security Research Project

### Authors

- Shoaib Ahmed
- Sumaya Monir

### Project Overview

GameGuard is an academic authentication prototype designed
to reduce the risk of online gaming account takeover using
secure password authentication, multi-factor authentication,
and adaptive risk-based authentication.

### Implemented Security Features

- Secure user registration and login
- Scrypt password hashing
- SQLite database with parameterized queries
- TOTP multi-factor authentication
- Microsoft Authenticator compatibility
- QR code-based MFA enrollment
- Fernet encryption of MFA secrets
- OTP replay prevention
- Temporary MFA lockout
- CSRF protection
- Session management and secure logout
- Weighted risk scoring engine
- Suspicious login detection
- Adaptive multi-factor authentication
- Trusted device management and revocation
- SQLite login activity logging
- Password attempt lockout
- HTTP 429 rate-limit responses
- HTTPS encryption
- Secure and HttpOnly cookies
- SameSite cookie protection

### Technology Stack

- Kali Linux
- Python
- Flask
- SQLite
- PyOTP
- Cryptography
- OpenSSL
- HTML and CSS
- Git and GitHub

### Installation

Clone the repository using an authorized GitHub account.

```bash
git clone https://github.com/sumayamonir/GameGuard.git
cd GameGuard
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

### Local HTTPS Certificate

Generate a local certificate before starting the application.

```bash
mkdir -p certs

openssl req -x509 -newkey rsa:2048 \
-sha256 -days 365 -nodes \
-keyout certs/key.pem \
-out certs/cert.pem \
-subj "/CN=localhost" \
-addext "subjectAltName=DNS:localhost,IP:127.0.0.1"

chmod 600 certs/key.pem
```

The self-signed certificate is intended for local laboratory
testing only.

### Running GameGuard

Password-only mode:

```bash
GAMEGUARD_AUTH_MODE=password_only python app.py
```

Mandatory MFA mode:

```bash
GAMEGUARD_AUTH_MODE=mandatory_mfa python app.py
```

Adaptive MFA mode:

```bash
GAMEGUARD_AUTH_MODE=adaptive_mfa python app.py
```

Open the application at:

https://127.0.0.1:5000

Stop the running server before switching authentication modes.

### Risk Scoring Model

| Risk Indicator | Weight |
|---|---:|
| Unknown device | 30 |
| Changed IP address | 25 |
| Repeated failed login attempts | 35 |
| Unusual login time | 10 |

| Risk Level | Score Range |
|---|---|
| LOW | 0-29 |
| MEDIUM | 30-59 |
| HIGH | 60-100 |

Medium and high risk require MFA in adaptive mode.
Low-risk authentication without OTP requires an enrolled
MFA account, a trusted device, and no first-login condition.

### Password Lockout

Five failed password attempts activate a temporary
60-second account lockout.

Locked login requests receive HTTP 429 responses.

### Automated Testing

Adaptive authentication tests:

```bash
python -m unittest discover -s tests -p "test_adaptive_auth.py" -v
```

OTP replay prevention test:

```bash
PYTHONPATH=. python tests/test_otp_replay.py
```

The OTP replay test creates a local test account.

### HTTPS Verification

With the local server running:

```bash
curl --cacert certs/cert.pem https://127.0.0.1:5000/
```

### Experimental Results

- Adaptive authentication unit tests: 12/12 passed.
- Additional risk calculation tests: 6/6 passed.
- Suspicious login detection tests: 5/5 passed.
- Risk weight sensitivity analysis: 28 evaluations.
- Password lockout module checks: 9/9 passed.
- OTP replay prevention: passed.
- HTTPS certificate verification: passed.
- Secure cookie verification: passed.

In ten controlled policy-level login scenarios,
mandatory MFA required ten OTP prompts, while adaptive
MFA required three.

This represents a 70% reduction in OTP requirements
for the selected scenarios, not a real-world user study.

### Security and Privacy

Local databases, MFA encryption keys, TLS private keys,
virtual environments, and sensitive configuration files
are excluded from version control.

All security experiments must be performed only in
authorized laboratory environments using synthetic accounts.

### Limitations

GameGuard is an academic prototype, not a production-ready
authentication service. Risk weights are manually selected.
Large-scale attacks, concurrent password attempts,
distributed attacks, and real-world account takeover rates
have not been fully evaluated.

TOTP is not phishing-resistant. Passkeys and WebAuthn are
potential future improvements.

### Research Objective

To evaluate the security and usability trade-offs between
password-only authentication, mandatory MFA, and risk-based
adaptive MFA.
