# GameGuard

## Risk-Based Authentication System for Online Gaming Account Security

MAC246 — Advanced Network Security Research Project

### Project Overview

GameGuard is a prototype authentication system designed to reduce the risk of online gaming account takeover through secure password authentication, multi-factor authentication, and planned risk-based authentication.

### Implemented Security Features

- Secure user registration and login
- Scrypt password hashing
- SQLite database with parameterized queries
- Time-Based One-Time Password (TOTP) authentication
- Microsoft Authenticator compatibility
- QR code-based MFA enrollment
- Fernet encryption of MFA secrets
- OTP replay prevention
- Temporary MFA lockout
- CSRF protection
- Session management and secure logout

### Technology Stack

- Kali Linux
- Python
- Flask
- SQLite
- PyOTP
- Cryptography
- HTML and CSS
- Git and GitHub

### Project Status

- Password authentication: Implemented
- Mandatory MFA: Implemented
- Risk scoring engine: Pending integration
- Adaptive MFA: Pending integration
- Comparative security evaluation: Pending

### Security and Privacy

Local databases, encryption keys, virtual environments, and sensitive configuration files are excluded from version control.

### Limitations

GameGuard is an academic prototype intended for controlled laboratory testing. It is not designed for production deployment. Further security testing and risk-based authentication integration are required.

### Research Objective

To evaluate the security and usability trade-offs between password-only authentication, mandatory MFA, and risk-based adaptive MFA.
