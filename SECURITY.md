# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.x     | ✅ Yes    |

## Reporting a Vulnerability

**Please do NOT open a public GitHub issue for security vulnerabilities.**

If you discover a security vulnerability in Recon Engine itself (not a vulnerability you found *using* this tool), please report it responsibly.

### How to Report

Send a detailed report to the maintainer via GitHub's private security advisory feature:

**GitHub → Security → Report a Vulnerability**

Or email: `security@[maintainer-domain]`

Include in your report:
- A description of the vulnerability and its potential impact
- Step-by-step instructions to reproduce the issue
- Any proof-of-concept code (if applicable)
- Your GitHub handle (for credit in the advisory)

### What to Expect

- **Acknowledgement** within 48 hours
- **Status update** within 7 days
- **Patch and coordinated disclosure** within 30 days for confirmed vulnerabilities

### Scope

Security issues in scope:
- Remote code execution in the scanner engine itself
- Authentication bypass in the web dashboard
- SQL injection or data exposure in the local database layer
- Secrets accidentally committed to the repository

Out of scope:
- Vulnerabilities in target systems found *by* this tool
- Issues requiring physical access to the host machine
- Social engineering attacks

## Responsible Use Reminder

Recon Engine is a security testing tool. Using it against systems you do not own or have explicit written authorization to test is illegal. The maintainers are not responsible for misuse of this software.
