# Web Security Auditor (CLI)

A lightweight, defensive Python CLI tool built for system administrators and developers to audit HTTP security headers, SSL/TLS certificate expiration, and cookie security flags across single or multiple domains.

## Features
- **HTTP Security Header Analysis:** Checks for `Strict-Transport-Security` (HSTS), `Content-Security-Policy` (CSP), `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, and `Permissions-Policy`.
- **SSL/TLS Expiry Monitor:** Verifies certificate validity and calculates remaining days before expiration.
- **Cookie Flag Inspection:** Flags cookies missing `Secure` or `HttpOnly` attributes.
- **Batch Scanning & Reporting:** Supports bulk auditing from a target list and exports structured **JSON** and **HTML Dashboard** reports.

## Installation

```bash
git clone [https://github.com/Habit777/web-sec-auditor.git](https://github.com/Habit777/web-sec-auditor.git)
cd web-sec-auditor
pip install -r requirements.txt
