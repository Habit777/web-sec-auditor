# Web Security Auditor (CLI) v2.0

A lightweight, defensive Python CLI tool built for system administrators and developers to audit HTTP security headers, SSL/TLS certificate expiration, cookie security flags, and DNS email security records across single or multiple domains.

## Features
- **HTTP Security Header Analysis:** Checks for Strict-Transport-Security (HSTS), Content-Security-Policy (CSP), X-Frame-Options, X-Content-Type-Options, Referrer-Policy, and Permissions-Policy.
- **DNS Email Security Audit:** Verifies SPF (v=spf1) and DMARC (v=DMARC1) TXT records to detect email spoofing vulnerabilities.
- **SSL/TLS Expiry Monitor:** Verifies certificate validity and calculates remaining days before expiration.
- **Cookie Flag Inspection:** Flags cookies missing Secure or HttpOnly attributes.
- **Batch Scanning & Reporting:** Supports bulk auditing from a target list and exports structured JSON and HTML Dashboard reports.

## Installation

    git clone [https://github.com/Habit777/web-sec-auditor.git](https://github.com/Habit777/web-sec-auditor.git)
    cd web-sec-auditor
    pip install -r requirements.txt

## Usage

Audit a single domain with HTML dashboard:

    python auditor.py -u example.com --html

Batch audit from a file:

    python auditor.py -f targets.txt --html

## Disclaimer
This tool is intended strictly for defensive security auditing, compliance checks, and educational purposes on authorized domains.
