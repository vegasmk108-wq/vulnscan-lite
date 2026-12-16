# VulnScan Lite — On-Demand Passive Web Vulnerability Scanner

## Disclaimer
**Only scan websites you own or have explicit authorization to test. This tool performs passive analysis only.**

## Overview
VulnScan Lite is an on-demand passive Dynamic Application Security Testing (DAST) web application built with Python and FastAPI. It inspects publicly exposed HTTP headers, SSL/TLS certificates, and HTML metadata to grade a website's security posture (0–100) and generate downloadable PDF remediation reports without sending intrusive attack payloads.

## Scanning Logic & Detection Methodology
1. **Module 1: HTTP Security Header Analysis (`scanner/headers.py`)**
   - Inspects response headers (case-insensitively) for `Content-Security-Policy`, `X-Frame-Options`, `Strict-Transport-Security`, `X-Content-Type-Options`, and `Referrer-Policy`.
   - **Scoring:** `+10` points for each header present; `-10` points for each missing header, accompanied by an actionable configuration snippet.
2. **Module 2: SSL/TLS Certificate Inspection (`scanner/ssl_check.py`)**
   - Connects via Python's `ssl` and `socket` libraries on port `443` to inspect the peer certificate expiration date (`notAfter`), TLS protocol version, and negotiated cipher suite.
   - **Scoring:** `+20` points for valid certificates expiring in more than 14 days; `-15` points if expiring within 14 days; `-25` points if TLS handshake fails.
3. **Module 3: CMS & Server Fingerprinting (`scanner/cms_detect.py`)**
   - Parses HTML with BeautifulSoup to detect `<meta name="generator" ...>` tags (e.g., WordPress/Drupal versions) and inspects the `X-Powered-By` HTTP response header.
   - **Scoring:** `+10` points per hidden indicator; `-10` points for each exposed technology fingerprint.

## Architecture & Asynchronous Polling
- **Scanner Core (`/scanner`):** Modular Python package (`headers.py`, `ssl_check.py`, `cms_detect.py`, `engine.py`).
- **Async Job Queue:** `POST /api/scan` queues background jobs and enforces per-IP rate limiting; frontend polls `GET /api/scan/{job_id}/status` every 2 seconds until completion.
- **PDF Report & History:** Exports formatted PDF summaries via `GET /api/scan/{job_id}/pdf` using `fpdf2` and tracks recent scan scores.
