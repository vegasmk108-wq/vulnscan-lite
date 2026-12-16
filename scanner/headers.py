# scanner/headers.py - Module 1: Security Header Inspection

REQUIRED_HEADERS = {
    "Content-Security-Policy": "Add 'Content-Security-Policy: default-src \\'self\\';' to prevent XSS attacks.",
    "X-Frame-Options": "Add 'X-Frame-Options: DENY;' to prevent clickjacking.",
    "Strict-Transport-Security": "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains;' to enforce HTTPS.",
    "X-Content-Type-Options": "Add 'X-Content-Type-Options: nosniff;' to prevent MIME-sniffing.",
    "Referrer-Policy": "Add 'Referrer-Policy: strict-origin-when-cross-origin;' to protect user privacy."
}

def analyze_headers(headers: dict) -> dict:
    score_delta = 0
    passed = []
    failed = []

    # Case-insensitive header lookup
    lower_headers = {k.lower(): v for k, v in headers.items()}

    for header, fix_snippet in REQUIRED_HEADERS.items():
        if header.lower() in lower_headers:
            score_delta += 10
            passed.append({
                "module": "Header Analysis",
                "check": f"{header} Present",
                "detail": lower_headers[header.lower()][:100]
            })
        else:
            score_delta -= 10
            failed.append({
                "module": "Header Analysis",
                "check": f"Missing {header}",
                "fix": fix_snippet
            })

    return {"score_delta": score_delta, "passed": passed, "failed": failed}
