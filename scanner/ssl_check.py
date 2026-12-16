# scanner/ssl_check.py - Module 2: SSL/TLS Certificate & Cipher Verification

import ssl
import socket
from datetime import datetime, timezone

def analyze_ssl(hostname: str) -> dict:
    passed = []
    failed = []
    score_delta = 0

    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=6) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                cipher_name, tls_version, _ = ssock.cipher()
                expiry_str = cert["notAfter"]
                expiry_date = datetime.strptime(expiry_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days_left = (expiry_date - datetime.now(timezone.utc)).days

                if days_left > 14:
                    score_delta += 20
                    passed.append({
                        "module": "SSL/TLS Inspection",
                        "check": "Valid SSL/TLS Certificate",
                        "detail": f"{tls_version} ({cipher_name}) • Expires in {days_left} days"
                    })
                else:
                    score_delta -= 15
                    failed.append({
                        "module": "SSL/TLS Inspection",
                        "check": f"SSL Certificate Expiring Soon ({days_left} days left)",
                        "fix": "Renew your TLS certificate immediately using Certbot / Let's Encrypt: sudo certbot renew"
                    })
    except Exception as e:
        score_delta -= 25
        failed.append({
            "module": "SSL/TLS Inspection",
            "check": "SSL/TLS Connection Failed or Invalid Certificate",
            "fix": f"Enable HTTPS on port 443 and install a valid SSL certificate. (Error: {str(e)[:80]})"
        })

    return {"score_delta": score_delta, "passed": passed, "failed": failed}
