# scanner/engine.py - Master Passive Scanner Orchestrator

from urllib.parse import urlparse
import requests
from scanner.headers import analyze_headers
from scanner.ssl_check import analyze_ssl
from scanner.cms_detect import analyze_cms

def run_full_scan(target_url: str) -> dict:
    if not target_url.startswith(("http://", "https://")):
        target_url = "https://" + target_url

    parsed = urlparse(target_url)
    hostname = parsed.hostname

    response = requests.get(target_url, timeout=10, headers={"User-Agent": "VulnScanLite-PassiveAuditor/1.0"})

    header_res = analyze_headers(dict(response.headers))
    ssl_res = analyze_ssl(hostname)
    cms_res = analyze_cms(response.text, dict(response.headers))

    # Base score of 50 adjusted by module points, clamped between 0 and 100
    raw_score = 50 + header_res["score_delta"] + ssl_res["score_delta"] + cms_res["score_delta"]
    score = max(0, min(100, raw_score))

    if score >= 90:
        grade = "A+"
    elif score >= 80:
        grade = "A"
    elif score >= 70:
        grade = "B+"
    elif score >= 60:
        grade = "B"
    elif score >= 45:
        grade = "C"
    else:
        grade = "D"

    return {
        "url": target_url,
        "hostname": hostname,
        "score": score,
        "grade": grade,
        "passed": header_res["passed"] + ssl_res["passed"] + cms_res["passed"],
        "failed": header_res["failed"] + ssl_res["failed"] + cms_res["failed"]
    }
