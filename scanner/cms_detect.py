# scanner/cms_detect.py - Module 3: CMS & Server Version Leak Detection

from bs4 import BeautifulSoup

def analyze_cms(html_text: str, headers: dict) -> dict:
    passed = []
    failed = []
    score_delta = 0

    lower_headers = {k.lower(): v for k, v in headers.items()}
    soup = BeautifulSoup(html_text, "html.parser")
    generator_tag = soup.find("meta", attrs={"name": lambda x: x and x.lower() == "generator"})
    powered_by = lower_headers.get("x-powered-by")

    if generator_tag and generator_tag.get("content"):
        score_delta -= 10
        failed.append({
            "module": "CMS Detection",
            "check": f"Exposed CMS Generator Tag ({generator_tag['content']})",
            "fix": "Remove <meta name=\"generator\"> in your theme/CMS settings to hide software versions."
        })
    else:
        score_delta += 10
        passed.append({
            "module": "CMS Detection",
            "check": "No CMS Generator Meta Tag Exposed",
            "detail": "HTML <meta name=\"generator\"> is hidden or absent."
        })

    if powered_by:
        score_delta -= 10
        failed.append({
            "module": "CMS Detection",
            "check": f"Exposed X-Powered-By Header ({powered_by})",
            "fix": "Disable 'X-Powered-By' in your server config (e.g., expose_php = Off or app.disable('x-powered-by'))."
        })
    else:
        score_delta += 10
        passed.append({
            "module": "CMS Detection",
            "check": "No X-Powered-By Header Leaked",
            "detail": "Backend framework technology is not advertised in response headers."
        })

    return {"score_delta": score_delta, "passed": passed, "failed": failed}
