# scanner/security_score.py


def security_score(
    result,
    ssl_result,
    cookie_result,
    robots_result,
    http_methods_result
):
    """
    Calculate a security score between 0 and 100.

    100 = Excellent
    0   = Critical
    """

    score = 100
    issues = []

    # --------------------------------
    # BASIC WEBSITE CHECK
    # --------------------------------

    if result.get("status") != "Reachable":
        score -= 20
        issues.append("Website is not reachable")

    # --------------------------------
    # HTTPS
    # --------------------------------

    https = str(result.get("https", "")).lower()

    if https not in ["true", "yes", "enabled"]:
        score -= 15
        issues.append("HTTPS is not properly enabled")

    # --------------------------------
    # SSL CERTIFICATE
    # --------------------------------

    ssl_status = str(ssl_result.get("ssl", "")).lower()

    if ssl_status != "valid":
        score -= 20
        issues.append("SSL certificate is invalid or unavailable")

    # --------------------------------
    # HSTS
    # --------------------------------

    hsts = str(result.get("hsts", "")).lower()

    if hsts not in ["present", "yes", "enabled", "true"]:
        score -= 10
        issues.append("HSTS header is missing")

    # --------------------------------
    # CONTENT SECURITY POLICY
    # --------------------------------

    csp = str(result.get("csp", "")).lower()

    if csp not in ["present", "yes", "enabled", "true"]:
        score -= 10
        issues.append("Content Security Policy is missing")

    # --------------------------------
    # X-FRAME-OPTIONS
    # --------------------------------

    xframe = str(result.get("xframe", "")).lower()

    if xframe not in ["present", "yes", "enabled", "true"]:
        score -= 5
        issues.append("X-Frame-Options is missing")

    # --------------------------------
    # COOKIE SECURITY
    # --------------------------------

    if isinstance(cookie_result, dict):

        insecure_cookies = cookie_result.get(
            "insecure_cookies",
            cookie_result.get("issues", [])
        )

        if insecure_cookies:

            if isinstance(insecure_cookies, list):
                deduction = min(len(insecure_cookies) * 2, 10)
            else:
                deduction = 5

            score -= deduction
            issues.append("Cookie security issues detected")

    # --------------------------------
    # HTTP METHODS
    # --------------------------------

    if isinstance(http_methods_result, dict):

        dangerous_methods = http_methods_result.get(
            "dangerous_methods",
            []
        )

        if dangerous_methods:

            if isinstance(dangerous_methods, list):
                deduction = min(len(dangerous_methods) * 3, 10)
            else:
                deduction = 5

            score -= deduction
            issues.append("Potentially dangerous HTTP methods detected")

    # --------------------------------
    # ROBOTS.TXT
    # --------------------------------

    if isinstance(robots_result, dict):

        if robots_result.get("status") == "Not Found":
            score -= 2
            issues.append("robots.txt is not available")

    # --------------------------------
    # LIMIT SCORE
    # --------------------------------

    score = max(0, min(score, 100))

    # --------------------------------
    # RISK LEVEL
    # --------------------------------

    if score >= 90:
        risk = "Low"

    elif score >= 70:
        risk = "Medium"

    elif score >= 40:
        risk = "High"

    else:
        risk = "Critical"

    return {
        "score": score,
        "risk": risk,
        "issues": issues
    }