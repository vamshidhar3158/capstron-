import requests
from urllib.parse import urlparse, parse_qsl, urlencode, urlunparse

SQL_ERROR_PATTERNS = [
    "sql syntax",
    "mysql",
    "mysql_fetch",
    "mysqli",
    "postgresql",
    "postgres",
    "pg_query",
    "sqlite",
    "sqlite3",
    "ora-",
    "oracle",
    "odbc sql",
    "microsoft sql server",
    "unclosed quotation mark",
    "sqlstate",
    "syntax error",
]


def sql_injection_scan(url):
    """Limited, non-destructive SQL-injection indicator check for URL parameters."""

    result = {
        "status": "Not Tested",
        "risk": "Low",
        "tested_parameters": [],
        "findings": [],
        "message": "",
        "error": None,
    }

    try:
        parsed = urlparse(url)

        if not parsed.scheme or not parsed.netloc:
            result["status"] = "Error"
            result["risk"] = "Unknown"
            result["error"] = "Invalid URL"
            return result

        parameters = parse_qsl(parsed.query, keep_blank_values=True)

        if not parameters:
            result["status"] = "No Parameters"
            result["message"] = (
                "No URL query parameters were found. "
                "SQL injection testing was not performed."
            )
            return result

        parameters = parameters[:10]

        session = requests.Session()
        session.headers.update({
            "User-Agent": "CyberScan-Security-Scanner/1.0"
        })

        for parameter, original_value in parameters:

            result["tested_parameters"].append(parameter)

            # Harmless quote-based probe.
            test_value = original_value + "'"

            modified_parameters = [
                (name, test_value if name == parameter else value)
                for name, value in parameters
            ]

            modified_query = urlencode(modified_parameters, doseq=True)

            test_url = urlunparse((
                parsed.scheme,
                parsed.netloc,
                parsed.path,
                parsed.params,
                modified_query,
                parsed.fragment,
            ))

            try:
                response = session.get(
                    test_url,
                    timeout=8,
                    allow_redirects=True,
                )

                response_text = response.text.lower()

                detected_patterns = [
                    pattern
                    for pattern in SQL_ERROR_PATTERNS
                    if pattern in response_text
                ]

                if detected_patterns:
                    result["status"] = "Potential SQL Injection"
                    result["risk"] = "High"
                    result["findings"].append({
                        "parameter": parameter,
                        "indicators": detected_patterns,
                    })

            except requests.RequestException:
                continue

        if result["findings"]:
            result["message"] = (
                "Potential SQL injection indicators were detected. "
                "Manual verification is required."
            )
        else:
            result["status"] = "No Obvious Indicators"
            result["risk"] = "Low"
            result["message"] = (
                "No obvious SQL injection error indicators "
                "were detected."
            )

        return result

    except Exception as e:
        result["status"] = "Error"
        result["risk"] = "Unknown"
        result["error"] = str(e)
        return result