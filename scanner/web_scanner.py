import requests

def scan_website(url):

    result = {}

    try:

        response = requests.get(url, timeout=5)

        result["status"] = "Reachable"

        result["status_code"] = response.status_code

        result["server"] = response.headers.get("Server", "Unknown")

        result["https"] = "Enabled" if url.startswith("https") else "Not Enabled"

        headers = response.headers

        result["csp"] = "Yes" if "Content-Security-Policy" in headers else "No"

        result["xframe"] = "Yes" if "X-Frame-Options" in headers else "No"

        result["hsts"] = "Yes" if "Strict-Transport-Security" in headers else "No"

    except Exception as e:

        result["status"] = "Website Not Reachable"

        result["error"] = str(e)

    return result