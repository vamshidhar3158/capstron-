import requests
from urllib.parse import urljoin


def robots_scan(url):

    result = {}

    try:

        robots_url = urljoin(url, "/robots.txt")

        response = requests.get(robots_url, timeout=10)

        if response.status_code == 200:

            result["status"] = "Found"

            lines = []

            for line in response.text.splitlines():

                line = line.strip()

                if line.startswith("Disallow") or line.startswith("Allow"):

                    lines.append(line)

            result["entries"] = lines

            result["count"] = len(lines)

        else:

            result["status"] = "Not Found"

            result["entries"] = []

            result["count"] = 0

    except Exception as e:

        result["status"] = "Error"

        result["error"] = str(e)

        result["entries"] = []

        result["count"] = 0

    return result