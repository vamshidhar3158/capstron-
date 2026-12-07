import socket
import ssl
from urllib.parse import urlparse
from datetime import datetime


def ssl_scan(url):

    result = {}

    try:

        hostname = urlparse(url).hostname

        context = ssl.create_default_context()

        with socket.create_connection((hostname, 443), timeout=5) as sock:

            with context.wrap_socket(sock, server_hostname=hostname) as ssock:

                cert = ssock.getpeercert()

                result["ssl"] = "Valid"

                result["issuer"] = dict(x[0] for x in cert["issuer"]).get("organizationName", "Unknown")

                result["subject"] = dict(x[0] for x in cert["subject"]).get("commonName", hostname)

                expiry = datetime.strptime(
                    cert["notAfter"],
                    "%b %d %H:%M:%S %Y %Z"
                )

                result["expiry"] = expiry.strftime("%d-%b-%Y")

                days_left = (expiry - datetime.utcnow()).days

                result["days_left"] = days_left

                if days_left > 90:
                    result["grade"] = "Excellent"
                elif days_left > 30:
                    result["grade"] = "Good"
                elif days_left > 0:
                    result["grade"] = "Expires Soon"
                else:
                    result["grade"] = "Expired"

    except Exception as e:

        result["ssl"] = "Invalid"

        result["error"] = str(e)

    return result