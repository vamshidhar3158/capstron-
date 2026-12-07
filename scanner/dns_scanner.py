import socket
from urllib.parse import urlparse

import dns.resolver


def dns_scan(url):

    try:
        parsed = urlparse(url)

        hostname = parsed.hostname

        if not hostname:
            return {
                "status": "Error",
                "error": "Invalid URL"
            }

        result = {
            "status": "Success",
            "hostname": hostname,
            "A": [],
            "AAAA": [],
            "MX": [],
            "NS": [],
            "CNAME": [],
            "TXT": []
        }

        record_types = ["A", "AAAA", "MX", "NS", "CNAME", "TXT"]

        for record_type in record_types:

            try:

                answers = dns.resolver.resolve(
                    hostname,
                    record_type
                )

                for answer in answers:

                    result[record_type].append(
                        str(answer)
                    )

            except (
                dns.resolver.NoAnswer,
                dns.resolver.NXDOMAIN,
                dns.resolver.NoNameservers,
                dns.resolver.LifetimeTimeout
            ):
                pass

        return result

    except Exception as e:

        return {
            "status": "Error",
            "error": str(e)
        }