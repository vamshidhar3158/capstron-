import requests


def http_methods_scan(url):

    methods = {}

    http_methods = [
        "GET",
        "POST",
        "PUT",
        "DELETE",
        "OPTIONS",
        "HEAD",
        "TRACE"
    ]

    for method in http_methods:

        try:

            response = requests.request(method, url, timeout=5)

            if response.status_code < 400:

                methods[method] = "Allowed"

            else:

                methods[method] = "Not Allowed"

        except Exception:

            methods[method] = "Not Allowed"

    return methods