import requests


def cookie_scan(url):

    cookies_info = []

    try:
        response = requests.get(url, timeout=10)

        cookies = response.cookies

        if not cookies:
            return [{
                "name": "No Cookies Found",
                "secure": "-",
                "httponly": "-",
                "samesite": "-"
            }]

        for cookie in cookies:

            cookies_info.append({

                "name": cookie.name,

                "secure": "Yes" if cookie.secure else "No",

                "httponly": "Yes" if "HttpOnly" in str(cookie._rest) else "No",

                "samesite": cookie._rest.get("SameSite", "Missing")

            })

    except Exception:

        cookies_info.append({

            "name": "Unable to Retrieve Cookies",

            "secure": "-",
            "httponly": "-",
            "samesite": "-"

        })

    return cookies_info