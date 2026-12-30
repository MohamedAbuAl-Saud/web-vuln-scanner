import difflib
import re


def send(session, point, value, allow_redirects=True, headers=None, body=None, method=None):
    params = dict(point.params)
    params[point.param] = value
    verb = method or point.method
    if verb == "POST":
        payload = body if body is not None else params
        return session.request("POST", point.url, data=payload, headers=headers, allow_redirects=allow_redirects)
    return session.request("GET", point.url, params=params, headers=headers, allow_redirects=allow_redirects)


def normalize(text):
    return re.sub(r"\s+", " ", text or "").strip()[:20000]


def similarity(first, second):
    left = normalize(first)
    right = normalize(second)
    if not left and not right:
        return 1.0
    return difflib.SequenceMatcher(None, left, right).ratio()


def snippet(body, needle, width=200):
    index = (body or "").find(needle)
    if index < 0:
        return (body or "")[:width].replace("\n", " ").strip()
    start = max(0, index - width // 2)
    return body[start:start + width].replace("\n", " ").strip()


def is_html(response):
    return "html" in (response.headers.get("Content-Type", "") or "").lower()
