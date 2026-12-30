from .models import PassiveInfo
from .payloads import SECURITY_HEADERS


def _cookie_flags(raw_cookie):
    parts = [item.strip() for item in raw_cookie.split(";")]
    name = parts[0].split("=")[0].strip() if parts else ""
    flags = {
        "name": name,
        "secure": any(item.lower() == "secure" for item in parts[1:]),
        "httponly": any(item.lower() == "httponly" for item in parts[1:]),
        "samesite": "",
    }
    for item in parts[1:]:
        if item.lower().startswith("samesite="):
            flags["samesite"] = item.split("=", 1)[1].strip()
    return flags


def collect(response, body):
    info = PassiveInfo()
    headers = response.headers
    info.server = headers.get("Server", "")
    info.powered_by = headers.get("X-Powered-By", "")
    present = []
    missing = []
    for header in SECURITY_HEADERS:
        if header in {key.lower() for key in headers.keys()}:
            present.append(header)
        else:
            missing.append(header)
    info.present_headers = present
    info.missing_headers = missing
    cookies = headers.get("Set-Cookie", "")
    if cookies:
        info.cookies.append(_cookie_flags(cookies))
    technologies = []
    lowered = body.lower()
    checks = [
        ("WordPress", "wp-content"),
        ("Drupal", "drupal"),
        ("Joomla", "joomla"),
        ("jQuery", "jquery"),
        ("Bootstrap", "bootstrap"),
        ("React", "react"),
        ("Angular", "ng-version"),
        ("Next.js", "__next_data__"),
        ("Vue.js", "vue.js"),
        ("PHP", "phpsessid"),
    ]
    for name, marker in checks:
        if marker in lowered:
            technologies.append(name)
    if info.powered_by:
        technologies.append(info.powered_by)
    if info.server:
        technologies.append(info.server.split(" ")[0])
    seen = []
    for item in technologies:
        if item and item not in seen:
            seen.append(item)
    info.technologies = seen
    return info
