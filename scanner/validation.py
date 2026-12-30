import socket
from urllib.parse import urlsplit, urlunsplit


class TargetError(ValueError):
    pass


def normalize_target(raw):
    value = (raw or "").strip()
    if not value:
        raise TargetError("Enter a target URL, for example https://example.com")
    if "://" not in value:
        value = "http://" + value
    parts = urlsplit(value)
    if parts.scheme not in {"http", "https"}:
        raise TargetError("Only http and https targets are supported")
    if not parts.hostname:
        raise TargetError("The URL has no host name")
    try:
        port = parts.port
    except ValueError:
        raise TargetError("The URL has an invalid port")
    host = parts.hostname
    try:
        socket.getaddrinfo(host, port or (443 if parts.scheme == "https" else 80))
    except socket.gaierror:
        raise TargetError(f"The host {host} could not be resolved")
    netloc = parts.netloc
    path = parts.path or "/"
    return urlunsplit((parts.scheme, netloc, path, parts.query, ""))
