from urllib.parse import urljoin, urlsplit, parse_qsl

from bs4 import BeautifulSoup

from .models import CrawlResult, FormInfo
from .payloads import RISKY_FORM_WORDS, TOKEN_NAME_PATTERN

SKIP_EXTENSIONS = {
    ".jpg", ".jpeg", ".png", ".gif", ".webp", ".svg", ".ico", ".css", ".js", ".woff", ".woff2",
    ".ttf", ".eot", ".mp4", ".mp3", ".avi", ".mov", ".pdf", ".zip", ".rar", ".gz", ".exe", ".dmg",
}


def same_host(first, second):
    try:
        return urlsplit(first).hostname == urlsplit(second).hostname
    except ValueError:
        return False


def is_page_url(url):
    path = urlsplit(url).path.lower()
    for extension in SKIP_EXTENSIONS:
        if path.endswith(extension):
            return False
    return True


def detect_token_field(names):
    for name in names:
        lowered = name.lower()
        for pattern in TOKEN_NAME_PATTERN:
            if pattern in lowered:
                return name
    return ""


def is_risky_form(action_url, names):
    haystack = (action_url + " " + " ".join(names)).lower()
    return any(word in haystack for word in RISKY_FORM_WORDS)


def parse_forms(body, page_url):
    forms = []
    soup = BeautifulSoup(body, "html.parser")
    for form in soup.find_all("form"):
        action = form.get("action") or page_url
        action_url = urljoin(page_url, action)
        method = (form.get("method") or "get").upper()
        fields = []
        for element in form.find_all(["input", "textarea", "select"]):
            name = element.get("name")
            if not name:
                continue
            value = element.get("value") or ""
            if element.name == "select":
                chosen = element.find("option", selected=True) or element.find("option")
                value = (chosen.get("value") or chosen.get_text(strip=True)) if chosen else ""
            elif element.name == "textarea":
                value = element.get_text(strip=True)
            fields.append(
                {
                    "name": name,
                    "type": (element.get("type") or element.name or "text").lower(),
                    "value": value,
                }
            )
        names = [item["name"] for item in fields]
        token = detect_token_field(names)
        forms.append(
            FormInfo(
                page_url=page_url,
                action_url=action_url,
                method=method,
                fields=fields,
                token_field=token,
                risky=is_risky_form(action_url, names),
            )
        )
    return forms


def parse_links(body, page_url):
    links = []
    soup = BeautifulSoup(body, "html.parser")
    for anchor in soup.find_all("a"):
        href = anchor.get("href")
        if not href:
            continue
        lowered = href.strip().lower()
        if lowered.startswith(("mailto:", "tel:", "javascript:", "#")):
            continue
        absolute = urljoin(page_url, href.strip())
        absolute = absolute.split("#", 1)[0]
        if absolute.startswith(("http://", "https://")):
            links.append(absolute)
    return links


def query_parameters(url):
    return parse_qsl(urlsplit(url).query, keep_blank_values=True)


def crawl(target, session, max_depth, max_pages):
    result = CrawlResult()
    visited = {target}
    queue = [(target, 0)]
    result.pages.append(target)
    while queue and len(result.pages) <= max_pages:
        url, depth = queue.pop(0)
        response, body, _, error = session.request("GET", url)
        if response is None or error:
            continue
        content_type = response.headers.get("Content-Type", "")
        if "html" not in content_type.lower() and body[:200].strip():
            continue
        for form in parse_forms(body, url):
            result.forms.append(form)
        for link in parse_links(body, url):
            if not same_host(target, link):
                continue
            if link in visited or not is_page_url(link):
                continue
            visited.add(link)
            result.links.append(link)
            if depth + 1 <= max_depth and len(result.pages) < max_pages:
                result.pages.append(link)
                queue.append((link, depth + 1))
    return result
