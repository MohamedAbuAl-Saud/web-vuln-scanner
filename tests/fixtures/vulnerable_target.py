import html
import secrets
import time

from flask import Flask, Response, request


def create_app(hardened=False):
    app = Flask(__name__)
    app.config["HARDENED"] = hardened

    def page(title, body):
        return f"""<!doctype html>
<html lang="en"><head><title>{title}</title></head>
<body><h1>{title}</h1>{body}</body></html>"""

    @app.after_request
    def security_headers(response):
        if not hardened:
            return response
        response.headers["Content-Security-Policy"] = "default-src 'self'"
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=()"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers.pop("Server", None)
        response.headers.pop("X-Powered-By", None)
        return response

    @app.get("/")
    def index():
        links = [
            "/sqli-error?id=1", "/sqli-safe?id=1", "/xss-reflect?q=hello", "/xss-encoded?q=hello",
            "/xss-stored", "/xss-stored-safe", "/xss-dom", "/xss-dom-safe", "/csrf-unsafe", "/csrf-safe",
            "/redirect?next=/home", "/redirect-safe?next=/home", "/cmdi?host=example.com",
            "/cmdi-safe?host=example.com", "/file?path=readme.txt", "/file-safe?path=readme.txt",
            "/fetch?url=https://example.com", "/fetch-safe?url=https://example.com", "/render?name=guest",
            "/render-safe?name=guest", "/misconfig", "/misconfig-safe",
        ]
        body = "".join(f'<li><a href="{item}">{item}</a></li>' for item in links)
        body += (
            '<form method="post" action="/xml">'
            '<textarea name="xml">&lt;r&gt;hello&lt;/r&gt;</textarea>'
            '<button type="submit">Send XML</button></form>'
        )
        response = Response(page("Acme test target", f"<ul>{body}</ul>"))
        if not hardened:
            response.set_cookie("session", "abc123")
        else:
            response.set_cookie("session", "abc123", secure=True, httponly=True, samesite="Lax")
        return response

    @app.get("/sqli-error")
    def sqli_error():
        value = request.args.get("id", "1")
        if not hardened and ("'" in value or '"' in value):
            return page(
                "Product",
                "<p>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server "
                "version for the right syntax to use near ''' at line 1</p>",
            )
        if hardened:
            return page("Product", f"<p>Product {html.escape(value)}</p>")
        return page("Product", f"<p>Product {value}</p>")

    @app.get("/sqli-safe")
    def sqli_safe():
        value = request.args.get("id", "1")
        return page("Product", f"<p>Product {html.escape(value)}</p>")

    @app.get("/xss-reflect")
    def xss_reflect():
        value = request.args.get("q", "")
        if hardened:
            return page("Search", f"<p>Results for: {html.escape(value)}</p>")
        return page("Search", f"<p>Results for: {value}</p>")

    @app.get("/xss-encoded")
    def xss_encoded():
        value = request.args.get("q", "")
        return page("Search", f"<p>Results for: {html.escape(value)}</p>")

    comments = {"items": []}

    @app.route("/xss-stored", methods=["GET", "POST"])
    def xss_stored():
        if request.method == "POST":
            value = request.form.get("comment", "")
            comments["items"].append(html.escape(value) if hardened else value)
            return page("Comments", "<p>Thanks</p>")
        body = "".join(f"<div class='comment'>{item}</div>" for item in comments["items"])
        return page(
            "Comments",
            body + '<form method="post"><input name="name"><textarea name="comment"></textarea>'
                   '<button type="submit">Post</button></form>',
        )

    safe_comments = {"items": []}

    @app.route("/xss-stored-safe", methods=["GET", "POST"])
    def xss_stored_safe():
        if request.method == "POST":
            safe_comments["items"].append(html.escape(request.form.get("comment", "")))
            return page("Comments", "<p>Thanks</p>")
        body = "".join(f"<div class='comment'>{item}</div>" for item in safe_comments["items"])
        return page(
            "Comments",
            body + '<form method="post"><input name="name"><textarea name="comment"></textarea>'
                   '<button type="submit">Post</button></form>',
        )

    @app.get("/xss-dom")
    def xss_dom():
        sink = "textContent" if hardened else "innerHTML"
        return page("DOM", f"<div id='out'></div><script>document.getElementById('out').{sink} = location.hash;</script>")

    @app.get("/xss-dom-safe")
    def xss_dom_safe():
        return page("DOM", "<div id='out'></div><script>document.getElementById('out').textContent = location.hash;</script>")

    @app.route("/csrf-unsafe", methods=["GET", "POST"])
    def csrf_unsafe():
        if request.method == "POST":
            if hardened and not request.form.get("csrf_token"):
                return page("Rejected", "<p>Invalid token</p>")
            return page("Saved", "<p>Profile saved</p>")
        return page("Profile", '<form method="post"><input name="email" value="a@b.c"><button type="submit">Save</button></form>')

    tokens = set()

    @app.route("/csrf-safe", methods=["GET", "POST"])
    def csrf_safe():
        if request.method == "POST":
            if request.form.get("csrf_token") not in tokens:
                return page("Rejected", "<p>Invalid token</p>")
            return page("Saved", "<p>Profile saved</p>")
        token = secrets.token_hex(16)
        tokens.add(token)
        return page(
            "Profile",
            f'<form method="post"><input type="hidden" name="csrf_token" value="{token}">'
            '<input name="email" value="a@b.c"><button type="submit">Save</button></form>',
        )

    @app.get("/redirect")
    def redirect_open():
        target = request.args.get("next", "/home")
        if not hardened and (target.startswith(("http://", "https://", "//")) or "example.com" in target):
            return Response("", status=302, headers={"Location": target})
        return page("Home", "<p>Home</p>")

    @app.get("/redirect-safe")
    def redirect_safe():
        target = request.args.get("next", "/home")
        if not target.startswith("/") or target.startswith("//"):
            return page("Home", "<p>Home</p>")
        return Response("", status=302, headers={"Location": target})

    @app.get("/cmdi")
    def cmdi():
        value = request.args.get("host", "")
        if hardened:
            return page("Ping", "<pre>ping is disabled in this build</pre>")
        if "echo " in value:
            token = value.split("echo ", 1)[1].split()[0]
            return page("Ping", f"<pre>PING {value}\n{token}\n</pre>")
        if "sleep " in value:
            seconds = value.split("sleep ", 1)[1].split()[0].strip("()&;|`$ ")
            try:
                time.sleep(min(float(seconds or 0), 5))
            except ValueError:
                pass
            return page("Ping", "<pre>done</pre>")
        return page("Ping", f"<pre>PING {html.escape(value)}</pre>")

    @app.get("/cmdi-time")
    def cmdi_time():
        value = request.args.get("host", "")
        if "sleep " in value:
            seconds = value.split("sleep ", 1)[1].split()[0].strip("()&;|`$ ")
            try:
                time.sleep(min(float(seconds or 0), 5))
            except ValueError:
                pass
        return page("Ping", "<pre>done</pre>")

    @app.get("/cmdi-time-safe")
    def cmdi_time_safe():
        return page("Ping", "<pre>done</pre>")

    @app.get("/cmdi-safe")
    def cmdi_safe():
        return page("Ping", "<pre>ping is disabled in this build</pre>")

    @app.get("/file")
    def file_read():
        path = request.args.get("path", "")
        if hardened:
            return page("File", "<pre>readme</pre>")
        decoded = path.replace("%2f", "/").replace("%5c", "\\").replace("....//", "../")
        traversal = any(marker in decoded for marker in ("../", "..\\", "....//", "%2e%2e"))
        if traversal and ("etc/passwd" in decoded or "win.ini" in decoded):
            if "win.ini" in decoded:
                return page("File", "<pre>[extensions]\n</pre>")
            return page("File", "<pre>root:x:0:0:root:/root:/bin/bash\n</pre>")
        return page("File", "<pre>readme</pre>")

    @app.get("/file-safe")
    def file_safe():
        return page("File", "<pre>readme</pre>")

    @app.get("/fetch")
    def fetch():
        url = request.args.get("url", "")
        if hardened:
            return page("Fetch", "<pre>blocked</pre>")
        lowered = url.lower()
        if any(marker in lowered for marker in ("127.0.0.1", "localhost", "169.254.169.254", "metadata.google.internal", "0.0.0.0", "[::1]", "127.1", "2130706433")):
            return page("Fetch", "<pre>ssrf-canary: internal resource</pre>")
        return page("Fetch", "<pre>fetched</pre>")

    @app.get("/fetch-safe")
    def fetch_safe():
        return page("Fetch", "<pre>blocked</pre>")

    @app.post("/xml")
    def xml():
        body = request.get_data(as_text=True)
        if hardened:
            return page("XML", "<pre>doctype rejected</pre>")
        if "file:///etc/passwd" in body:
            return page("XML", "<pre>root:x:0:0:root:/root:/bin/bash\n</pre>")
        if "file:///c:/windows/win.ini" in body:
            return page("XML", "<pre>[extensions]\n</pre>")
        return page("XML", "<pre>ok</pre>")

    @app.post("/xml-safe")
    def xml_safe():
        return page("XML", "<pre>doctype rejected</pre>")

    @app.get("/render")
    def render():
        value = request.args.get("name", "")
        if hardened:
            return page("Hello", f"<p>Hello {html.escape(value)}</p>")
        rendered = value
        for expression, result in (("{{7*7}}", "49"), ("${7*7}", "49"), ("#{7*7}", "49"), ("<%= 7*7 %>", "49"), ("{{7*'7'}}", "7777777"), ("${{7*7}}", "49"), ("*{7*7}", "49"), ("@(7*7)", "49")):
            rendered = rendered.replace(expression, result)
        return page("Hello", f"<p>Hello {rendered}</p>")

    @app.get("/render-safe")
    def render_safe():
        value = request.args.get("name", "")
        return page("Hello", f"<p>Hello {html.escape(value)}</p>")

    @app.get("/misconfig")
    def misconfig():
        response = Response(page("Config", "<p>debug page</p>"))
        response.headers["Server"] = "Werkzeug/3.0.3 Python/3.12"
        response.set_cookie("session", "abc123")
        return response

    @app.get("/misconfig-safe")
    def misconfig_safe():
        response = Response(page("Config", "<p>debug page</p>"))
        response.set_cookie("session", "abc123", secure=True, httponly=True, samesite="Lax")
        return response

    if not hardened:
        @app.get("/.git/HEAD")
        def git_head():
            return Response("ref: refs/heads/main\n", mimetype="text/plain")

        @app.get("/.env")
        def env_file():
            return Response("APP_KEY=base64:abcd\nDB_PASSWORD=hunter2\n", mimetype="text/plain")

    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=5098)
