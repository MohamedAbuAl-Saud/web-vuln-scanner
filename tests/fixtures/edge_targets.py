import gzip
import time

from flask import Flask, Response, request


def headers_only_app():
    app = Flask(__name__)

    @app.after_request
    def secure(response):
        response.headers["Content-Security-Policy"] = "default-src 'self'"
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=()"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers.pop("Server", None)
        return response

    @app.get("/")
    def index():
        return "<html><body><h1>Status page</h1><a href='/about'>About</a></body></html>"

    @app.get("/about")
    def about():
        return "<html><body><h1>About</h1><p>Nothing to test here.</p></body></html>"

    return app


def broken_app():
    app = Flask(__name__)

    @app.route("/", defaults={"path": ""})
    @app.route("/<path:path>")
    def broken(path):
        return Response("<html><body><h1>Internal error</h1></body></html>", status=500)

    return app


def reflect_app():
    app = Flask(__name__)

    @app.get("/")
    def index():
        values = " ".join(f"{key}={value}" for key, value in request.args.items())
        return f"<html><body><p>You sent: {values}</p></body></html>"

    @app.post("/post")
    def post():
        values = " ".join(f"{key}={value}" for key, value in request.form.items())
        return f"<html><body><p>Posted: {values}</p></body></html>"

    return app


def no_params_app():
    app = Flask(__name__)

    @app.get("/")
    def index():
        return "<html><body><h1>Static</h1><a href='/page'>Page</a></body></html>"

    @app.get("/page")
    def page():
        return "<html><body><h1>Page</h1><p>No forms, no parameters.</p></body></html>"

    return app


def weird_app():
    app = Flask(__name__)

    @app.get("/")
    def index():
        return (
            "<html><body><h1>Weird</h1>"
            "<a href='/big'>big</a> <a href='/malformed'>malformed</a> "
            "<a href='/latin'>latin</a> <a href='/gzip'>gzip</a> "
            "<a href='/loop'>loop</a> <a href='/slow'>slow</a> "
            "<a href='/?q=hello'>param</a>"
            "<form method='post' action='/upload' enctype='multipart/form-data'>"
            "<input type='file' name='doc'><input name='title'>"
            "<button type='submit'>Send</button></form>"
            "<form method='post' action='/empty'></form>"
            "</body></html>"
        )

    @app.get("/big")
    def big():
        filler = "lorem ipsum dolor sit amet " * 90000
        return f"<html><body><p>{filler}</p></body></html>"

    @app.get("/malformed")
    def malformed():
        return "<html><body><div><p>unclosed <a href='/big'>link</p><form method='post' action='/upload'><input name='title'"

    @app.get("/latin")
    def latin():
        body = "<html><body><p>caf\xe9 cr\xe8me</p></body></html>"
        return Response(body.encode("latin-1"), mimetype="text/html; charset=iso-8859-1")

    @app.get("/gzip")
    def gz():
        payload = gzip.compress(b"<html><body><p>compressed page</p></body></html>")
        return Response(payload, mimetype="text/html", headers={"Content-Encoding": "gzip"})

    @app.get("/loop")
    def loop():
        return Response("", status=302, headers={"Location": "/loop"})

    @app.get("/slow")
    def slow():
        time.sleep(2)
        return "<html><body><p>slow</p></body></html>"

    @app.post("/upload")
    def upload():
        return "<html><body><p>uploaded</p></body></html>"

    @app.post("/empty")
    def empty():
        return "<html><body><p>empty</p></body></html>"

    return app
