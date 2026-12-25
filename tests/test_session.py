import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

from jfxploit.core.models import Target
from jfxploit.core.session import get_mesh_uid


class LoginHandler(BaseHTTPRequestHandler):
    result = "OK"
    seen = []

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        LoginHandler.seen.append((self.path, self.headers.get("RequestMethod"), body))
        payload = json.dumps(
            {"Result": LoginHandler.result, "uid": "uid-from-test"}
            if LoginHandler.result == "OK"
            else {"Result": "ERROR"}
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, fmt, *args):
        pass


def _start_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), LoginHandler)
    Thread(target=server.serve_forever, daemon=True).start()
    return server


def test_get_mesh_uid_logs_in_and_returns_uid():
    LoginHandler.result = "OK"
    LoginHandler.seen.clear()
    server = _start_server()
    target = Target(host="127.0.0.1", port=server.server_address[1], username="admin", password="admin")
    try:
        assert get_mesh_uid(target) == "uid-from-test"
        path, method, body = LoginHandler.seen[-1]
        assert path == "/meshApi.cgi?meshApi=1&meshRequest=SET_CGI"
        assert method == "Login"
        assert json.loads(body) == {
            "Admin_Name": "admin",
            "Admin_Password": "admin",
        }
    finally:
        server.shutdown()
        server.server_close()


def test_get_mesh_uid_returns_none_on_error_result():
    LoginHandler.result = "ERROR"
    server = _start_server()
    target = Target(host="127.0.0.1", port=server.server_address[1])
    try:
        assert get_mesh_uid(target) is None
    finally:
        server.shutdown()
        server.server_close()
