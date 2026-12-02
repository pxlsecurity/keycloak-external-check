"""A stand-in for Keycloak that answers the probes the way Keycloak 26 does. Standard library only, for offline tests."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

LOGIN = ('<html><title>Sign in to {realm}</title><form id="kc-form-login" action="/realms/{realm}/login-actions/'
         'authenticate"><input name="username"><input name="password" type="password"></form>{extra}</html>')
ERROR = '<html><title>Sign in to {realm}</title><div id="kc-error-message"><p class="instruction">{text}</p></div></html>'
BUILT_IN = {
    "account": {"public": True, "redirects": ["/realms/{realm}/account/*"]},
    "account-console": {"public": True, "redirects": ["/realms/{realm}/account/*"], "pkce": True},
    "security-admin-console": {"public": True, "redirects": ["/admin/{realm}/console/*"], "pkce": True},
    "admin-cli": {"public": True, "password_grant": True, "standard": False},
}


class FakeKeycloak:
    """realms: {name: {"registration": bool, "reset": bool, "idps": [...], "clients": {id: {...}}, "users": [...]}}"""

    def __init__(self, realms, base="", admin=True, master=True, headers=True, issuer_host=None, metrics=False,
                 enumerable=False, hide_realm_root=False, themed=False):
        self.realms = dict(realms)
        if master:
            self.realms.setdefault("master", {"clients": {}})
        self.base, self.admin, self.headers, self.issuer_host = base, admin, headers, issuer_host
        self.metrics, self.enumerable = metrics, enumerable
        self.hide_realm_root = hide_realm_root
        self.themed = themed            # a custom theme: error pages say something else than Keycloak's own
        self.requests = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _send(self, status, body="", ctype="text/html", headers=None):
                data = body.encode()
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                if outer.headers and ctype == "text/html":
                    self.send_header("X-Frame-Options", "SAMEORIGIN")
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.send_header("Content-Security-Policy", "frame-src 'self'; frame-ancestors 'self'")
                for name, value in (headers or {}).items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                outer.requests.append(("GET", self.path, ""))
                outer.handle(self, "GET", "")

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
                outer.requests.append(("POST", self.path, body))
                outer.handle(self, "POST", body)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def _client(self, realm, client_id):
        clients = dict(BUILT_IN)
        clients.update(self.realms[realm].get("clients", {}))
        return clients.get(client_id)

    def _redirect_ok(self, realm, client, uri):
        for pattern in client.get("redirects", []):
            pattern = pattern.replace("{realm}", realm)
            if pattern.startswith("/"):
                pattern = self.url + self.base + pattern
            if pattern == "*" or uri == pattern or (pattern.endswith("*") and uri.startswith(pattern[:-1])):
                return True
        return False

    def handle(self, h, method, body):
        parts = urlsplit(h.path)
        path, query = parts.path, parse_qs(parts.query)
        if not path.startswith(self.base):
            return h._send(404, '{"error":"HTTP 404 Not Found"}', "application/json")
        path = path[len(self.base):] or "/"
        if path == "/":
            return h._send(302, headers={"Location": f"{self.url}{self.base}/admin/"})
        if path in ("/metrics", "/health", "/health/ready"):
            return h._send(200, "up", "text/plain") if self.metrics else h._send(404, "{}", "application/json")
        if path.startswith("/admin"):
            if not self.admin:
                return h._send(403, "Forbidden", "text/plain")
            if path == "/admin/master/console/":
                return h._send(200, '<html><script>{"resourceVersion": "abc12", "masterRealm": "master"}</script>keycloak</html>')
            return h._send(401, '{"error":"HTTP 401 Unauthorized"}', "application/json")
        segments = path.strip("/").split("/")
        if segments[0] != "realms" or len(segments) < 2:
            return h._send(404, '{"error":"HTTP 404 Not Found"}', "application/json")
        realm = segments[1]
        if realm not in self.realms:
            return h._send(404, '{"error":"Realm does not exist"}', "application/json")
        rest = "/".join(segments[2:])
        config = self.realms[realm]
        if rest == "" and self.hide_realm_root:
            return h._send(301, "<html>Moved</html>", headers={"Location": "/"})
        if rest == "":
            return h._send(200, json.dumps({"realm": realm, "public_key": "MIIB"}), "application/json")
        if rest == ".well-known/openid-configuration":
            host = self.issuer_host or self.url
            return h._send(200, json.dumps({"issuer": f"{host}{self.base}/realms/{realm}",
                                            "grant_types_supported": ["authorization_code", "password"]}),
                           "application/json")
        if rest == "protocol/saml/descriptor":
            return h._send(200, "<EntityDescriptor/>", "application/xml")
        if rest == "protocol/openid-connect/auth":
            return self._auth(h, realm, config, query)
        if rest == "protocol/openid-connect/token" and method == "POST":
            return self._token(h, realm, config, parse_qs(body))
        return h._send(404, '{"error":"HTTP 404 Not Found"}', "application/json")

    def _auth(self, h, realm, config, query):
        get = lambda name: (query.get(name) or [""])[0]
        client = self._client(realm, get("client_id"))
        if client is not None and client.get("disabled"):
            return h._send(400, ERROR.format(realm=realm, text="Client disabled."))
        if client is None:
            return h._send(400, ERROR.format(realm=realm, text="This sign-in link is not valid." if self.themed
                                             else "Client not found."))
        uri = get("redirect_uri")
        if not self._redirect_ok(realm, client, uri):
            return h._send(400, ERROR.format(realm=realm, text="This sign-in link is not valid." if self.themed
                                             else "Invalid parameter: redirect_uri"))
        mark = "#" if "token" in get("response_type") else "?"
        if "token" in get("response_type") and not client.get("implicit"):
            return h._send(302, headers={"Location": uri + "#error=unauthorized_client&error_description=Client+is+not"
                                         "+allowed+to+initiate+browser+login+with+given+response_type.+Implicit+flow+"
                                         "is+disabled+for+the+client."})
        if client.get("pkce") and not get("code_challenge_method"):
            return h._send(302, headers={"Location": uri + mark + "error=invalid_request&error_description=Missing+"
                                         "parameter%3A+code_challenge_method"})
        extra = ""
        if config.get("registration"):
            extra += f'<a href="/realms/{realm}/login-actions/registration?client_id=x">Register</a>'
        if config.get("reset"):
            extra += f'<a href="/realms/{realm}/login-actions/reset-credentials?client_id=x">Forgot</a>'
        for idp in config.get("idps", []):
            extra += f'<a id="social-{idp}" href="/realms/{realm}/broker/{idp}/login">{idp}</a>'
        return h._send(200, LOGIN.format(realm=realm, extra=extra))

    def _token(self, h, realm, config, form):
        get = lambda name: (form.get(name) or [""])[0]
        client = self._client(realm, get("client_id"))
        origin = h.headers.get("Origin")
        cors = {"Access-Control-Allow-Origin": origin} if origin else {}
        if client is None or not client.get("public"):
            error = "invalid_client" if client is None else "unauthorized_client"
            return h._send(401, json.dumps({"error": error, "error_description": "Invalid client or Invalid client "
                                            "credentials"}), "application/json", cors)
        if origin and not client.get("any_origin"):
            return h._send(403, '{"error":"Invalid origin"}', "application/json")
        if not client.get("password_grant"):
            return h._send(400, json.dumps({"error": "unauthorized_client", "error_description": "Client not allowed "
                                            "for direct access grants"}), "application/json", cors)
        if self.enumerable and get("username") in config.get("users", []):
            return h._send(400, json.dumps({"error": "invalid_grant", "error_description": "Account is not fully set "
                                            "up"}), "application/json", cors)
        return h._send(400, json.dumps({"error": "invalid_grant", "error_description": "Invalid user "
                                                          "credentials"}), "application/json", cors)
