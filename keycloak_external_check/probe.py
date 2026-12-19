"""Collects facts about a Keycloak server from outside, without signing in.

Every request is a GET, except one POST per client to the token endpoint. That POST uses a made-up user name, so it
cannot lock or sign in to a real account.
"""

import html
import json
import re
import secrets
from urllib.parse import parse_qs, quote, urlencode, urlsplit

FOREIGN_REDIRECT = "https://kc-check.invalid/cb"      # .invalid never resolves (RFC 2606)
FOREIGN_REDIRECT_HTTP = "http://kc-check.invalid/cb"  # catches "http://*", which accepts any plain-HTTP host
FOREIGN_ORIGIN = "https://kc-check.invalid"
LOCAL_REDIRECTS = ["http://localhost:3000/cb", "http://127.0.0.1/cb"]
PKCE = {"code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "code_challenge_method": "S256"}
BUILT_IN_CLIENTS = ["account", "account-console", "security-admin-console", "admin-cli"]
GUESS_REALMS = ["main", "prod", "production", "app", "apps", "internal", "external", "customers", "customer", "users",
                "employees", "staff", "partners", "dev", "test", "staging", "demo", "default", "company", "corp",
                "sso", "auth", "portal", "api", "web"]
GUESS_CLIENTS = ["web", "webapp", "frontend", "app", "portal", "spa", "mobile", "api", "backend", "admin", "grafana",
                 "gitlab", "jenkins", "kibana", "argocd", "vault", "nextcloud", "minio", "postman", "swagger", "test"]


def parse_target(url):
    """Accepts a server address or any Keycloak address copied from the browser (for example the sign-in page).

    Returns (origin, base path or None when unknown, realm, client, redirect address)."""
    parts = urlsplit(url if "://" in url else "https://" + url)
    origin = f"{parts.scheme}://{parts.netloc}"
    path = parts.path or "/"
    realm = client = redirect = None
    base = None
    match = re.search(r"^(.*?)/realms/([^/]+)", path)
    if match:
        base, realm = match.group(1), match.group(2)
    else:
        match = re.search(r"^(.*?)/admin(/|$)", path)
        if match:
            base = match.group(1)
        elif path.rstrip("/"):
            base = path.rstrip("/")
    query = parse_qs(parts.query)
    if query.get("client_id"):
        client = query["client_id"][0]
    if query.get("redirect_uri"):
        redirect = query["redirect_uri"][0]
    return origin, base, realm, client, redirect


def page_facts(text):
    """What a Keycloak sign-in or error page says."""
    error = None
    match = re.search(r'id="kc-error-message".*?<p[^>]*>(.*?)</p>', text, re.S)
    if match:
        error = html.unescape(re.sub(r"<[^>]+>", "", match.group(1))).strip()
    return {
        "error": error,
        # the form's address is set by Keycloak, not by the theme, so it is the reliable sign of a sign-in page
        "login_form": "login-actions/authenticate" in text or 'id="kc-form-login"' in text,
        "registration": "login-actions/registration" in text,
        "reset": "login-actions/reset-credentials" in text,
        "identity_providers": sorted(set(re.findall(r'id="social-([A-Za-z0-9_.-]+)"', text))
                                     | set(re.findall(r"/broker/([A-Za-z0-9_.-]+)/login", text))),
    }


class Probe:
    def __init__(self, client, origin, say=lambda *_: None):
        self.http = client
        self.origin = origin
        self.base = ""
        self.say = say
        self.log = []

    # -- transport -------------------------------------------------------------------------------------------
    def get(self, path, headers=None):
        resp = self.http.send("GET", self.origin + path, headers=headers)
        self.log.append(f"GET {path} -> {resp.status or resp.error}")
        return resp

    def post(self, path, form, headers=None):
        hdr = {"Content-Type": "application/x-www-form-urlencoded"}
        hdr.update(headers or {})
        resp = self.http.send("POST", self.origin + path, headers=hdr, body=urlencode(form))
        self.log.append(f"POST {path} -> {resp.status or resp.error}")
        return resp

    # -- server ----------------------------------------------------------------------------------------------
    def find_base(self, hint, realms):
        """Keycloak lives at / (current versions) or /auth (versions before 17, and some installations)."""
        candidates = [hint] if hint is not None else ["", "/auth"]
        for base in candidates:
            self.base = base
            for realm in realms + ["master"]:
                if self.realm_exists(realm):
                    return True
        self.base = ""
        if hint is None:
            # master may be hidden: an unknown realm on a Keycloak answers 404 with a JSON error
            for base in candidates:
                resp = self.get(f"{base}/realms/kc-check-none")
                if resp.status == 404 and "Realm does not exist" in resp.text:
                    self.base = base
                    return True
        return False

    def server_facts(self):
        facts = {"base": self.base or "/", "origin": self.origin}
        resp = self.get(f"{self.base}/")
        facts["welcome"] = {"status": resp.status, "location": resp.headers.get("location", ""),
                            "is_welcome": "Welcome to" in resp.text and "Keycloak" in resp.text}
        resp = self.get(f"{self.base}/admin/master/console/")
        console = {"status": resp.status}
        if resp.status == 200:
            match = re.search(r'"resourceVersion"\s*:\s*"([^"]+)"', resp.text)
            console["resource_version"] = match.group(1) if match else None
            console["is_console"] = "keycloak" in resp.text.lower()
        facts["admin_console"] = console
        resp = self.get(f"{self.base}/admin/realms")
        facts["admin_api"] = {"status": resp.status}
        facts["management"] = {}
        for path in ("/metrics", "/health", "/health/ready"):
            resp = self.get(f"{self.base}{path}")
            facts["management"][path] = resp.status
        return facts

    def management_facts(self, url):
        origin = url.rstrip("/")
        out = {}
        for path in ("/metrics", "/health", "/health/ready"):
            resp = self.http.send("GET", origin + path)
            self.log.append(f"GET {origin}{path} -> {resp.status or resp.error}")
            out[path] = resp.status
        return out

    # -- realm -----------------------------------------------------------------------------------------------
    def realm_exists(self, realm):
        resp = self.get(f"{self.base}/realms/{quote(realm)}")
        if resp.status == 200 and '"realm"' in resp.text:
            return True
        # a reverse proxy may hide the realm's own address and still pass the sign-in endpoints
        resp = self.get(f"{self.base}/realms/{quote(realm)}/.well-known/openid-configuration")
        return resp.status == 200 and '"issuer"' in resp.text and "/realms/" in resp.text

    def realm_facts(self, realm):
        root = f"{self.base}/realms/{quote(realm)}"
        facts = {"name": realm}
        resp = self.get(f"{root}/.well-known/openid-configuration")
        config = {}
        if resp.status == 200:
            try:
                config = json.loads(resp.text)
            except ValueError:
                config = {}
        facts["issuer"] = config.get("issuer")
        facts["grant_types"] = config.get("grant_types_supported", [])
        facts["registration_endpoint"] = config.get("registration_endpoint")
        facts["discovery"] = resp.status
        facts.update(self.login_page(realm, "account-console", f"{self.origin}{root}/account/"))
        resp = self.get(f"{root}/protocol/saml/descriptor")
        facts["saml"] = resp.status == 200 and "EntityDescriptor" in resp.text
        return facts

    def login_page(self, realm, client, redirect):
        """Opens the sign-in page through one client and reads what it offers."""
        page = self.get(f"{self.base}/realms/{quote(realm)}/protocol/openid-connect/auth?" + urlencode(
            dict(client_id=client, response_type="code", scope="openid", redirect_uri=redirect, **PKCE)))
        return {"login_page": {"status": page.status, "through": client, **page_facts(page.text)},
                "headers": {name: page.headers.get(name, "") for name in (
                    "strict-transport-security", "x-frame-options", "content-security-policy",
                    "x-content-type-options")}}

    # -- client ----------------------------------------------------------------------------------------------
    def _auth(self, realm, client, redirect, response_type="code", pkce=True):
        params = dict(client_id=client, response_type=response_type, scope="openid", redirect_uri=redirect,
                      nonce="kc-check")
        if pkce:
            params.update(PKCE)
        resp = self.get(f"{self.base}/realms/{quote(realm)}/protocol/openid-connect/auth?" + urlencode(params))
        facts = page_facts(resp.text)
        location = resp.headers.get("location", "")
        fragment_or_query = parse_qs(urlsplit(location).query) or parse_qs(urlsplit(location).fragment)
        redirect_error = (fragment_or_query.get("error_description") or fragment_or_query.get("error") or [None])[0]
        if resp.status == 200 and facts["login_form"]:
            outcome = "login"
        elif resp.status in (301, 302, 303) and location.startswith(redirect.split("?")[0]):
            outcome = "redirect"            # the redirect address was accepted; the flow itself was refused
        elif facts["error"] and "Client not found" in facts["error"]:
            outcome = "no_client"
        elif facts["error"] and "redirect_uri" in facts["error"]:
            outcome = "bad_redirect"
        elif resp.status in (301, 302, 303):
            outcome = "elsewhere"           # sent on to an identity provider or another page
        elif resp.status == 400:
            outcome = "rejected"            # refused, with wording this tool does not know (a custom theme)
        else:
            outcome = "other"
        return {"outcome": outcome, "status": resp.status, "error": facts["error"] or redirect_error,
                "registration": facts["registration"], "reset": facts["reset"]}

    def client_facts(self, realm, client, known_redirect=None, token_only=False):
        facts = {"id": client, "realm": realm, "exists": None}
        # One sign-in attempt for a user that does not exist. The answer is JSON with fixed error codes, so it reads
        # the same whatever theme the sign-in pages use: it tells whether the client exists, whether it needs a
        # secret, and whether the password grant is switched on.
        user = "kc-check-" + secrets.token_hex(6)
        resp = self.post(f"{self.base}/realms/{quote(realm)}/protocol/openid-connect/token",
                         dict(grant_type="password", client_id=client, username=user, password=secrets.token_hex(8)))
        try:
            answer = json.loads(resp.text)
        except ValueError:
            answer = {}
        if not isinstance(answer, dict):
            answer = {}
        description = answer.get("error_description", "")
        facts["token_answer"] = {"status": resp.status, "error": answer.get("error"), "description": description}
        if answer.get("error") == "invalid_client":
            facts["exists"] = False
            return facts
        if answer.get("error") == "invalid_grant":
            facts["exists"], facts["password_grant"], facts["public"] = True, True, True
        elif "direct access grants" in description:
            facts["exists"], facts["password_grant"], facts["public"] = True, False, True
        elif answer.get("error") == "unauthorized_client":
            facts["exists"], facts["password_grant"], facts["public"] = True, None, False    # needs a client secret
        else:
            facts["password_grant"], facts["public"] = None, None      # blocked or unreadable: nothing is claimed
        if not token_only:
            first = self._auth(realm, client, FOREIGN_REDIRECT)
            facts["foreign_redirect"] = first
            if first["outcome"] == "no_client":
                facts["exists"] = False
                return facts
            if facts["exists"] is None and first["outcome"] in ("login", "redirect", "bad_redirect"):
                facts["exists"] = True
            accepted = ("login", "redirect", "elsewhere")
            facts["any_redirect"] = first["outcome"] in accepted
            facts["any_redirect_uri"] = FOREIGN_REDIRECT if facts["any_redirect"] else None
            if not facts["any_redirect"] and facts["exists"]:
                # Keycloak treats a trailing * as a prefix, so "http://*" accepts every plain-HTTP host but not https
                if self._auth(realm, client, FOREIGN_REDIRECT_HTTP)["outcome"] in accepted:
                    facts["any_redirect"], facts["any_redirect_uri"] = True, FOREIGN_REDIRECT_HTTP
            facts["local_redirects"] = []
            if not facts["any_redirect"] and facts["exists"]:
                for local in LOCAL_REDIRECTS:
                    if self._auth(realm, client, local)["outcome"] in accepted:
                        facts["local_redirects"].append(local)
        facts["any_origin"] = False
        if facts["public"]:
            # the same request as a foreign website would send it: Keycloak refuses it ("Invalid origin") unless the
            # client's web origins allow every site. Only meaningful for clients that need no secret.
            again = self.post(f"{self.base}/realms/{quote(realm)}/protocol/openid-connect/token",
                              dict(grant_type="password", client_id=client, username=user,
                                   password=secrets.token_hex(8)), headers={"Origin": FOREIGN_ORIGIN})
            facts["any_origin"] = (again.status != 403
                                   and again.headers.get("access-control-allow-origin", "") == FOREIGN_ORIGIN)
        if token_only:
            return facts
        usable = facts.get("any_redirect_uri") or known_redirect
        facts["flow_checks"] = bool(usable)
        if usable:
            implicit = self._auth(realm, client, usable, response_type="token")
            facts["implicit"] = implicit["outcome"] == "login" or (
                implicit["outcome"] == "redirect" and "Implicit flow is disabled" not in (implicit["error"] or "")
                and "response_type" not in (implicit["error"] or ""))
            no_pkce = self._auth(realm, client, usable, pkce=False)
            if no_pkce["outcome"] == "login":
                facts["pkce_required"] = False
            elif "code_challenge" in (no_pkce["error"] or ""):
                facts["pkce_required"] = True
            else:
                facts["pkce_required"] = None
            if known_redirect and not facts["any_redirect"]:
                facts["known_redirect_ok"] = self._auth(realm, client, known_redirect)["outcome"] != "bad_redirect"
        return facts

    def user_difference(self, realm, client, known_user):
        """Compares the answer for a user that exists with one that does not. One failed sign-in for the known user."""
        answers = []
        for user in (known_user, "kc-check-" + secrets.token_hex(6)):
            resp = self.post(f"{self.base}/realms/{quote(realm)}/protocol/openid-connect/token",
                             dict(grant_type="password", client_id=client, username=user, password=secrets.token_hex(8)))
            try:
                body = json.loads(resp.text)
            except ValueError:
                body = {}
            answers.append((resp.status, body.get("error"), body.get("error_description")))
        return {"client": client, "known": list(answers[0]), "unknown": list(answers[1]),
                "differs": answers[0] != answers[1]}
