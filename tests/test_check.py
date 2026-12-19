import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fake_keycloak import FakeKeycloak  # noqa: E402
from keycloak_external_check import cli  # noqa: E402
from keycloak_external_check.probe import page_facts, parse_target  # noqa: E402

WEAK = {"shop": {"registration": True, "reset": True, "idps": ["google"], "users": ["maria"], "clients": {
    "shop-web": {"public": True, "redirects": ["*"], "implicit": True, "password_grant": True, "any_origin": True},
    "shop-mobile": {"public": True, "redirects": ["https://app.example.com/*"], "pkce": True},
    "shop-dev": {"public": True, "redirects": ["https://dev.example.com/cb", "http://localhost:3000/*"], "pkce": True},
    "shop-api": {"public": False}}}}
CAREFUL = {"careful": {"clients": {"portal": {"public": True, "redirects": ["https://portal.example.com/cb"],
                                             "pkce": True}}}}


def run(argv):
    out = tempfile.mkdtemp()
    code = 0
    with contextlib.redirect_stderr(io.StringIO()) as err:
        try:
            cli.main(argv + ["--rate", "0", "-o", out])
        except SystemExit as exc:
            code = exc.code
    report = None
    if os.path.exists(os.path.join(out, "report.json")):
        with open(os.path.join(out, "report.json"), encoding="utf-8") as handle:
            report = json.load(handle)
    return code, report, err.getvalue(), out


def ids(report):
    return {f["id"]: f for f in report["findings"]}


class Parsing(unittest.TestCase):
    def test_addresses_copied_from_the_browser(self):
        self.assertEqual(parse_target("https://sso.example.com"), ("https://sso.example.com", None, None, None, None))
        self.assertEqual(parse_target("sso.example.com/auth")[:2], ("https://sso.example.com", "/auth"))
        origin, base, realm, client, redirect = parse_target(
            "https://sso.example.com/auth/realms/acme/protocol/openid-connect/auth?client_id=web&response_type=code"
            "&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb")
        self.assertEqual((origin, base, realm, client, redirect),
                         ("https://sso.example.com", "/auth", "acme", "web", "https://app.example.com/cb"))
        self.assertEqual(parse_target("https://sso.example.com/realms/acme/account/")[1:3], ("", "acme"))
        self.assertEqual(parse_target("https://sso.example.com/admin/master/console/")[1], "")

    def test_page_facts(self):
        facts = page_facts('<div id="kc-error-message">\n <p class="instruction">Invalid parameter: redirect_uri</p></div>')
        self.assertEqual(facts["error"], "Invalid parameter: redirect_uri")
        self.assertFalse(facts["login_form"])
        themed = page_facts('<form action="https://sso.example.com/realms/a/login-actions/authenticate?session_code=x">'
                            '<input name="email"></form><a href="/realms/a/broker/google/login?x=1">Google</a>')
        self.assertTrue(themed["login_form"])               # a custom theme without the usual field names
        self.assertEqual(themed["identity_providers"], ["google"])


class WeakServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.kc = FakeKeycloak(WEAK, metrics=True)
        cls.code, cls.report, cls.err, cls.out = run([
            cls.kc.url + "/realms/shop/protocol/openid-connect/auth?client_id=shop-mobile&redirect_uri="
            "https://app.example.com/cb", "--client", "shop-web", "--client", "shop-api", "--client", "shop-dev",
            "--client", "ghost", "--known-user", "maria"])

    @classmethod
    def tearDownClass(cls):
        cls.kc.close()

    def test_findings(self):
        found = ids(self.report)
        self.assertEqual(found["KC-01"]["items"], ["realm shop, client shop-web"])
        self.assertEqual(found["KC-02"]["items"], ["realm shop, client shop-web"])
        self.assertIn("KC-03", found)
        self.assertEqual(len(found["KC-04"]["items"]), 2)
        self.assertEqual(found["KC-05"]["items"], ["realm shop"])
        self.assertEqual(found["KC-06"]["items"], ["realm shop, client shop-web"])
        self.assertEqual(found["KC-07"]["items"], ["realm shop, client shop-web"])
        self.assertEqual(found["KC-08"]["items"], ["realm shop, client shop-web"])
        self.assertEqual(found["KC-09"]["severity"], "medium")
        self.assertEqual(found["KC-10"]["items"], ["realm shop, client shop-dev: http://localhost:3000/cb"])
        self.assertEqual(found["KC-15"]["items"], ["realm shop, client admin-cli"])
        self.assertNotIn("KC-11", found)
        self.assertNotIn("KC-12", found)      # plain HTTP on this machine is not reported
        self.assertNotIn("KC-13", found)
        self.assertNotIn("KC-14", found)      # this server gives the same answer for every user
        info = " | ".join(found["INFO-01"]["items"])
        self.assertIn("sign-in through google", info)
        self.assertIn("password reset by email is offered", info)
        self.assertIn("shop-api (needs a secret)", info)
        self.assertNotIn("ghost", info)
        self.assertIn("client 'ghost' not found", self.err)

    def test_the_client_from_the_address_gets_flow_checks(self):
        notes = " ".join(self.report["not_checked"])
        self.assertNotIn("shop-mobile", notes)       # its redirect address came from the pasted address
        self.assertIn("client shop-dev", notes)

    def test_only_harmless_requests_are_sent(self):
        for method, path, body in self.kc.requests:
            if method == "POST":
                self.assertIn("/protocol/openid-connect/token", path)
                self.assertIn("grant_type=password", body)
                self.assertTrue("username=kc-check-" in body or "username=maria" in body, body)
            else:
                self.assertEqual(method, "GET")
        maria = [b for m, _, b in self.kc.requests if "username=maria" in b]
        self.assertEqual(len(maria), 1)               # exactly one failed sign-in for the named user
        self.assertEqual(self.report["requests"], len(self.kc.requests))

    def test_reports(self):
        for name in ("report.html", "report.md", "report.json", "requests.log"):
            self.assertTrue(os.path.getsize(os.path.join(self.out, name)) > 100, name)
        with open(os.path.join(self.out, "report.html"), encoding="utf-8") as handle:
            page = handle.read()
        self.assertIn("KC-01", page)
        self.assertIn("No passwords were guessed", page)


class CarefulServer(unittest.TestCase):
    def test_no_findings_on_a_locked_down_server(self):
        kc = FakeKeycloak(CAREFUL, admin=False, master=False)
        try:
            code, report, err, _ = run([kc.url, "--realm", "careful", "--client", "portal", "--fail-on", "medium"])
        finally:
            kc.close()
        self.assertEqual(code, 0, err)
        self.assertEqual({f["id"] for f in report["findings"]}, {"KC-15", "INFO-01"})

    def test_fail_on(self):
        kc = FakeKeycloak(CAREFUL, admin=False, master=False)
        try:
            code, _, _, _ = run([kc.url, "--realm", "careful", "--fail-on", "low"])
        finally:
            kc.close()
        self.assertEqual(code, 1)                     # the built-in admin-cli default is a low finding


class Variants(unittest.TestCase):
    def test_old_base_path_is_found(self):
        kc = FakeKeycloak(CAREFUL, base="/auth")
        try:
            code, report, err, _ = run([kc.url, "--realm", "careful"])
        finally:
            kc.close()
        self.assertEqual(code, 0, err)
        self.assertTrue(report["target"].endswith("/auth"))
        self.assertIn("KC-03", ids(report))

    def test_hidden_master_realm_and_no_realm_name(self):
        kc = FakeKeycloak(CAREFUL, master=False, admin=False)
        try:
            code, report, err, _ = run([kc.url])
        finally:
            kc.close()
        self.assertEqual(code, 0, err)
        self.assertIn("none found", err)

    def test_realm_behind_a_proxy_that_hides_its_own_address(self):
        kc = FakeKeycloak(WEAK, master=False, admin=False, hide_realm_root=True)
        try:
            code, report, err, _ = run([kc.url + "/realms/shop/protocol/openid-connect/auth?client_id=shop-web"])
        finally:
            kc.close()
        self.assertEqual(code, 0, err)
        self.assertEqual(ids(report)["KC-01"]["items"], ["realm shop, client shop-web"])

    def test_custom_theme_does_not_invent_clients(self):
        kc = FakeKeycloak(WEAK, themed=True)
        try:
            code, report, err, _ = run([kc.url, "--realm", "shop", "--client", "shop-web", "--client", "shop-mobile",
                                        "--client", "ghost", "--guess"])
        finally:
            kc.close()
        info = " | ".join(ids(report)["INFO-01"]["items"])
        self.assertIn("client 'ghost' not found", err)
        self.assertNotIn("ghost", info)
        self.assertNotIn("grafana", info)
        self.assertIn("shop-mobile (public)", info)
        self.assertEqual(ids(report)["KC-01"]["items"], ["realm shop, client shop-web"])
        self.assertEqual(ids(report)["KC-02"]["items"], ["realm shop, client shop-web"])

    def test_sign_in_page_is_read_through_another_client_when_the_account_console_is_off(self):
        realms = json.loads(json.dumps(WEAK))
        realms["shop"]["clients"]["account-console"] = {"public": True, "disabled": True}
        kc = FakeKeycloak(realms)
        try:
            code, report, err, _ = run([kc.url + "/realms/shop/protocol/openid-connect/auth?client_id=shop-mobile"
                                        "&redirect_uri=https://app.example.com/cb"])
            self.assertEqual(ids(report)["KC-05"]["items"], ["realm shop"])
            code, report, err, _ = run([kc.url, "--realm", "shop", "--client", "shop-mobile"])
            self.assertNotIn("KC-05", ids(report))
            self.assertIn("the sign-in page could not be opened", " ".join(report["not_checked"]))
        finally:
            kc.close()

    def test_guessing_finds_common_names(self):
        kc = FakeKeycloak({"internal": {"clients": {"grafana": {"public": True, "redirects": ["*"]}}}})
        try:
            code, report, err, _ = run([kc.url, "--guess"])
        finally:
            kc.close()
        self.assertEqual(ids(report)["KC-01"]["items"], ["realm internal, client grafana"])

    def test_not_keycloak(self):
        kc = FakeKeycloak({}, base="/somewhere-else", master=False)
        try:
            code, report, err, _ = run([kc.url])
        finally:
            kc.close()
        self.assertIn("no Keycloak found", str(code))
        self.assertIsNone(report)

    def test_issuer_headers_and_user_differences(self):
        kc = FakeKeycloak(WEAK, headers=False, issuer_host="http://keycloak.internal:8080", enumerable=True)
        try:
            code, report, err, _ = run([kc.url, "--realm", "shop", "--client", "shop-web", "--known-user", "maria"])
        finally:
            kc.close()
        found = ids(report)
        self.assertIn("keycloak.internal", found["KC-11"]["items"][0])
        self.assertIn("framing protection", found["KC-13"]["items"][0])
        self.assertIn("Account is not fully set up", found["KC-14"]["items"][0])


class RedirectPatterns(unittest.TestCase):
    """KC-01 must catch a wildcard in either scheme; KC-10 only when foreign addresses are refused."""

    def findings_for(self, redirects):
        kc = FakeKeycloak({"shop": {"clients": {"app": {"public": True, "redirects": redirects, "pkce": True}}}},
                          admin=False, master=False)
        try:
            code, report, err, _ = run([kc.url, "--realm", "shop", "--client", "app"])
        finally:
            kc.close()
        self.assertIsNotNone(report, err)
        return ids(report)

    def test_any_plain_http_host_is_kc01(self):
        found = self.findings_for(["http://*"])
        self.assertEqual(found["KC-01"]["severity"], "high")
        self.assertEqual(found["KC-01"]["items"], ["realm shop, client app"])
        self.assertNotIn("KC-10", found)

    def test_localhost_only_is_kc10(self):
        found = self.findings_for(["http://localhost:3000/*"])
        self.assertNotIn("KC-01", found)
        self.assertEqual(found["KC-10"]["items"], ["realm shop, client app: http://localhost:3000/cb"])

    def test_any_https_host_and_star_are_kc01(self):
        for redirects in (["https://*"], ["*"]):
            found = self.findings_for(redirects)
            self.assertEqual(found["KC-01"]["items"], ["realm shop, client app"], redirects)
            self.assertNotIn("KC-10", found, redirects)

    def test_specific_https_address_is_neither(self):
        found = self.findings_for(["https://app.example.com/*"])
        self.assertNotIn("KC-01", found)
        self.assertNotIn("KC-10", found)


@unittest.skipUnless(os.environ.get("KCX_LAB"), "set KCX_LAB=http://127.0.0.1:8085 to run against the Docker lab")
class Lab(unittest.TestCase):
    def test_lab(self):
        code, report, err, _ = run([os.environ["KCX_LAB"] + "/realms/shop/protocol/openid-connect/auth?client_id="
                                    "shop-mobile&redirect_uri=https://app.example.com/cb", "--client", "shop-web",
                                    "--realm", "careful", "--client", "portal", "--known-user", "maria"])
        found = ids(report)
        self.assertEqual(code, 0, err)
        for fid in ("KC-01", "KC-02", "KC-06", "KC-07", "KC-08"):
            self.assertEqual(found[fid]["items"], ["realm shop, client shop-web"], fid)
        self.assertEqual(found["KC-05"]["items"], ["realm shop"])
        self.assertIn("KC-03", found)
        self.assertIn("KC-04", found)
        self.assertNotIn("KC-14", found)
        self.assertNotIn("KC-13", found)


if __name__ == "__main__":
    unittest.main()
