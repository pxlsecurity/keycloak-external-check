"""Command line."""

import argparse
import datetime
import json
import os
import sys
from urllib.parse import urlsplit

from . import __version__
from .checks import SEVERITIES, analyze
from .httpc import Client
from .probe import BUILT_IN_CLIENTS, FOREIGN_REDIRECT as FOREIGN, GUESS_CLIENTS, GUESS_REALMS, Probe, parse_target
from .report import summary_counts, to_html, to_json, to_markdown


def say(text=""):
    print(text, file=sys.stderr, flush=True)


def _unique(values):
    seen, out = set(), []
    for value in values:
        if value and value not in seen:
            seen.add(value)
            out.append(value)
    return out


def collect(args):
    origin, base_hint, url_realm, url_client, url_redirect = parse_target(args.url)
    http = Client(rate=args.rate, timeout=args.timeout, proxy=args.proxy, insecure=args.insecure)
    probe = Probe(http, origin)
    redirects = {}
    for pair in args.redirect or []:
        name, _, value = pair.partition("=")
        if not value:
            raise SystemExit(f"error: --redirect needs CLIENT=URL, got '{pair}'")
        redirects[name] = value
    if url_client and url_redirect:
        redirects.setdefault(url_client, url_redirect)

    wanted_realms = _unique([url_realm] + (args.realm or []))
    say(f"keycloak-external-check {__version__}: {origin}, read-only, {args.rate:g} requests per second")
    if not probe.find_base(base_hint, wanted_realms):
        raise SystemExit("error: no Keycloak found at this address. Give the address of the sign-in page, or the "
                         "server address with its path (for example https://sso.example.com/auth).")
    say(f"Keycloak found at {origin}{probe.base or '/'}")

    candidates = list(wanted_realms)
    if args.guess:
        labels = [l for l in (urlsplit(origin).hostname or "").split(".") if len(l) > 2]
        candidates += labels + GUESS_REALMS
    realms = []
    for name in _unique(candidates + ["master"]):
        if probe.realm_exists(name):
            realms.append(name)
        elif name in wanted_realms:
            say(f"  realm '{name}': not found")
    say(f"  realms: {', '.join(realms) if realms else 'none found (name one with --realm)'}")

    server = probe.server_facts()
    snapshot = {"version": __version__, "origin": origin, "base": probe.base, "server": server, "realms": [],
                "collected": datetime.datetime.now().astimezone().isoformat(timespec="seconds"), "user_checks": []}
    if args.management_url:
        snapshot["management_url"] = args.management_url.rstrip("/")
        snapshot["management_extra"] = probe.management_facts(args.management_url)

    user_clients = _unique([url_client] + (args.client or []))
    for name in realms:
        facts = probe.realm_facts(name)
        facts["clients"] = []
        account_url = f"{origin}{probe.base}/realms/{name}/account/"
        if name == "master":
            names = ["security-admin-console", "admin-cli"]
        else:
            names = _unique(user_clients + (GUESS_CLIENTS if args.guess else []) + BUILT_IN_CLIENTS)
        for client in names:
            known = redirects.get(client) or (account_url if client == "account-console" else None)
            found = probe.client_facts(name, client, known_redirect=known, token_only=(client == "admin-cli"))
            if found.get("exists") is False:
                if client in user_clients:
                    say(f"  realm {name}: client '{client}' not found")
                continue
            facts["clients"].append(found)
        if not facts["login_page"].get("login_form"):
            # the built-in account console may be switched off: read the sign-in page through another client
            for found in facts["clients"]:
                usable = FOREIGN if found.get("any_redirect") else redirects.get(found["id"])
                if usable and found.get("exists"):
                    again = probe.login_page(name, found["id"], usable)
                    if again["login_page"].get("login_form"):
                        facts.update(again)
                        break
        if args.known_user and name != "master":
            target = next((c["id"] for c in facts["clients"] if c.get("password_grant")), None)
            if target:
                check = probe.user_difference(name, target, args.known_user)
                check["realm"] = name
                snapshot["user_checks"].append(check)
            else:
                say(f"  realm {name}: --known-user skipped, no client accepts the password grant")
        shown = [c["id"] for c in facts["clients"] if c.get("exists")]
        say(f"  realm {name}: {len(shown)} client(s) checked ({', '.join(shown)})")
        snapshot["realms"].append(facts)
    snapshot["requests"] = http.sent
    snapshot["log"] = probe.log
    return snapshot


def write_reports(snapshot, findings, folder):
    os.makedirs(folder, exist_ok=True)
    for name, text in (("report.md", to_markdown(snapshot, findings)), ("report.json", to_json(snapshot, findings)),
                       ("report.html", to_html(snapshot, findings)), ("requests.log", "\n".join(snapshot["log"]) + "\n")):
        with open(os.path.join(folder, name), "w", encoding="utf-8") as handle:
            handle.write(text)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="keycloak-external-check",
        description="A read-only outside review of a Keycloak server. Use it only on systems you own or are "
                    "authorised in writing to test.")
    parser.add_argument("url", help="server address, or any Keycloak address copied from the browser (the sign-in "
                                    "page works best: realm, client and redirect address are read from it)")
    parser.add_argument("--realm", action="append", help="realm to review; repeatable")
    parser.add_argument("--client", action="append", help="client ID to review; repeatable")
    parser.add_argument("--redirect", action="append", metavar="CLIENT=URL",
                        help="a redirect address the client accepts, needed to check implicit flow and PKCE")
    parser.add_argument("--guess", action="store_true",
                        help=f"also try {len(GUESS_REALMS)} common realm names and {len(GUESS_CLIENTS)} common client IDs")
    parser.add_argument("--known-user", metavar="NAME",
                        help="a user that exists (your own test user): compare the answer with a user that does not "
                             "exist. Causes one failed sign-in for this user")
    parser.add_argument("--management-url", help="also check /metrics and /health here, for example "
                                                 "https://sso.example.com:9000")
    parser.add_argument("--rate", type=float, default=2.0, help="requests per second (default 2; 0 = no limit)")
    parser.add_argument("--timeout", type=float, default=20.0)
    parser.add_argument("--proxy", help="for example http://127.0.0.1:8080")
    parser.add_argument("--insecure", action="store_true", help="do not verify the TLS certificate")
    parser.add_argument("--fail-on", choices=SEVERITIES[:4], help="exit with 1 when a finding of this severity or "
                                                                   "higher exists")
    parser.add_argument("-o", "--out", default="keycloak-check-out", help="output folder")
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)
    try:
        snapshot = collect(args)
    except KeyboardInterrupt:
        say("stopped")
        sys.exit(130)
    findings = analyze(snapshot)
    write_reports(snapshot, findings, args.out)
    counts = summary_counts(findings)
    say(f"{snapshot['requests']} request(s) sent; every one is listed in {os.path.join(args.out, 'requests.log')}")
    say("findings: " + ", ".join(f"{counts[s]} {s}" for s in SEVERITIES))
    for f in findings:
        if f["severity"] != "info":
            say(f"  [{f['severity']}] {f['id']} {f['title']} ({len(f['items'])})")
    say(f"reports: {os.path.join(args.out, 'report.html')} (open in a browser), report.md and report.json next to it")
    if args.fail_on and any(SEVERITIES.index(f["severity"]) <= SEVERITIES.index(args.fail_on) for f in findings):
        sys.exit(1)


if __name__ == "__main__":
    main()
