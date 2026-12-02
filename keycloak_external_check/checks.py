"""Turns the collected facts into findings. No network access here."""

from urllib.parse import urlsplit

SEVERITIES = ["critical", "high", "medium", "low", "info"]
LOOPBACK = ("127.0.0.1", "localhost", "::1")
BUILT_IN = ("account", "account-console", "security-admin-console", "admin-cli")


def _finding(fid, severity, title, why, fix, items):
    return {"id": fid, "severity": severity, "title": title, "why": why, "fix": fix, "items": items}


def analyze(snapshot):
    out = []
    server = snapshot["server"]
    realms = snapshot["realms"]
    clients = [c for r in realms for c in r["clients"] if c.get("exists") is not False]
    label = lambda c: f"realm {c['realm']}, client {c['id']}"

    host = urlsplit(snapshot["origin"])
    if host.scheme == "http" and host.hostname not in LOOPBACK:
        out.append(_finding("KC-12", "high", "Sign-in served without encryption",
                            "Passwords, sign-in codes and session cookies cross the network in clear text and can be "
                            "read or changed by anyone on the path.",
                            "Serve Keycloak over HTTPS only and set 'Require SSL' to 'all requests' in every realm.",
                            [snapshot["origin"]]))

    items = [label(c) for c in clients if c.get("any_redirect")]
    if items:
        out.append(_finding("KC-01", "high", "Clients that accept any redirect address",
                            "After sign-in Keycloak sends the user, with the sign-in code or token, to the address in "
                            "the link. A client that accepts any address lets an attacker send a victim a genuine "
                            "sign-in link that delivers the result to the attacker's site.",
                            "Set 'Valid redirect URIs' to the exact addresses of the application. Do not use '*'.",
                            items))

    master = next((r for r in realms if r["name"] == "master"), None)
    admin_cli = next((c for c in (master or {}).get("clients", []) if c["id"] == "admin-cli"), None)
    if admin_cli and admin_cli.get("password_grant"):
        out.append(_finding("KC-03", "medium", "Administrator sign-in reachable from this network",
                            "The master realm answers password sign-in requests for the built-in admin-cli client. "
                            "Anyone who can reach this address can try administrator passwords with a script, without "
                            "the sign-in page.",
                            "Do not publish the master realm: restrict /realms/master and /admin to an internal "
                            "network or VPN at the reverse proxy. Turn on brute force detection in the master realm "
                            "and require a second factor for administrators.",
                            ["realm master, client admin-cli: password sign-in requests are processed"]))

    items = []
    console = server.get("admin_console", {})
    if console.get("status") == 200 and console.get("is_console"):
        items.append(f"{server['base'].rstrip('/')}/admin/master/console/ answers with the administration console")
    if server.get("admin_api", {}).get("status") == 401:
        items.append(f"{server['base'].rstrip('/')}/admin/realms answers (401: sign-in required)")
    if items:
        out.append(_finding("KC-04", "medium", "Administration console and API reachable from this network",
                            "The administration interface is one password, or one vulnerability, away from full "
                            "control of every account in every realm.",
                            "Block the /admin path at the reverse proxy for everyone outside the administrators' "
                            "network, or serve administration on a separate host name (hostname-admin).", items))

    items = [f"realm {r['name']}" for r in realms if r.get("login_page", {}).get("registration")]
    if items:
        out.append(_finding("KC-05", "medium", "Anyone can create an account",
                            "Self-registration is open. An outsider becomes a signed-in user of every application "
                            "that trusts this realm, which turns 'requires sign-in' into 'open to all' unless each "
                            "application also checks roles.",
                            "If the realm is for staff or invited customers, switch 'User registration' off. If "
                            "registration is intended, require email verification and check roles in the applications.",
                            items))

    items = [label(c) for c in clients if c.get("password_grant") and c["id"] != "admin-cli"]
    if items:
        out.append(_finding("KC-02", "medium", "Password sign-in outside the browser on public clients",
                            "These clients accept a user name and password sent directly to the token endpoint "
                            "(the password grant). Passwords can be tested with a script, without the sign-in page, "
                            "and browser-based protections and sign-in steps configured for the page do not apply.",
                            "Switch 'Direct access grants' off for every client that does not need it. Turn on brute "
                            "force detection in the realm.", items))

    items = [label(c) for c in clients if c.get("any_origin")]
    if items:
        out.append(_finding("KC-08", "medium", "Clients that allow requests from any website",
                            "The token endpoint tells browsers that any website may read its answers for these "
                            "clients ('Web origins' is '*').",
                            "Set 'Web origins' to the application's own addresses.", items))

    management = dict(server.get("management", {}))
    extra = snapshot.get("management_extra") or {}
    reachable = [f"{server['base'].rstrip('/')}{p}" for p, s in management.items() if s == 200]
    reachable += [f"{snapshot.get('management_url', '')}{p}" for p, s in extra.items() if s == 200]
    if reachable:
        metrics = any(p.endswith("/metrics") for p in reachable)
        out.append(_finding("KC-09", "medium" if metrics else "low", "Monitoring endpoints reachable",
                            "Metrics describe the server in detail: realm and client names, sign-in counts and "
                            "failures, memory and database figures. Health endpoints confirm the product and its state.",
                            "Keep the management port (9000 by default) on an internal network and do not route "
                            "/metrics and /health through the public reverse proxy.", reachable))

    items = [f"realm {i['realm']}, client {i['client']}: known user answered {i['known']}, unknown user {i['unknown']}"
             for i in snapshot.get("user_checks", []) if i["differs"]]
    if items:
        out.append(_finding("KC-14", "medium", "Sign-in answers reveal which users exist",
                            "The answer for an existing user differs from the answer for a user that does not exist, "
                            "so a list of valid user names can be built from outside.",
                            "Return the same answer in both cases. Check for a disabled or locked state that produces "
                            "its own message.", items))

    items = [label(c) for c in clients if c.get("implicit")]
    if items:
        out.append(_finding("KC-06", "low", "Implicit flow enabled",
                            "The implicit flow returns tokens in the browser's address bar, where they reach browser "
                            "history, logs and other scripts. It is removed from current OAuth guidance.",
                            "Switch 'Implicit flow' off and use the standard flow with PKCE.", items))

    items = [label(c) for c in clients if c.get("public") and c.get("pkce_required") is False]
    if items:
        out.append(_finding("KC-07", "low", "PKCE not required on public clients",
                            "Without PKCE, a sign-in code that is intercepted (for example by another application on "
                            "a phone) can be exchanged for tokens.",
                            "Set 'Proof Key for Code Exchange Code Challenge Method' to S256 for the client.", items))

    items = [label(c) for c in clients if c.get("password_grant") and c["id"] == "admin-cli" and c["realm"] != "master"]
    if items:
        out.append(_finding("KC-15", "low", "Built-in admin-cli client accepts password sign-in",
                            "Keycloak creates the admin-cli client in every realm with the password grant switched "
                            "on. It gives a script a way to test the passwords of this realm's users without the "
                            "sign-in page, even when every application client has the grant switched off.",
                            "Switch 'Direct access grants' off for admin-cli in realms where nobody uses the admin "
                            "command line with a password, and turn on brute force detection.", items))

    items = [f"{label(c)}: {', '.join(c['local_redirects'])}" for c in clients if c.get("local_redirects")]
    if items:
        out.append(_finding("KC-10", "low", "Redirect to the user's own computer accepted",
                            "A development setting was left in place: the client sends sign-in results to an address "
                            "on the user's machine, where any local program listening on that port receives them.",
                            "Remove localhost addresses from 'Valid redirect URIs' in production clients.", items))

    items = []
    for r in realms:
        expected = f"{snapshot['origin']}{snapshot['base']}/realms/{r['name']}"
        if r.get("issuer") and r["issuer"] != expected:
            items.append(f"realm {r['name']}: issuer is {r['issuer']}, address used is {expected}")
    if items:
        out.append(_finding("KC-11", "low", "Issuer address differs from the address used",
                            "Keycloak describes itself with another address than the one it is reached at. This "
                            "reveals an internal name or port, or means the host name is taken from the request, "
                            "which can be abused in links sent by email.",
                            "Set the 'hostname' option to the public address and do not let it follow the request.",
                            items))

    items = []
    for r in realms:
        headers = r.get("headers") or {}
        if not r.get("login_page", {}).get("login_form"):
            continue
        missing = []
        if host.scheme == "https" and not headers.get("strict-transport-security"):
            missing.append("Strict-Transport-Security")
        if not headers.get("x-frame-options") and "frame-ancestors" not in headers.get("content-security-policy", ""):
            missing.append("framing protection (X-Frame-Options or frame-ancestors)")
        if not headers.get("x-content-type-options"):
            missing.append("X-Content-Type-Options")
        if missing:
            items.append(f"realm {r['name']}: {', '.join(missing)}")
    if items:
        out.append(_finding("KC-13", "low", "Protective response headers missing on the sign-in page",
                            "Keycloak sends these headers by default. Their absence means the realm's 'Security "
                            "defenses' were changed or a proxy removes them, which allows the sign-in page to be "
                            "framed or downgraded.",
                            "Restore the defaults under Realm settings, Security defenses, and check the proxy.", items))

    items = [f"address: {snapshot['origin']}{snapshot['base'] or '/'}",
             "realms found: " + ", ".join(r["name"] for r in realms)]
    version = console.get("resource_version")
    if version:
        items.append(f"build identifier shown by the administration console: {version}")
    if server.get("welcome", {}).get("is_welcome"):
        items.append("the default welcome page is shown at the server address")
    for r in realms:
        found = [c["id"] + ("" if c.get("public") is None else " (public)" if c["public"] else " (needs a secret)")
                 for c in r["clients"] if c.get("exists")]
        if found:
            items.append(f"realm {r['name']}: clients found: {', '.join(found)}")
        page = r.get("login_page", {})
        if page.get("reset"):
            items.append(f"realm {r['name']}: password reset by email is offered")
        if page.get("identity_providers"):
            items.append(f"realm {r['name']}: sign-in through {', '.join(page['identity_providers'])}")
        if r.get("saml"):
            items.append(f"realm {r['name']}: SAML descriptor is published")
    out.append(_finding("INFO-01", "info", "What is visible from outside",
                        "Not a weakness in itself: this is what any visitor can learn, and the starting point for the "
                        "checks above.", "No action needed.", items))

    out.sort(key=lambda f: (SEVERITIES.index(f["severity"]), f["id"]))
    return out


def not_checked(snapshot):
    notes = []
    for r in snapshot["realms"]:
        for c in r["clients"]:
            if c.get("exists") and c.get("flow_checks") is False and c["id"] not in BUILT_IN:
                notes.append(f"realm {r['name']}, client {c['id']}: implicit flow and PKCE were not checked, because "
                             f"they need one redirect address the client accepts (pass --redirect {c['id']}=URL)")
    for r in snapshot["realms"]:
        if not r.get("login_page", {}).get("login_form") and r["name"] != "master":
            notes.append(f"realm {r['name']}: the sign-in page could not be opened, so self-registration, password "
                         "reset, identity providers and response headers were not checked (paste the address of the "
                         "sign-in page, or pass --redirect CLIENT=URL)")
    notes.append("Brute force detection, password policy and second-factor rules: these cannot be seen without "
                 "signing in or sending repeated failed sign-ins, which this tool does not do")
    if not snapshot.get("user_checks"):
        notes.append("Whether sign-in answers reveal existing users: pass --known-user NAME (one failed sign-in for "
                     "that user)")
    return notes
