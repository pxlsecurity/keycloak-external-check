# keycloak-external-check

[![tests](https://github.com/pxlsecurity/keycloak-external-check/actions/workflows/tests.yml/badge.svg)](https://github.com/pxlsecurity/keycloak-external-check/actions/workflows/tests.yml)

What can an outsider learn about, and do to, your Keycloak? A read-only review that needs no account.

Keycloak is the sign-in service in front of many applications, and most of its weak spots are settings, not bugs:
a client that accepts any redirect address, a password grant left switched on, an administration console open to the
internet, registration open on a realm meant for staff. `keycloak-external-check` finds these from outside in about
half a minute.

- **Paste the sign-in address.** Copy the address of the sign-in page from the browser. Realm, client and redirect
  address are read from it.
- **No account needed, no passwords guessed.** Every request is a `GET`, except one `POST` per client to the token
  endpoint with a user name that does not exist. It cannot sign in to, or lock, a real account.
- **Polite and accountable.** Two requests per second unless you change it, about 50 requests for one realm, and a
  log of every request sent.
- **No dependencies.** Python 3.8 or newer, standard library only.

![The report: severity counts and a summary table of the findings on the lab server](docs/report.png)

> Use it only on systems you own or are authorised in writing to test.

## Quick start

```sh
pip install git+https://github.com/pxlsecurity/keycloak-external-check   # or from a clone: python3 -m keycloak_external_check
keycloak-external-check "https://sso.example.com/realms/acme/protocol/openid-connect/auth?client_id=web&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb&response_type=code"
```

Output on the lab server in this repository:

```
Keycloak found at http://127.0.0.1:8085/
  realms: shop, master
  realm shop: 5 client(s) checked (shop-web, account, account-console, security-admin-console, admin-cli)
  realm master: 2 client(s) checked (security-admin-console, admin-cli)
50 request(s) sent; every one is listed in keycloak-check-out/requests.log
findings: 0 critical, 1 high, 6 medium, 3 low, 1 info
  [high] KC-01 Clients that accept any redirect address (1)
  [medium] KC-02 Password sign-in outside the browser on public clients (1)
  [medium] KC-03 Administrator sign-in reachable from this network (1)
  [medium] KC-04 Administration console and API reachable from this network (2)
  [medium] KC-05 Anyone can create an account (1)
  [medium] KC-08 Clients that allow requests from any website (1)
  [medium] KC-09 Monitoring endpoints reachable (3)
  [low] KC-06 Implicit flow enabled (1)
  [low] KC-07 PKCE not required on public clients (1)
  [low] KC-15 Built-in admin-cli client accepts password sign-in (1)
reports: keycloak-check-out/report.html (open in a browser), report.md and report.json next to it
```

| File | Content |
|---|---|
| `report.html` | One page for people: severity counts, summary, each finding with why it matters, what to do and what is affected, and a list of what was not checked. Works offline, light and dark |
| `report.md` | The same content as Markdown, for pasting into a report or a ticket |
| `report.json` | The same, plus every fact collected, for scripts |
| `requests.log` | Every request that was sent, with the status of the answer |

## Other ways to name the target

```sh
keycloak-external-check https://sso.example.com --realm acme --client web --client mobile
keycloak-external-check https://sso.example.com/auth --realm acme            # Keycloak under /auth (versions before 17)
keycloak-external-check https://sso.example.com --guess                      # you know neither realm nor client
```

Without a realm name the tool checks the server itself and the `master` realm. `--guess` tries 25 common realm names
(and the words in the host name) and 21 common client IDs; that adds about 80 requests.

## What it checks

| ID | Severity | Finding | How it is seen from outside |
|---|---|---|---|
| KC-01 | High | Clients that accept any redirect address | The sign-in page opens for a redirect address on a domain that cannot exist (`kc-check.invalid`) |
| KC-12 | High | Sign-in served without encryption | The server answers over plain HTTP (not reported for this machine's own address) |
| KC-02 | Medium | Password sign-in outside the browser on public clients | The token endpoint answers "invalid user credentials" for a user that does not exist, and not "client not allowed" |
| KC-03 | Medium | Administrator sign-in reachable from this network | The same answer from the `master` realm for the built-in `admin-cli` client |
| KC-04 | Medium | Administration console and API reachable from this network | `/admin/master/console/` and `/admin/realms` answer |
| KC-05 | Medium | Anyone can create an account | The sign-in page offers registration |
| KC-08 | Medium | Clients that allow requests from any website | The token endpoint accepts a request with a foreign `Origin` and allows that origin in its answer |
| KC-09 | Medium | Monitoring endpoints reachable | `/metrics`, `/health` answer on the server address or on `--management-url` |
| KC-14 | Medium | Sign-in answers reveal which users exist | With `--known-user`: the answer for that user differs from the answer for a user that does not exist |
| KC-06 | Low | Implicit flow enabled | A request for a token in the address bar reaches the sign-in page |
| KC-07 | Low | PKCE not required on public clients | A sign-in request without a code challenge reaches the sign-in page |
| KC-10 | Low | Redirect to the user's own computer accepted | `http://localhost:3000/...` or `http://127.0.0.1/...` is accepted as redirect address |
| KC-11 | Low | Issuer address differs from the address used | The discovery document names another host, port or scheme |
| KC-13 | Low | Protective response headers missing on the sign-in page | Keycloak's default headers are absent |
| KC-15 | Low | Built-in `admin-cli` client accepts password sign-in | As KC-02, for the client Keycloak creates in every realm |
| INFO-01 | Info | What is visible from outside | Realms, clients (and whether each needs a secret), identity providers, password reset, SAML, build identifier |

Client IDs can be confirmed from outside because the token endpoint answers `invalid_client` for one that does not
exist.
The built-in clients `account`, `account-console`, `security-admin-console` and `admin-cli` are always checked.

### Implicit flow and PKCE need one accepted redirect address

Keycloak checks the redirect address before anything else. For KC-06 and KC-07 the tool therefore needs one address
the client accepts. It has one when you paste the sign-in address, when the client accepts any address, or when you
pass `--redirect CLIENT=URL`. Otherwise the report lists the client under "Not checked".

## Options

| Option | Meaning |
|---|---|
| `--realm NAME`, `--client ID` | Realm and client to review. Repeatable. |
| `--redirect CLIENT=URL` | A redirect address the client accepts. Repeatable. |
| `--guess` | Also try common realm names and client IDs. |
| `--known-user NAME` | A user that exists, ideally your own test user. The answer is compared with the answer for a user that does not exist. Causes **one failed sign-in** for that user. |
| `--management-url URL` | Also request `/metrics`, `/health` and `/health/ready` here, for example `https://sso.example.com:9000`. |
| `--rate N` | Requests per second. Default 2. `0` removes the limit. |
| `--proxy URL`, `--insecure` | Send through an intercepting proxy; do not verify the TLS certificate. |
| `--fail-on SEVERITY` | Exit with 1 when a finding of this severity or higher exists. For pipelines. |
| `-o FOLDER` | Output folder. Default `keycloak-check-out`. |

## Try it on the lab

The repository contains a Keycloak 26 that is misconfigured on purpose: a `shop` realm with open registration and a
client that accepts any redirect address, and a `careful` realm set up properly, for comparison. It needs Docker and
is reachable only from your machine.

```sh
docker compose -f lab/docker-compose.yml up -d
until curl -sf http://127.0.0.1:8085/realms/shop >/dev/null; do sleep 3; done      # about half a minute
python3 -m keycloak_external_check "http://127.0.0.1:8085/realms/shop/protocol/openid-connect/auth?client_id=shop-web&redirect_uri=https://app.example.com/cb" --management-url http://127.0.0.1:9005
python3 -m keycloak_external_check http://127.0.0.1:8085 --realm careful --client portal
docker compose -f lab/docker-compose.yml down -v
```

## Limits

- Written against Keycloak 26.8 in the lab, and run once on a production installation with a custom sign-in theme
  behind a reverse proxy. Client checks read the token endpoint's error codes and the redirects, which a theme does
  not change. A much older version, or a product built on Keycloak, may still answer differently; a check that
  cannot read the answer reports nothing and does not guess.
- It sees only what an outsider sees. Brute force detection, password policy, second-factor rules, token lifetimes
  and role mappings need an administrator's view and are not checked.
- It does not test dynamic client registration, because the only real test would create a client.
- KC-02 and KC-15 say that the password grant is switched on. Whether passwords can then be guessed depends on brute
  force detection, which cannot be seen from outside.
- KC-14 compares two answers. Keycloak gives the same answer for existing and unknown users by default, so a
  difference usually comes from a disabled, locked or half-configured account.
- A web application firewall or a reverse proxy in front of Keycloak may block some requests. Blocked paths are
  reported as not reachable, which is then the correct outside view.
- Severity is a starting point. A realm for public customers is meant to have registration open.

## Tests

```sh
python3 -m unittest discover -s tests                                         # offline, with a stand-in server
KCX_LAB=http://127.0.0.1:8085 python3 -m unittest discover -s tests           # also against the Docker lab
```

---

Published by [PXLSec](https://pxlsec.com/) (PXLSecurity LTD., Sofia, Bulgaria): independent penetration testing and
offensive security since 2014. Code is licensed under the [MIT licence](LICENSE). Questions: hello@pxlsec.com.
