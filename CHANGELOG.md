# Changelog

## 1.0.0

First release.

- Reads realm, client and redirect address from a sign-in address pasted from the browser.
- Fifteen checks from outside, without signing in: open redirect addresses, password grant, administrator sign-in and
  console exposure, self-registration, web origins, monitoring endpoints, implicit flow, PKCE, issuer, headers.
- HTML, Markdown and JSON reports, and a log of every request sent.
- A Docker lab with a Keycloak that is misconfigured on purpose.
