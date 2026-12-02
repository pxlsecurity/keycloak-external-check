"""Markdown, JSON and HTML reports."""

import html
import json

from .checks import SEVERITIES, not_checked

METHOD = ("Method: {n} requests, sent without signing in. All were GET requests except one POST per client to the "
          "token endpoint, made with a user name that does not exist. No passwords were guessed and nothing was changed.")


def summary_counts(findings):
    return {sev: sum(1 for f in findings if f["severity"] == sev) for sev in SEVERITIES}


def to_json(snapshot, findings):
    return json.dumps({"tool": "keycloak-external-check", "version": snapshot["version"], "target": snapshot["origin"]
                       + (snapshot["base"] or ""), "collected": snapshot["collected"], "requests": snapshot["requests"],
                       "summary": summary_counts(findings), "not_checked": not_checked(snapshot),
                       "findings": findings, "facts": {"server": snapshot["server"], "realms": snapshot["realms"]}},
                      indent=2)


def to_markdown(snapshot, findings):
    counts = summary_counts(findings)
    out = ["# Keycloak external review", "", f"- Server: `{snapshot['origin']}{snapshot['base'] or '/'}`",
           f"- Realms reviewed: {', '.join(r['name'] for r in snapshot['realms'])}",
           f"- Collected: {snapshot['collected']}", "- " + METHOD.format(n=snapshot["requests"]), "",
           "## Summary", "", "| Severity | Findings |", "|---|---|"]
    out += [f"| {sev.capitalize()} | {counts[sev]} |" for sev in SEVERITIES] + [""]
    out += ["| ID | Severity | Finding | Affected |", "|---|---|---|---|"]
    out += [f"| {f['id']} | {f['severity'].capitalize()} | {f['title']} | {len(f['items'])} |" for f in findings]
    out += ["", "## Not checked", ""] + [f"- {note}" for note in not_checked(snapshot)] + ["", "## Findings", ""]
    for f in findings:
        out += [f"### {f['id']} {f['title']}", "", f"**Severity:** {f['severity'].capitalize()}", "",
                f"**Why it matters:** {f['why']}", "", f"**What to do:** {f['fix']}", "",
                f"**Affected ({len(f['items'])}):**", ""] + [f"- `{item}`" for item in f["items"]] + [""]
    return "\n".join(out)


_CSS = """
:root{--bg:#fff;--fg:#16181d;--muted:#5d6470;--line:#d9dde3;--card:#f6f7f9;--critical:#b3261e;--high:#d9622b;
--medium:#b98900;--low:#2f6fb3;--info:#6b7280}
@media (prefers-color-scheme:dark){:root{--bg:#14161a;--fg:#e8eaee;--muted:#9aa2ae;--line:#2c313a;--card:#1c1f25;
--critical:#f2675d;--high:#f08a55;--medium:#e0b33a;--low:#6aa7e8;--info:#9aa2ae}}
*{box-sizing:border-box}body{background:var(--bg);color:var(--fg);font:15px/1.55 system-ui,sans-serif;margin:0;
padding:24px 16px}main{max-width:1000px;margin:auto}h1{margin:0 0 6px}h2{margin:32px 0 12px}
.meta{color:var(--muted);margin:0 0 20px}.meta code{color:var(--fg)}
.counts{display:flex;flex-wrap:wrap;gap:10px;margin:0 0 8px}.count{background:var(--card);border:1px solid var(--line);
border-radius:6px;padding:10px 16px;min-width:104px}.count b{display:block;font-size:26px;line-height:1.1}
.count span{color:var(--muted);font-size:13px}
.wrap{overflow-x:auto}table{border-collapse:collapse;width:100%}th,td{border-bottom:1px solid var(--line);
padding:7px 10px;text-align:left;vertical-align:top}th{color:var(--muted);font-weight:600;font-size:13px}
td a{color:inherit}.sev{font-weight:700;white-space:nowrap}
.critical{color:var(--critical)}.high{color:var(--high)}.medium{color:var(--medium)}.low{color:var(--low)}.info{color:var(--info)}
details{border:1px solid var(--line);border-left:5px solid var(--line);border-radius:6px;margin:0 0 10px;background:var(--card)}
details.critical{border-left-color:var(--critical)}details.high{border-left-color:var(--high)}
details.medium{border-left-color:var(--medium)}details.low{border-left-color:var(--low)}details.info{border-left-color:var(--info)}
details{color:var(--fg)}summary{cursor:pointer;padding:10px 14px;font-weight:600}summary small{color:var(--muted);font-weight:400}
.body{padding:0 14px 12px}.body p{margin:6px 0}ul{margin:6px 0;padding-left:20px}
code{font:13px ui-monospace,SFMono-Regular,Menlo,monospace;overflow-wrap:anywhere}.note{color:var(--muted)}
"""


def to_html(snapshot, findings):
    esc = html.escape
    counts = summary_counts(findings)
    out = ["<!doctype html><html lang='en'><head><meta charset='utf-8'>",
           "<meta name='viewport' content='width=device-width,initial-scale=1'>",
           f"<title>Keycloak external review</title><style>{_CSS}</style></head><body><main>",
           "<h1>Keycloak external review</h1>",
           f"<p class='meta'>Server <code>{esc(snapshot['origin'] + (snapshot['base'] or '/'))}</code> &middot; realms: "
           f"{esc(', '.join(r['name'] for r in snapshot['realms']))} &middot; {esc(snapshot['collected'])}</p>",
           "<div class='counts'>"]
    out += [f"<div class='count'><b class='{sev}'>{counts[sev]}</b><span>{sev.capitalize()}</span></div>" for sev in SEVERITIES]
    out.append(f"</div><p class='note'>{esc(METHOD.format(n=snapshot['requests']))}</p>")
    out.append("<h2>Summary</h2><div class='wrap'><table><thead><tr><th>ID</th><th>Severity</th><th>Finding</th>"
               "<th>Affected</th></tr></thead><tbody>")
    for f in findings:
        out.append(f"<tr><td><a href='#{f['id']}'>{f['id']}</a></td><td class='sev {f['severity']}'>"
                   f"{f['severity'].capitalize()}</td><td>{esc(f['title'])}</td><td>{len(f['items'])}</td></tr>")
    out.append("</tbody></table></div><h2>Findings</h2>")
    for f in findings:
        opened = " open" if f["severity"] in ("critical", "high") else ""
        items = "".join(f"<li><code>{esc(i)}</code></li>" for i in f["items"])
        out.append(f"<details id='{f['id']}' class='{f['severity']}'{opened}><summary><span class='sev {f['severity']}'>"
                   f"{f['severity'].capitalize()}</span> &middot; {f['id']} {esc(f['title'])} <small>({len(f['items'])} "
                   f"affected)</small></summary><div class='body'><p><b>Why it matters:</b> {esc(f['why'])}</p>"
                   f"<p><b>What to do:</b> {esc(f['fix'])}</p><ul>{items}</ul></div></details>")
    out.append("<h2>Not checked</h2><ul>" + "".join(f"<li>{esc(n)}</li>" for n in not_checked(snapshot)) + "</ul>")
    out.append("</main></body></html>")
    return "".join(out)
