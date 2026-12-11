"""Turn findings.json into an HTML report and a CSV file (for Excel)."""

from __future__ import annotations

import csv
import html
import re
from datetime import datetime
from pathlib import Path

from src.core import remediation

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
LABEL_DE = {
    "CRITICAL": "Kritisch",
    "HIGH": "Hoch",
    "MEDIUM": "Mittel",
    "LOW": "Niedrig",
    "UNKNOWN": "Unbekannt",
}


def vuln_url(vuln_id: str) -> str:
    return f"https://osv.dev/vulnerability/{vuln_id}"


def _risk_key(row: dict) -> tuple:
    sev = row["by_severity"]
    return tuple(-sev.get(s, 0) for s in SEVERITIES) + (row["repo"].lower(),)


def _sev_rank(f: dict) -> tuple:
    return (SEVERITIES.index(f["severity"]), -(f.get("cvss") or 0), f["package"].lower())


def format_time(iso: str) -> str:
    try:
        return datetime.fromisoformat(iso).astimezone().strftime("%d.%m.%Y %H:%M")
    except (ValueError, TypeError):
        return iso or "?"


# ---------------------------------------------------------------- CSV

_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")
# Scoped npm package names such as "@babel/traverse" start with "@" but cannot form a formula.
_NPM_SCOPED = re.compile(r"^@[a-z0-9][a-z0-9._~-]*/[a-z0-9._~-]+$")


def _cell(value) -> str:
    s = "" if value is None else str(value)
    # protect against CSV/formula injection when opened in Excel
    if not s.startswith(_FORMULA_START) or _NPM_SCOPED.match(s):
        return s
    return "'" + s


def write_csv(data: dict, path: Path) -> None:
    findings = sorted(
        data["findings"], key=lambda f: (f["source"], f["repo"].lower(), *_sev_rank(f))
    )
    web = {(r["source"], r["repo"]): r.get("web_url", "") for r in data["repos"]}
    plan_of = {
        (p.source, p.repo, p.file, p.package, p.version): p
        for p in remediation.build_plans(data["findings"])
    }
    # utf-8-sig + semicolon: opens correctly in German Excel by double click
    with path.open("w", newline="", encoding="utf-8-sig") as fh:
        w = csv.writer(fh, delimiter=";", quoting=csv.QUOTE_MINIMAL)
        w.writerow(
            [
                "Quelle",
                "Repo",
                "Repo-URL",
                "Datei",
                "Ökosystem",
                "Paket",
                "Version",
                "Schweregrad",
                "CVSS",
                "ID",
                "Weitere IDs",
                "Behoben in",
                "Beschreibung",
                "Link",
                "Empfohlene Version",
                "Schwachstellentyp",
                "Behebung",
            ]
        )
        for f in findings:
            plan = plan_of.get((f["source"], f["repo"], f["file"], f["package"], f["version"]))
            w.writerow(
                [
                    _cell(x)
                    for x in [
                        f["source"],
                        f["repo"],
                        web.get((f["source"], f["repo"]), ""),
                        f["file"],
                        f["ecosystem"],
                        f["package"],
                        f["version"],
                        LABEL_DE[f["severity"]],
                        "" if f.get("cvss") is None else str(f["cvss"]).replace(".", ","),
                        f["vuln_id"],
                        ", ".join(i for i in f["ids"] if i != f["vuln_id"]),
                        ", ".join(f["fixed_versions"]),
                        f["summary"],
                        vuln_url(f["vuln_id"]),
                        (plan.target or "kein Fix bekannt") if plan else "",
                        ", ".join(f.get("cwes", [])),
                        " | ".join(s.replace("`", "") for s in plan.steps) if plan else "",
                    ]
                ]
            )


# ---------------------------------------------------------------- HTML

_CSS = """
:root{--crit:#b3261e;--high:#e8710a;--med:#c79100;--low:#3c78d8;--unk:#80868b;--ok:#188038;
--bg:#fff;--fg:#202124;--mut:#5f6368;--line:#e0e0e0;--soft:#f6f7f9}
@media (prefers-color-scheme:dark){:root{--bg:#17181a;--fg:#e8eaed;--mut:#9aa0a6;--line:#33363a;--soft:#202226}}
*{box-sizing:border-box}body{margin:0;font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif;background:var(--bg);color:var(--fg)}
main{max-width:1200px;margin:0 auto;padding:24px}h1{font-size:22px;margin:0 0 4px}h2{font-size:17px;margin:32px 0 10px}
.meta{color:var(--mut);margin-bottom:20px}a{color:inherit}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px}
.tile{border:1px solid var(--line);border-radius:8px;padding:10px 12px;background:var(--soft)}
.tile b{display:block;font-size:22px;font-variant-numeric:tabular-nums}.tile span{color:var(--mut);font-size:12px}
table{width:100%;border-collapse:collapse;font-variant-numeric:tabular-nums}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:12px;color:var(--mut);font-weight:600;position:sticky;top:0;background:var(--bg)}
td.n,th.n{text-align:right}.zero{color:var(--line)}
.sev{display:inline-block;padding:1px 7px;border-radius:10px;font-size:12px;font-weight:600;color:#fff;white-space:nowrap}
.CRITICAL{background:var(--crit)}.HIGH{background:var(--high)}.MEDIUM{background:var(--med)}.LOW{background:var(--low)}.UNKNOWN{background:var(--unk)}
.c-CRITICAL{color:var(--crit);font-weight:600}.c-HIGH{color:var(--high);font-weight:600}
details{border:1px solid var(--line);border-radius:8px;margin:8px 0;background:var(--bg)}
summary{cursor:pointer;padding:8px 12px;display:flex;gap:10px;align-items:center;flex-wrap:wrap}
summary .name{font-weight:600}details table{margin:0 0 6px}
.mut{color:var(--mut)}.file{font-family:ui-monospace,Consolas,monospace;font-size:12px}
.ok{color:var(--ok)}input[type=search]{width:100%;max-width:420px;padding:7px 10px;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--fg)}
.pkg{border-top:1px solid var(--line)}
.pkg>summary{display:grid;grid-template-columns:90px minmax(160px,1.3fr) minmax(150px,1fr) minmax(180px,1.6fr);gap:12px;padding:8px 14px}
.pkg>summary .sev{justify-self:start}details.more{border:none;margin:4px 0}
.pkgbody{padding:2px 18px 14px 28px;overflow-wrap:anywhere}.pkgbody h4{margin:12px 0 4px;font-size:13px}
code{font-family:ui-monospace,Consolas,monospace;font-size:12px;background:var(--soft);border:1px solid var(--line);padding:1px 5px;border-radius:4px}
ol.steps{margin:4px 0;padding-left:20px}ol.steps li{margin:3px 0}
.vuln{border-left:3px solid var(--line);padding:6px 10px;margin:8px 0}.small{font-size:12px}
.cwe{margin:4px 0;font-size:13px}.detail{white-space:pre-wrap;font-size:13px;color:var(--mut)}
details.more>summary{display:block;padding:2px 0;color:var(--mut);font-size:12px}ul.refs{font-size:12px;margin:4px 0}
.warn{color:var(--high)}table.actions td{overflow-wrap:anywhere}
td{overflow-wrap:anywhere}
ul.plain{columns:2;padding-left:18px}@media print{details{break-inside:avoid}details:not([open]) table{display:none}input{display:none}}
"""

_JS = """
const q=document.getElementById('q');q&&q.addEventListener('input',()=>{const t=q.value.toLowerCase();
document.querySelectorAll('details.repo').forEach(d=>{let any=false;d.querySelectorAll('details.pkg').forEach(p=>{
const hit=!t||p.textContent.toLowerCase().includes(t)||d.dataset.repo.includes(t);p.hidden=!hit;any=any||hit});
d.hidden=!any;if(t&&any)d.open=true;});});
function reveal(){const el=document.getElementById(decodeURIComponent(location.hash.slice(1)));
if(!el)return;let n=el;while(n){if(n.tagName==='DETAILS')n.open=true;n=n.parentElement;}el.scrollIntoView();}
window.addEventListener('hashchange',reveal);reveal();
"""


def _e(s) -> str:
    return html.escape("" if s is None else str(s))


def _sev_badge(sev: str) -> str:
    return f'<span class="sev {sev}">{LABEL_DE[sev]}</span>'


def render_html(data: dict) -> str:
    repos = data["repos"]
    findings = data["findings"]
    total = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES}
    checked = [r for r in repos if r["checked"]]
    unchecked = sorted((r for r in repos if not r["checked"]), key=lambda r: r["repo"].lower())
    affected = sorted((r for r in repos if r["findings"]), key=_risk_key)
    clean = sorted((r for r in checked if not r["findings"]), key=lambda r: r["repo"].lower())
    packages = {(f["ecosystem"], f["package"], f["version"]) for f in findings}

    by_repo: dict[tuple, list] = {}
    for f in findings:
        by_repo.setdefault((f["source"], f["repo"]), []).append(f)

    out = [
        f"""<!DOCTYPE html><html lang="de"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Deptective-Bericht {_e(format_time(data.get("generated_at")))}</title><style>{_CSS}</style></head><body><main>
<h1>Deptective – Sicherheitsbericht Dependencies</h1>
<div class="meta">Stand {_e(format_time(data.get("generated_at")))} · Datenquelle: OSV
({"lokale Datenbank" if data.get("mode") == "offline" else "osv.dev, online"}) · {len(repos)} Repos</div>
<div class="tiles">
<div class="tile"><b>{len(affected)}</b><span>Repos mit Funden</span></div>
<div class="tile"><b>{len(findings)}</b><span>Funde gesamt</span></div>"""
    ]
    for s in SEVERITIES[:4]:
        out.append(
            f'<div class="tile"><b class="c-{s}">{total[s]}</b><span>{LABEL_DE[s]}</span></div>'
        )
    checked_pkgs = sum(r.get("packages", 0) for r in repos)
    out.append(f"""<div class="tile"><b>{checked_pkgs}</b><span>geprüfte Pakete</span></div>
<div class="tile"><b>{len(packages)}</b><span>betroffene Paketversionen</span></div>
<div class="tile"><b>{len(unchecked)}</b><span>Repos nicht prüfbar</span></div></div>""")

    # overview table
    out.append("<h2>Repos nach Risiko</h2>")
    if affected:
        out.append(
            "<table><thead><tr><th>Repo</th><th>Quelle</th>"
            + "".join(f'<th class="n">{LABEL_DE[s]}</th>' for s in SEVERITIES)
            + "</tr></thead><tbody>"
        )
        for r in affected:
            cells = "".join(
                f'<td class="n{"" if r["by_severity"].get(s) else " zero"}">{r["by_severity"].get(s, 0)}</td>'
                for s in SEVERITIES
            )
            out.append(
                f'<tr><td><a href="#{_e(_anchor(r))}">{_e(r["repo"])}</a></td>'
                f'<td class="mut">{_e(r["source"])}</td>{cells}</tr>'
            )
        out.append("</tbody></table>")
    else:
        out.append('<p class="ok">Keine bekannten Schwachstellen gefunden.</p>')

    # action list: one row per package version that needs an update
    plans = remediation.build_plans(findings)
    if plans:
        out.append(
            f"<h2>Maßnahmen ({len(plans)})</h2>"
            '<p class="mut">Jede Zeile ist ein Paket, das aktualisiert werden sollte. Die Zielversion '
            "behebt alle bekannten Schwachstellen dieser Version. Details und Befehle stehen "
            "unten beim jeweiligen Repo.</p>"
            '<table class="actions"><thead><tr><th>Schweregrad</th><th>Repo</th><th>Paket</th>'
            '<th>Version</th><th>Ziel</th><th class="n">Lücken</th><th>Datei</th></tr></thead><tbody>'
        )
        for plan in plans:
            out.append(
                f"<tr><td>{_sev_badge(plan.severity)}</td><td>{_e(plan.repo)}</td>"
                f'<td><a href="#{_e(_plan_anchor(plan))}">{_e(plan.package)}</a> '
                f'<span class="mut">{_e(plan.ecosystem)}</span></td>'
                f"<td>{_e(plan.version)}</td><td>{_target_html(plan)}</td>"
                f'<td class="n">{len(plan.findings)}</td><td class="file">{_e(plan.file)}</td></tr>'
            )
        out.append("</tbody></table>")

    # details per repo, grouped by package
    if affected:
        out.append(
            '<h2>Funde im Detail</h2><input type="search" id="q" '
            'placeholder="Filtern nach Repo, Paket, CVE …">'
        )
        by_repo_plans: dict[tuple, list] = {}
        for plan in plans:
            by_repo_plans.setdefault((plan.source, plan.repo), []).append(plan)
        for r in affected:
            out.append(_render_repo(r, by_repo_plans.get((r["source"], r["repo"]), [])))

    out.append(f"<h2>Nicht prüfbar ({len(unchecked)})</h2>")
    if unchecked:
        out.append(
            '<p class="mut">In diesen Repos wurden keine unterstützten Dependency-Dateien gefunden '
            "(z. B. C++ ohne Conan, kopierte Bibliotheken, reine Doku-Repos). "
            'Sie sind deshalb <b>nicht</b> als sicher zu werten.</p><ul class="plain">'
        )
        out += [
            f'<li>{_e(r["repo"])} <span class="mut">{_e(r["source"])}</span></li>'
            for r in unchecked
        ]
        out.append("</ul>")
    else:
        out.append('<p class="mut">Keine.</p>')

    out.append(f"<h2>Ohne Funde ({len(clean)})</h2>")
    if clean:
        out.append('<ul class="plain">')
        out += [
            f'<li class="ok">{_e(r["repo"])} <span class="mut">{_e(r["source"])} · '
            f"{_pkg_count(r)}</span></li>"
            for r in clean
        ]
        out.append("</ul>")

    if data.get("warnings"):
        out.append(f"<h2>Warnungen des Scanners ({len(data['warnings'])})</h2><ul>")
        out += [f'<li class="file">{_e(w)}</li>' for w in data["warnings"][:200]]
        out.append("</ul>")

    out.append(f"<script>{_JS}</script></main></body></html>")
    return "\n".join(out)


def _md(text: str) -> str:
    """Escape text and render `inline code` spans."""
    parts = str(text).split("`")
    return "".join(_e(p) if i % 2 == 0 else f"<code>{_e(p)}</code>" for i, p in enumerate(parts))


def _plan_anchor(plan) -> str:
    raw = f"pkg-{plan.source}-{plan.repo}-{plan.file}-{plan.package}-{plan.version}"
    return "".join(c if c.isalnum() else "-" for c in raw)


def _target_html(plan) -> str:
    if not plan.target:
        return '<span class="warn">kein Fix bekannt</span>'
    extra = ' <span class="warn" title="Major-Update: Breaking Changes möglich">⚠ Major</span>'
    return f"<b>{_e(plan.target)}</b>" + (extra if plan.major_upgrade else "")


def _render_vuln(f: dict) -> str:
    cvss = f' <span class="mut">CVSS {_e(f["cvss"])}</span>' if f.get("cvss") is not None else ""
    others = [i for i in f["ids"] if i != f["vuln_id"]]
    meta = []
    if f.get("fixed_versions"):
        meta.append("behoben in " + _e(", ".join(f["fixed_versions"])))
    if f.get("published"):
        meta.append("veröffentlicht " + _e(f["published"]))
    if others:
        meta.append("auch bekannt als " + _e(", ".join(others)))
    cwe = "".join(
        f'<p class="cwe">{_e(t)}</p>' for t in remediation.explain_cwes(f.get("cwes", []))
    )
    more = ""
    if f.get("details") or f.get("references"):
        refs = "".join(f'<li><a href="{_e(u)}">{_e(u)}</a></li>' for u in f.get("references", []))
        more = (
            '<details class="more"><summary>Technische Details</summary>'
            f'<p class="detail">{_e(f.get("details", ""))}</p>'
            + (f'<ul class="refs">{refs}</ul>' if refs else "")
            + "</details>"
        )
    return (
        f'<div class="vuln">{_sev_badge(f["severity"])}{cvss} '
        f'<a href="{_e(vuln_url(f["vuln_id"]))}">{_e(f["vuln_id"])}</a> '
        f'<b>{_e(f["summary"])}</b><div class="mut small">{" · ".join(meta)}</div>'
        f"{cwe}{more}</div>"
    )


def _render_plan(plan) -> str:
    steps = "".join(f"<li>{_md(s)}</li>" for s in plan.steps)
    warn = ""
    if plan.major_upgrade:
        warn = (
            '<p class="warn">⚠ Die Zielversion ist ein Major-Update. Breaking Changes sind möglich, '
            "bitte Changelog lesen und gründlich testen.</p>"
        )
    if plan.target and plan.unfixed:
        warn += (
            f'<p class="warn">Für {plan.unfixed} der Schwachstellen ist noch kein Fix bekannt, '
            "sie bleiben auch nach dem Update bestehen.</p>"
        )
    n = len(plan.findings)
    vulns = "".join(_render_vuln(f) for f in plan.findings)
    return (
        f'<details class="pkg" id="{_e(_plan_anchor(plan))}">'
        f"<summary>{_sev_badge(plan.severity)}"
        f'<span><b>{_e(plan.package)}</b> <span class="mut">{_e(plan.ecosystem)}</span></span>'
        f"<span>{_e(plan.version)} → {_target_html(plan)}</span>"
        f'<span class="mut">{n} {"Schwachstelle" if n == 1 else "Schwachstellen"} · '
        f'<span class="file">{_e(plan.file)}</span></span></summary>'
        f'<div class="pkgbody"><h4>Warum betroffen?</h4><p>{_md(remediation.why_affected(plan))}</p>'
        f'<h4>So behebst du es</h4><ol class="steps">{steps}</ol>{warn}'
        f"<h4>Schwachstellen</h4>{vulns}</div></details>"
    )


def _render_repo(r: dict, plans: list) -> str:
    worst = plans[0].severity if plans else "UNKNOWN"
    link = f' · <a href="{_e(r["web_url"])}">öffnen</a>' if r.get("web_url") else ""
    n = r["findings"]
    return (
        f'<details class="repo" id="{_e(_anchor(r))}" data-repo="{_e(r["repo"].lower())}"'
        f"{' open' if worst in ('CRITICAL', 'HIGH') else ''}>"
        f'<summary>{_sev_badge(worst)}<span class="name">{_e(r["repo"])}</span>'
        f'<span class="mut">{_e(r["source"])} · {n} {"Fund" if n == 1 else "Funde"} in '
        f"{len(plans)} {'Paket' if len(plans) == 1 else 'Paketen'} · {_pkg_count(r)} geprüft"
        f"{link}</span></summary>" + "".join(_render_plan(p) for p in plans) + "</details>"
    )


def _pkg_count(r: dict) -> str:
    n = r.get("packages", 0)
    return f"{n} Paket" if n == 1 else f"{n} Pakete"


def _anchor(r: dict) -> str:
    return "repo-" + "".join(c if c.isalnum() else "-" for c in f"{r['source']}-{r['repo']}")


def write_reports(data: dict, out_dir: Path) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y-%m-%d_%H%M")
    html_path = out_dir / f"deptective-bericht_{stamp}.html"
    csv_path = out_dir / f"deptective-funde_{stamp}.csv"
    html_path.write_text(render_html(data), encoding="utf-8")
    write_csv(data, csv_path)
    return html_path, csv_path
