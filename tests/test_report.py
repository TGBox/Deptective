import csv
import json
from pathlib import Path

from test_scan import _fixture, _repos

from src.cli import main
from src.core import report, scan


def _data(ws: Path) -> dict:
    repos = _repos(ws)
    findings, scanned, packages = scan.normalize(_fixture(ws), repos, ws / "repos")
    rows = []
    for r in repos:
        rid = f"{r['source']}:{r['full_name']}"
        own = [f for f in findings if f.repo == r["full_name"]]
        rows.append(
            {
                "source": r["source"],
                "repo": r["full_name"],
                "web_url": r["web_url"],
                "checked": bool(scanned.get(rid)),
                "packages": len(packages.get(rid, ())),
                "findings": len(own),
                "by_severity": {
                    s: sum(1 for f in own if f.severity == s) for s in scan.SEVERITY_ORDER
                },
            }
        )
    data = {
        "generated_at": "2026-12-11T08:00:00+00:00",
        "mode": "online",
        "repos": rows,
        "findings": [f.to_dict() for f in findings],
        "warnings": [],
    }
    # text with HTML and a formula to check escaping
    data["findings"][0]["summary"] = '=HYPERLINK("x") <script>alert(1)</script>'
    return data


def test_html_report(tmp_path):
    page = report.render_html(_data(tmp_path))
    assert "<script>alert(1)</script>" not in page and "&lt;script&gt;" in page
    assert "https://osv.dev/vulnerability/CVE-2021-23337" in page
    # repo with a critical finding is listed before the one with "high"
    assert page.index("repo-gh-org-web") < page.index("repo-gl-grp-app")
    assert "grp/cpp-legacy" in page.split("Nicht prüfbar")[1]
    assert "org/clean" in page.split("Ohne Funde")[1]
    assert "1 Paket" in page.split("Ohne Funde")[1]


def test_csv_report(tmp_path):
    path = tmp_path / "out.csv"
    report.write_csv(_data(tmp_path), path)
    raw = path.read_bytes()
    assert raw.startswith(b"\xef\xbb\xbf")  # BOM for Excel
    rows = list(csv.reader(path.open(encoding="utf-8-sig"), delimiter=";"))
    assert rows[0][0] == "Quelle" and len(rows) == 4
    texts = [r[12] for r in rows[1:]]
    assert any(t.startswith("'=HYPERLINK") for t in texts)  # formula neutralized
    lodash = next(r for r in rows if r[5] == "lodash")
    assert lodash[7] == "Kritisch" and lodash[8] == "9,1" and lodash[11] == "4.17.21"


def test_cli_report(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "findings.json").write_text(json.dumps(_data(ws)))
    cfg = tmp_path / "d.toml"
    cfg.write_text('[[sources]]\ntype="gitlab"\nname="gl"\nurl="x"\ntoken_env="T"\n')
    assert main(["report", "-c", str(cfg), "-w", str(ws)]) == 0
    files = sorted(p.suffix for p in (ws / "reports").iterdir())
    assert files == [".csv", ".html"]


def test_csv_cell_keeps_scoped_npm_names():
    assert report._cell("@babel/traverse") == "@babel/traverse"
    assert report._cell("@SUM(A1:A2)") == "'@SUM(A1:A2)"
    assert report._cell("=1+1") == "'=1+1"


def test_html_report_has_action_list_and_fix_steps(tmp_path):
    data = _data(tmp_path)
    data["findings"][0]["cwes"] = ["CWE-79"]
    page = report.render_html(data)
    assert "Maßnahmen (2)" in page  # lodash and requests
    assert "So behebst du es" in page and "npm install lodash@4.17.21" in page
    assert "Warum betroffen?" in page and "Cross-Site Scripting" in page


def test_csv_has_recommendation_columns(tmp_path):
    path = tmp_path / "out.csv"
    report.write_csv(_data(tmp_path), path)
    rows = list(csv.reader(path.open(encoding="utf-8-sig"), delimiter=";"))
    assert rows[0][-3:] == ["Empfohlene Version", "Schwachstellentyp", "Behebung"]
    lodash = next(r for r in rows if r[5] == "lodash")
    assert lodash[14] == "4.17.21" and "npm install lodash@4.17.21" in lodash[16]
    requests_rows = [r for r in rows if r[5] == "requests"]
    assert all(r[14] == "2.31.0" for r in requests_rows)  # one target fixes both
