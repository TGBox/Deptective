from src.core import remediation


def test_version_ordering():
    assert remediation.is_newer("1.10.0", "1.9.9")
    assert remediation.is_newer("2.0.0", "2.0.0rc1")
    assert remediation.is_newer("2.6.0", "2.5.1+cu121")
    assert not remediation.is_newer("1.2.3", "1.2.3")


def test_pick_fix_prefers_same_major():
    fixed = ["10.2.1", "9.0.6", "3.1.3"]
    assert remediation.pick_fix("3.0.4", fixed) == "3.1.3"
    assert remediation.pick_fix("5.1.0", fixed) == "9.0.6"
    assert remediation.pick_fix("11.0.0", fixed) is None
    assert remediation.pick_fix("1.0", []) is None


def _f(**kw):
    base = {
        "source": "gh",
        "repo": "o/r",
        "file": "requirements.txt",
        "ecosystem": "PyPI",
        "package": "pillow",
        "version": "9.5.0",
        "severity": "HIGH",
        "cvss": 7.0,
        "fixed_versions": ["10.0.1"],
        "vuln_id": "CVE-1",
        "ids": ["CVE-1"],
        "summary": "s",
    }
    return {**base, **kw}


def test_build_plans_groups_and_picks_highest_needed_fix():
    plans = remediation.build_plans(
        [
            _f(vuln_id="CVE-1", fixed_versions=["10.0.1"]),
            _f(vuln_id="CVE-2", fixed_versions=["13.0.0"], severity="CRITICAL", cvss=9.8),
            _f(vuln_id="CVE-3", fixed_versions=[]),
            _f(package="nltk", version="3.9.4", fixed_versions=["3.10.3"], severity="LOW"),
        ]
    )
    assert [p.package for p in plans] == ["pillow", "nltk"]
    pillow = plans[0]
    assert pillow.severity == "CRITICAL" and pillow.target == "13.0.0"
    assert pillow.major_upgrade and pillow.unfixed == 1 and len(pillow.findings) == 3
    assert pillow.findings[0]["vuln_id"] == "CVE-2"
    assert "13.0.0" in remediation.why_affected(pillow)


def test_fix_steps_per_ecosystem():
    def joined(*args):
        return " ".join(remediation.fix_steps(*args))

    assert "npm install lodash@4.17.21" in joined(
        "npm", "web/package-lock.json", "lodash", "4.17.21"
    )
    assert "`web`" in joined("npm", "web/package-lock.json", "lodash", "4.17.21")
    assert "yarn up" in joined("npm", "yarn.lock", "lodash", "4.17.21")
    assert "uv lock --upgrade-package torch" in joined("PyPI", "uv.lock", "torch", "2.6.0")
    assert "pillow>=13.0.0" in joined("PyPI", "requirements.txt", "pillow", "13.0.0")
    assert "poetry update" in joined("PyPI", "poetry.lock", "x", "1.0")
    assert "dependencyManagement" in joined("Maven", "pom.xml", "org.x:core", "2.0")
    assert "dotnet add package Foo --version 2.0" in joined("NuGet", "a.csproj", "Foo", "2.0")
    assert "go get golang.org/x/net@v0.23.0" in joined("Go", "go.mod", "golang.org/x/net", "0.23.0")
    assert "Go auf 1.22.3" in joined("Go", "go.mod", "stdlib", "1.22.3")
    assert "cargo update -p serde --precise 1.0.1" in joined(
        "crates.io", "Cargo.lock", "serde", "1.0.1"
    )
    assert "kein Fix" in joined("npm", "package-lock.json", "ip", None)


def test_explain_cwes_only_known():
    out = remediation.explain_cwes(["CWE-79", "CWE-99999"])
    assert len(out) == 1 and out[0].startswith("CWE-79: Cross-Site Scripting")
