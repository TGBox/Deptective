"""Explain findings and derive per-package fix instructions.

Groups findings by repo, file and package version, picks the smallest version that fixes all
known vulnerabilities and renders package-manager specific steps (German, user facing).
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from pathlib import PurePosixPath

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]

# Short German explanations for the most common weakness types (CWE).
CWE_EXPLANATIONS = {
    "CWE-20": "Eingaben werden nicht ausreichend geprüft. Manipulierte Daten können unerwartetes "
    "Verhalten auslösen.",
    "CWE-22": "Path Traversal: Über manipulierte Pfade (z. B. ../) kann auf Dateien außerhalb des "
    "vorgesehenen Ordners zugegriffen werden.",
    "CWE-74": "Injection: Eingaben werden ungefiltert in Befehle oder Abfragen eingebaut.",
    "CWE-77": "Command Injection: Angreifer können zusätzliche Systembefehle einschleusen.",
    "CWE-78": "OS Command Injection: Angreifer können Betriebssystem-Befehle ausführen.",
    "CWE-79": "Cross-Site Scripting (XSS): Fremder JavaScript-Code kann im Browser von Nutzern "
    "ausgeführt werden.",
    "CWE-89": "SQL Injection: Angreifer können Datenbankabfragen verändern und Daten lesen oder "
    "manipulieren.",
    "CWE-94": "Code Injection: Angreifer können eigenen Programmcode ausführen lassen.",
    "CWE-119": "Speicherfehler (Buffer Overflow): kann zum Absturz oder zur Ausführung von "
    "Schadcode führen.",
    "CWE-120": "Buffer Overflow: Daten werden über Puffergrenzen geschrieben, Absturz oder "
    "Schadcode möglich.",
    "CWE-122": "Heap Buffer Overflow: kann zum Absturz oder zur Ausführung von Schadcode führen.",
    "CWE-125": "Lesen außerhalb von Speichergrenzen: kann vertrauliche Daten preisgeben oder "
    "abstürzen.",
    "CWE-200": "Informationsleck: Vertrauliche Daten können an Unbefugte gelangen.",
    "CWE-287": "Fehlerhafte Authentifizierung: Anmeldeprüfungen lassen sich umgehen.",
    "CWE-295": "Zertifikate werden nicht korrekt geprüft: Verbindungen können abgehört oder "
    "manipuliert werden (Man-in-the-Middle).",
    "CWE-347": "Signaturen werden nicht korrekt geprüft: manipulierte Daten werden als echt "
    "akzeptiert.",
    "CWE-352": "Cross-Site Request Forgery (CSRF): Fremde Seiten können Aktionen im Namen "
    "angemeldeter Nutzer auslösen.",
    "CWE-400": "Unkontrollierter Ressourcenverbrauch: Angreifer können den Dienst lahmlegen "
    "(Denial of Service).",
    "CWE-416": "Use-after-free: Speicher wird nach Freigabe weiterverwendet, Absturz oder "
    "Schadcode möglich.",
    "CWE-434": "Unbeschränkter Datei-Upload: gefährliche Dateien können hochgeladen und "
    "ausgeführt werden.",
    "CWE-502": "Unsichere Deserialisierung: Beim Einlesen manipulierter Daten kann Schadcode "
    "ausgeführt werden.",
    "CWE-601": "Open Redirect: Nutzer können auf bösartige Seiten umgeleitet werden.",
    "CWE-611": "XML External Entities (XXE): über XML können Dateien gelesen oder Anfragen "
    "ausgelöst werden.",
    "CWE-770": "Ressourcen ohne Begrenzung: kann zu Überlastung und Ausfall führen (Denial of "
    "Service).",
    "CWE-787": "Schreiben außerhalb von Speichergrenzen: Absturz oder Ausführung von Schadcode "
    "möglich.",
    "CWE-918": "Server-Side Request Forgery (SSRF): Der Server kann zu Anfragen an interne "
    "Systeme gebracht werden.",
    "CWE-1321": "Prototype Pollution: Manipulierte Objekte verändern das Verhalten der gesamten "
    "JavaScript-Anwendung.",
    "CWE-1333": "ReDoS: Ein ungünstiger regulärer Ausdruck kann mit präparierten Eingaben die CPU "
    "blockieren (Denial of Service).",
}


# ---------------------------------------------------------------- versions


def _version_key(version: str) -> tuple:
    """Lenient sort key: numeric parts compare numerically, pre-releases sort before releases."""
    v = version.strip().lstrip("vV").split("+", 1)[0]
    parts = re.findall(r"\d+|[A-Za-z]+", v)
    key: list[tuple[int, int | str]] = []
    for part in parts:
        if part.isdigit():
            key.append((2, int(part)))
        else:
            key.append((0, part.lower()))  # alpha/beta/rc < release
    key.append((1, 0))  # a release is greater than its pre-releases
    return tuple(key)


def is_newer(a: str, b: str) -> bool:
    return _version_key(a) > _version_key(b)


def _major(version: str) -> str:
    m = re.match(r"\D*(\d+)", version)
    return m.group(1) if m else ""


def pick_fix(current: str, fixed_versions: list[str]) -> str | None:
    """Smallest fixed version above ``current``; prefers one within the same major version."""
    candidates = sorted((f for f in fixed_versions if is_newer(f, current)), key=_version_key)
    if not candidates:
        return None
    same_major = [c for c in candidates if _major(c) == _major(current)]
    return (same_major or candidates)[0]


# ---------------------------------------------------------------- instructions


def fix_steps(ecosystem: str, file: str, package: str, target: str | None) -> list[str]:
    """German, copy-ready steps to raise ``package`` to ``target`` for the given manifest."""
    name = PurePosixPath(file).name.lower()
    eco = ecosystem.split(":")[0]
    folder = str(PurePosixPath(file).parent)
    where = [f"Im Ordner `{folder}` ausführen:"] if folder not in ("", ".") else []

    if target is None:
        return [
            "Für diese Version ist noch kein Fix veröffentlicht.",
            (
                "Optionen: auf eine nicht betroffene Alternative umsteigen, die betroffene Funktion "
                "nicht nutzen oder das Risiko bewerten und dokumentieren."
            ),
            "Den Link zur Schwachstelle regelmäßig prüfen, ob ein Fix erscheint.",
        ]

    if eco == "npm":
        if name == "yarn.lock":
            cmd = f"yarn up {package}@{target}"
            pin = f'in package.json unter "resolutions": "{package}": "{target}"'
        elif name == "pnpm-lock.yaml":
            cmd = f"pnpm update {package}@{target}"
            pin = f'in package.json unter "pnpm" → "overrides": "{package}": "{target}"'
        else:
            cmd = f"npm install {package}@{target}"
            pin = f'in package.json unter "overrides": "{package}": "{target}"'
        return [
            *where,
            f"Herausfinden, wer das Paket einbindet: `npm ls {package}`",
            f"Direkte Abhängigkeit: `{cmd}`",
            (
                f"Indirekte Abhängigkeit: zuerst das einbindende Paket aktualisieren. Hilft das "
                f"nicht, die Version erzwingen: {pin}, danach neu installieren."
            ),
            "Anschließend Tests ausführen und die Lock-Datei committen.",
        ]
    if eco == "PyPI":
        if name == "uv.lock":
            steps = [
                f"`uv lock --upgrade-package {package}`",
                f'Wird {target} nicht erreicht, die Untergrenze setzen: `uv add "{package}>={target}"`',
            ]
        elif name == "poetry.lock":
            steps = [f"`poetry update {package}`", f"oder `poetry add {package}@^{target}`"]
        elif name == "pipfile.lock":
            steps = [f"`pipenv update {package}`"]
        elif name == "pdm.lock":
            steps = [f"`pdm update {package}`"]
        else:
            steps = [
                (
                    f"In `{file}` die Zeile für {package} auf `{package}>={target}` "
                    f"(oder fest `{package}=={target}`) ändern."
                ),
                f"`pip install -r {file}`",
                (
                    "Steht das Paket nicht in der Datei, kommt es indirekt über ein anderes Paket: "
                    f"`pip show {package}` zeigt unter „Required-by“, welches."
                ),
            ]
        return [*where, *steps, "Anschließend Tests ausführen und die Änderung committen."]
    if eco == "Maven":
        group, _, artifact = package.partition(":")
        return [
            f"Herkunft prüfen: `mvn dependency:tree -Dincludes={group}:{artifact}`",
            f"Direkte Abhängigkeit: in `{file}` bei {artifact} `<version>{target}</version>` setzen.",
            (
                "Indirekte Abhängigkeit: in `<dependencyManagement>` einen Eintrag mit "
                f"groupId {group}, artifactId {artifact} und Version {target} ergänzen."
            ),
            "Anschließend bauen und testen.",
        ]
    if eco == "NuGet":
        return [
            *where,
            f"`dotnet add package {package} --version {target}`",
            (
                "Bei indirekter Abhängigkeit das Paket so ebenfalls direkt referenzieren "
                "(überschreibt die transitive Version)."
            ),
            "`dotnet build` und Tests ausführen.",
        ]
    if eco == "Packagist":
        return [
            *where,
            f"`composer update {package} --with-dependencies`",
            f'Reicht das nicht: `composer require "{package}:^{target}"`',
        ]
    if eco == "Go":
        if package == "stdlib":
            return [
                (
                    f"Die Go-Standardbibliothek ist betroffen: Go auf {target} oder neuer "
                    "aktualisieren und neu bauen."
                )
            ]
        return [*where, f"`go get {package}@v{target.lstrip('v')}`", "`go mod tidy`"]
    if eco == "crates.io":
        return [*where, f"`cargo update -p {package} --precise {target}`"]
    if eco == "RubyGems":
        return [
            *where,
            f"`bundle update {package}`",
            f"oder im Gemfile `gem '{package}', '>= {target}'`",
        ]
    if eco == "ConanCenter":
        return [
            f"In conanfile die Referenz auf `{package}/{target}` ändern.",
            "Lockfile neu erzeugen: `conan lock create .`",
        ]
    return [f"In `{file}` die Version von {package} auf {target} oder neuer anheben."]


# ---------------------------------------------------------------- grouping


@dataclass
class PackagePlan:
    source: str
    repo: str
    file: str
    ecosystem: str
    package: str
    version: str
    severity: str  # worst severity of all findings
    target: str | None  # version that fixes all known vulnerabilities, None if not fully fixable
    unfixed: int  # number of vulnerabilities without a known fix
    major_upgrade: bool
    steps: list[str]
    findings: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def explain_cwes(cwes: list[str]) -> list[str]:
    return [f"{c}: {CWE_EXPLANATIONS[c]}" for c in cwes if c in CWE_EXPLANATIONS]


def why_affected(plan: PackagePlan) -> str:
    fix = f"Behoben ab Version {plan.target}." if plan.target else "Ein Fix ist noch nicht bekannt."
    count = len(plan.findings)
    vulns = "eine bekannte Schwachstelle" if count == 1 else f"{count} bekannte Schwachstellen"
    return (
        f"`{plan.file}` bindet {plan.package} in Version {plan.version} ein. "
        f"Für diese Version gibt es {vulns}. {fix}"
    )


def build_plans(findings: list[dict]) -> list[PackagePlan]:
    groups: dict[tuple, list[dict]] = {}
    for f in findings:
        key = (f["source"], f["repo"], f["file"], f["ecosystem"], f["package"], f["version"])
        groups.setdefault(key, []).append(f)

    plans: list[PackagePlan] = []
    for (source, repo, file, eco, pkg, ver), fs in groups.items():
        fs.sort(key=lambda f: (SEVERITY_ORDER.index(f["severity"]), -(f.get("cvss") or 0)))
        picks = [pick_fix(ver, f.get("fixed_versions") or []) for f in fs]
        known = [p for p in picks if p]
        target = max(known, key=_version_key) if known else None
        unfixed = sum(1 for p in picks if p is None)
        plans.append(
            PackagePlan(
                source=source,
                repo=repo,
                file=file,
                ecosystem=eco,
                package=pkg,
                version=ver,
                severity=fs[0]["severity"],
                target=target,
                unfixed=unfixed,
                major_upgrade=bool(target) and _major(target) != _major(ver),
                steps=fix_steps(eco, file, pkg, target),
                findings=fs,
            )
        )
    plans.sort(
        key=lambda p: (
            SEVERITY_ORDER.index(p.severity),
            -len(p.findings),
            p.repo.lower(),
            p.package.lower(),
        )
    )
    return plans
