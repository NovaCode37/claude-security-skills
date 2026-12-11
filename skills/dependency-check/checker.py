from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass, asdict, field

SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

ADVISORIES = {
    "pypi": {
        "flask": [("<0.12.3", "CVE-2018-1000656", "high",
                   "Flask < 0.12.3 DoS via crafted JSON.")],
        "django": [("<2.2.28", "CVE-2022-28346", "critical",
                    "Django SQL injection via QuerySet.annotate (<2.2.28).")],
        "requests": [("<2.20.0", "CVE-2018-18074", "high",
                      "requests < 2.20.0 leaks Authorization on redirect.")],
        "pyyaml": [("<5.4", "CVE-2020-14343", "critical",
                    "PyYAML < 5.4 arbitrary code execution via full_load.")],
        "jinja2": [("<2.11.3", "CVE-2020-28493", "medium",
                    "Jinja2 < 2.11.3 ReDoS in urlize filter.")],
        "urllib3": [("<1.26.5", "CVE-2021-33503", "high",
                     "urllib3 < 1.26.5 ReDoS via crafted URL authority.")],
        "cryptography": [("<3.3.2", "CVE-2020-36242", "high",
                          "cryptography < 3.3.2 buffer overflow in Fernet.")],
    },
    "npm": {
        "lodash": [("<4.17.21", "CVE-2021-23337", "high",
                    "lodash < 4.17.21 command injection via template.")],
        "minimist": [("<1.2.6", "CVE-2021-44906", "critical",
                      "minimist < 1.2.6 prototype pollution.")],
        "axios": [("<0.21.2", "CVE-2021-3749", "high",
                   "axios < 0.21.2 ReDoS via trim regex.")],
        "node-fetch": [("<2.6.7", "CVE-2022-0235", "medium",
                        "node-fetch < 2.6.7 leaks cookies/Authorization on redirect.")],
    },
    "go": {
        "golang.org/x/crypto": [
            (
                "<v0.0.0-20220314234659-1baeb1ce4c0b",
                "CVE-2022-27191",
                "high",
                "golang.org/x/crypto/ssh crash via crafted packets.",
            )
        ],
    },
}

@dataclass
class Finding:
    ecosystem: str
    package: str
    version: str
    id: str
    severity: str
    summary: str
    via: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)

def _norm(v: str) -> tuple:
    nums = re.findall(r"\d+", v)
    return tuple(int(n) for n in nums) if nums else (0,)

def _cmp(a: str, b: str) -> int:
    # Separate release digits from prereleases before comparing numeric parts.
    pattern = r"^[vV]?(\d+(?:\.\d+)*)(.*)$"
    ma, mb = re.match(pattern, a.strip()), re.match(pattern, b.strip())
    ta, tb = _norm(ma.group(1) if ma else a), _norm(mb.group(1) if mb else b)
    length = max(len(ta), len(tb))
    ta += (0,) * (length - len(ta))
    tb += (0,) * (length - len(tb))
    release_cmp = (ta > tb) - (ta < tb)
    if release_cmp or not (ma and mb):
        return release_cmp

    def suffix_key(suffix: str) -> tuple:
        # SemVer build metadata does not participate in precedence.
        suffix = suffix.split("+", 1)[0]
        if not suffix:
            return (1,)
        if suffix.startswith("-"):
            # SemVer numeric identifiers precede text identifiers; comparing
            # identifiers individually also preserves Go pseudo-version dates.
            identifiers = tuple(
                (0, int(part)) if part.isdigit() else (1, part)
                for part in suffix[1:].split(".")
            )
            return (0, identifiers)
        pep = re.fullmatch(
            r"[._]?(a|b|rc|dev)(\d*)(?:\.dev(\d+))?", suffix, re.IGNORECASE)
        if pep:
            stage = {"dev": 0, "a": 1, "b": 2, "rc": 3}[pep.group(1).lower()]
            dev = (0, int(pep.group(3))) if pep.group(3) is not None else (1, 0)
            return (0, ((0, stage), (0, int(pep.group(2) or 0)), dev))
        # Preserve the existing numeric fallback for unsupported suffixes.
        return (1, _norm(suffix))

    sa, sb = suffix_key(ma.group(2)), suffix_key(mb.group(2))
    return (sa > sb) - (sa < sb)

def version_matches(version: str, spec: str) -> bool:
    m = re.match(r"\s*(<=|>=|==|<|>)\s*(.+)\s*$", spec)
    if not m:
        return False
    op, target = m.group(1), m.group(2).strip()
    c = _cmp(version, target)
    return {
        "<": c < 0, "<=": c <= 0, "==": c == 0,
        ">": c > 0, ">=": c >= 0,
    }[op]

@dataclass
class Dep:
    ecosystem: str
    name: str
    version: str | None
    raw: str
    pinned: bool
    indirect: bool = False
    via: list[str] = field(default_factory=list)

def _parse_dependency_token(text: str) -> tuple[str | None, str | None, bool] | None:
    token = text.split(";", 1)[0].strip()
    token = token.split("#", 1)[0].strip()
    if not token:
        return None
    m = re.match(
        r"^([A-Za-z0-9_.\-]+(?:\[[^\]]+\])?)\s*(==|>=|<=|~=|>|<|!=)?\s*([^\s;,]+)?",
        token)
    if not m:
        return None
    name = m.group(1).split("[", 1)[0].lower()
    op, ver = m.group(2), m.group(3)
    pinned = op == "==" and bool(ver)
    version = ver if pinned or op else (ver if op and ver else None)
    return name, version, pinned

def parse_requirements(text: str) -> list[Dep]:
    deps: list[Dep] = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        parsed = _parse_dependency_token(line)
        if not parsed:
            continue
        name, version, pinned = parsed
        deps.append(Dep("pypi", name, version, line, pinned))
    return deps

def parse_pyproject_toml(text: str) -> list[Dep]:
    try:
        import tomllib
    except Exception:
        return []

    try:
        data = tomllib.loads(text)
    except Exception:
        return []

    deps: list[Dep] = []
    project = data.get("project") or {}
    project_deps = project.get("dependencies") or []
    if not isinstance(project_deps, list):
        return []

    for dep in project_deps:
        if not isinstance(dep, str):
            continue
        parsed = _parse_dependency_token(dep)
        if not parsed:
            continue
        name, version, pinned = parsed
        deps.append(Dep("pypi", name, version, dep, pinned))
    return deps

def parse_package_json(text: str) -> list[Dep]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    deps: list[Dep] = []
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, spec in (data.get(section) or {}).items():
            spec = str(spec)
            pinned = bool(re.match(r"^\d+\.\d+\.\d+", spec)) and not any(
                c in spec for c in "^~*x ><||")
            ver = re.sub(r"^[\^~>=<\s]+", "", spec)
            ver = ver if re.match(r"^\d", ver) else None
            deps.append(Dep("npm", name.lower(), ver, f"{name}: {spec}", pinned))
    return deps

def parse_go_mod(text: str) -> list[Dep]:
    deps: list[Dep] = []
    in_require_block = False

    for line in text.splitlines():
        line = line.strip()

        if not line or line.startswith("//"):
            continue

        raw_line = line
        line, _, comment = line.partition("//")
        line = line.strip()
        indirect = bool(re.match(r"\s*indirect(?:\s|$)", comment))

        if line == "require (":
            in_require_block = True
            continue

        if line.startswith("require "):
            parts = line.split()
        
            if len(parts) >= 3:
                name = parts[1]
                version = parts[2]
        
                deps.append(
                    Dep(
                        ecosystem="go",
                        name=name,
                        version=version,
                        raw=raw_line,
                        indirect=indirect,
                        pinned=True,
                    )
                )
        
            continue

        if in_require_block and line == ")":
            in_require_block = False
            continue

        if not in_require_block:
            continue

        parts = line.split()

        if len(parts) < 2:
            continue

        name = parts[0]
        version = parts[1]

        deps.append(
            Dep(
                ecosystem="go",
                name=name,
                version=version,
                raw=raw_line,
                indirect=indirect,
                pinned=True,
            )
        )

    return deps

def _lock_deps(ecosystem: str, nodes: dict[str, tuple[str, str]],
               edges: dict[str, list[str]], declared: list[str]) -> list[Dep]:
    """Turn a resolved lockfile graph into Deps, each with the chain that pulls
    it in. nodes maps id -> (name, version); edges maps id -> child ids.
    Roots are the declared direct dependencies plus anything nothing depends
    on, so a lockfile without its manifest still gets sensible chains."""
    required = {child for kids in edges.values() for child in kids}
    roots = declared + [n for n in nodes if n not in required]
    via: dict[str, list[str]] = {}
    queue: list[str] = []
    for root in roots:
        if root in nodes and root not in via:
            via[root] = []
            queue.append(root)
    for node in queue:  # breadth first: the shortest chain wins
        for child in edges.get(node, ()):
            if child in nodes and child not in via:
                via[child] = via[node] + [nodes[node][0]]
                queue.append(child)
    deps: list[Dep] = []
    seen: set[tuple[str, str]] = set()
    for node in sorted(nodes, key=lambda n: len(via.get(n, []))):
        name, version = nodes[node]
        if (name, version) in seen:
            continue  # same package installed at several paths
        seen.add((name, version))
        chain = via.get(node, [])
        deps.append(Dep(ecosystem, name, version, f"{name}@{version}", True,
                        indirect=bool(chain), via=chain))
    return deps


def _npm_resolve(packages: dict, key: str, name: str) -> str | None:
    # Node resolution: nearest node_modules/<name> walking up from key.
    base = key
    while True:
        candidate = (base + "/" if base else "") + "node_modules/" + name
        if candidate in packages:
            return candidate
        if not base:
            return None
        cut = base.rfind("/node_modules/")
        base = base[:cut] if cut >= 0 else ""


def parse_package_lock(text: str, manifest_text: str | None = None) -> list[Dep]:
    """package-lock.json v1 (nested "dependencies") and v2/v3 ("packages")."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    if not isinstance(data, dict):
        return []
    packages = data.get("packages")
    if not isinstance(packages, dict):
        # v1: flatten the nested tree into v2-style install paths.
        packages = {}

        def walk(tree: dict, prefix: str) -> None:
            for name, entry in (tree or {}).items():
                if not isinstance(entry, dict):
                    continue
                key = f"{prefix}node_modules/{name}"
                packages[key] = {"version": entry.get("version"),
                                 "dependencies": entry.get("requires") or {}}
                walk(entry.get("dependencies"), key + "/")

        walk(data.get("dependencies"), "")
        root: dict = {}
        if manifest_text:
            try:
                root = json.loads(manifest_text)
            except json.JSONDecodeError:
                pass
        packages[""] = root if isinstance(root, dict) else {}

    sections = ("dependencies", "devDependencies", "optionalDependencies",
                "peerDependencies")
    nodes: dict[str, tuple[str, str]] = {}
    edges: dict[str, list[str]] = {}
    for key, entry in packages.items():
        if not isinstance(entry, dict):
            continue
        kids = [_npm_resolve(packages, key, dep) for s in sections
                for dep in (entry.get(s) or {})]
        edges[key] = [k for k in kids if k]
        version = str(entry.get("version") or "")
        # Only installed packages with a real version: skips the root, workspace
        # links and git/file specs.
        if "node_modules/" in key and re.match(r"\d", version):
            name = entry.get("name") or key.rsplit("node_modules/", 1)[1]
            nodes[key] = (name.lower(), version)
    declared = edges.pop("", [])
    return _lock_deps("npm", nodes, edges, declared)


def _pep503(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _pyproject_names(text: str) -> list[str]:
    """Direct dependency names declared in pyproject.toml (PEP 621 or Poetry)."""
    try:
        import tomllib
        data = tomllib.loads(text)
    except Exception:
        # Python < 3.11 or bad TOML: _lock_deps falls back to unrequired roots.
        return []
    names = [p[0] for d in (data.get("project") or {}).get("dependencies") or []
             if isinstance(d, str) and (p := _parse_dependency_token(d))]
    poetry = (data.get("tool") or {}).get("poetry") or {}
    tables = [poetry.get("dependencies"), poetry.get("dev-dependencies")]
    tables += [g.get("dependencies") for g in (poetry.get("group") or {}).values()
               if isinstance(g, dict)]
    for table in tables:
        if isinstance(table, dict):
            names.extend(table)
    return [_pep503(n) for n in names if n.lower() != "python"]


def parse_poetry_lock(text: str, manifest_text: str | None = None) -> list[Dep]:
    """Read the subset of TOML that poetry.lock uses, so this works on Python
    3.9 and 3.10 without tomllib: [[package]] tables with name/version, and
    their [package.dependencies] keys. Everything else is skipped."""
    nodes: dict[str, tuple[str, str]] = {}
    edges: dict[str, list[str]] = {}
    current: dict | None = None
    section = ""
    packages: list[dict] = []
    for line in text.splitlines():
        line = line.strip()
        header = re.match(r"^\[\[?\s*([A-Za-z0-9_.\-]+)\s*\]\]?$", line)
        if header:
            section = header.group(1)
            if line.startswith("[[") and section == "package":
                current = {"name": "", "version": "", "deps": []}
                packages.append(current)
            continue
        entry = re.match(r'^"?([A-Za-z0-9_.\-]+)"?\s*=\s*(.*)$', line)
        if not entry or current is None:
            continue
        key, value = entry.group(1), entry.group(2)
        if section == "package" and key in ("name", "version"):
            current[key] = value.strip().strip('"\'')
        elif section == "package.dependencies":
            current["deps"].append(_pep503(key))
    for pkg in packages:
        if pkg["name"] and pkg["version"]:
            name = _pep503(pkg["name"])
            nodes[name] = (name, pkg["version"])
            edges[name] = pkg["deps"]
    declared = _pyproject_names(manifest_text) if manifest_text else []
    return _lock_deps("pypi", nodes, edges, declared)


def _dependency_summary(dep: Dep, summary: str) -> str:
    if dep.via:
        chain = " > ".join(dep.via)
        return (f"Transitive dependency, pulled in by {chain}: {summary} Upgrade "
                f"{dep.via[0]}, or override the version of {dep.name}.")
    if dep.indirect:
        return (f"Indirect dependency: {summary} Upgrade the direct dependency that "
                "requires it, or add an explicit require to override its version.")
    return summary


def check_offline(deps: list[Dep]) -> list[Finding]:
    findings: list[Finding] = []
    for dep in deps:
        if not dep.version:
            continue
        eco_db = ADVISORIES.get(dep.ecosystem, {})
        for spec, cve, sev, summary in eco_db.get(dep.name, []):
            if version_matches(dep.version, spec):
                findings.append(Finding(dep.ecosystem, dep.name, dep.version,
                                        cve, sev, _dependency_summary(dep, summary),
                                        list(dep.via)))
    findings.sort(key=lambda f: SEV_RANK.get(f.severity, 9))
    return findings

OSV_API = "https://api.osv.dev/v1"
OSV_BATCH = 1000  # querybatch accepts at most 1000 queries per request


def check_online_osv(deps: list[Dep], timeout: float = 10.0) -> list[Finding]:
    """One /querybatch call per 1000 packages, then one /vulns/<id> call per
    distinct advisory (the batch answer carries ids only), fetched in parallel."""
    import urllib.request
    from concurrent.futures import ThreadPoolExecutor

    def fetch(url: str, body: dict | None = None) -> dict:
        req = urllib.request.Request(
            url, data=json.dumps(body).encode() if body is not None else None,
            headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read())

    eco_map = {"pypi": "PyPI", "npm": "npm", "go": "Go"}
    deps = [d for d in deps if d.version]
    hits: list[tuple[Dep, str]] = []
    for start in range(0, len(deps), OSV_BATCH):
        chunk = deps[start:start + OSV_BATCH]
        queries = [{"version": d.version,
                    "package": {"name": d.name, "ecosystem": eco_map[d.ecosystem]}}
                   for d in chunk]
        try:
            results = fetch(f"{OSV_API}/querybatch", {"queries": queries}).get("results") or []
        except Exception:
            continue
        # ponytail: ignores next_page_token, only hit by a package with >1000 advisories.
        for dep, result in zip(chunk, results):
            for vuln in (result or {}).get("vulns") or []:
                if vuln.get("id"):
                    hits.append((dep, vuln["id"]))

    def detail(vuln_id: str) -> dict:
        try:
            return fetch(f"{OSV_API}/vulns/{vuln_id}")
        except Exception:
            return {"id": vuln_id}

    ids = sorted({vuln_id for _, vuln_id in hits})
    with ThreadPoolExecutor(max_workers=8) as pool:
        details = dict(zip(ids, pool.map(detail, ids)))

    findings: list[Finding] = []
    for dep, vuln_id in hits:
        vuln = details[vuln_id]
        findings.append(Finding(dep.ecosystem, dep.name, dep.version, vuln_id,
                                _osv_severity(vuln),
                                _dependency_summary(dep, (vuln.get("summary") or "")[:200]),
                                list(dep.via)))
    findings.sort(key=lambda f: SEV_RANK.get(f.severity, 9))
    return findings

def _osv_severity(vuln: dict) -> str:
    db = (vuln.get("database_specific") or {})
    sev = str(db.get("severity", "")).lower()
    if sev in SEV_RANK:
        return sev
    return "medium"

def unpinned_warnings(deps: list[Dep]) -> list[Finding]:
    out: list[Finding] = []
    for dep in deps:
        if not dep.pinned:
            out.append(Finding(dep.ecosystem, dep.name, dep.version or "*",
                               "unpinned", "low",
                               "Dependency is not pinned to an exact version "
                               "— non-reproducible builds and supply-chain risk."))
    return out

def filter_by_severity(findings: list[Finding],
                       min_severity: str = "info") -> list[Finding]:
    threshold = SEV_RANK.get(min_severity, SEV_RANK["info"])
    return [f for f in findings if SEV_RANK.get(f.severity, 3) <= threshold]

SUPPORTED = ("requirements.txt, pyproject.toml, package.json, go.mod, "
             "package-lock.json, poetry.lock")
# Lockfile -> the manifest it resolves. The lockfile wins: it says what is
# installed, the manifest only what was asked for.
LOCKFILES = {"package-lock.json": "package.json", "poetry.lock": "pyproject.toml"}


def _read(path: str) -> str:
    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        return fh.read()


def parse_file(path: str) -> list[Dep]:
    base = os.path.basename(path).lower()
    if base not in ("package.json", "pyproject.toml", "go.mod", *LOCKFILES) and not (
            base.endswith(".txt") or "requirements" in base):
        raise ValueError(
            f"unsupported dependency manifest: {path}. Supported: {SUPPORTED}")
    text = _read(path)
    if base in LOCKFILES:
        # The sibling manifest only names the direct dependencies.
        manifest = os.path.join(os.path.dirname(path), LOCKFILES[base])
        manifest_text = _read(manifest) if os.path.isfile(manifest) else None
        parse = parse_package_lock if base == "package-lock.json" else parse_poetry_lock
        return parse(text, manifest_text)
    if base == "package.json":
        return parse_package_json(text)
    if base == "pyproject.toml":
        return parse_pyproject_toml(text)
    if base == "go.mod":
        return parse_go_mod(text)
    return parse_requirements(text)

def discover(path: str) -> list[str]:
    if os.path.isfile(path):
        return [path]
    names = ["requirements.txt", "package.json", "pyproject.toml", "go.mod", *LOCKFILES]
    for lock, manifest in LOCKFILES.items():
        if os.path.isfile(os.path.join(path, lock)):
            names.remove(manifest)
    return [os.path.join(path, n) for n in names
            if os.path.isfile(os.path.join(path, n))]

def run(path: str, online: bool = False, show_unpinned: bool = True,
        min_severity: str = "info") -> dict:
    files = discover(path)
    deps: list[Dep] = []
    for f in files:
        deps.extend(parse_file(f))
    findings = check_offline(deps)
    if online:
        findings.extend(check_online_osv(deps))
    findings = filter_by_severity(findings, min_severity)
    warnings = (filter_by_severity(unpinned_warnings(deps), min_severity)
                if show_unpinned else [])
    return {
        "files": files,
        "dependency_count": len(deps),
        "vulnerabilities": [f.to_dict() for f in findings],
        "unpinned": [w.to_dict() for w in warnings],
    }

def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="dependency-check",
        description="Check dependencies for known vulns and risky pinning.")
    p.add_argument("path", help=f"{SUPPORTED}, or a directory")
    p.add_argument("--online", action="store_true",
                   help="also query the OSV.dev advisory API (network)")
    p.add_argument("--no-unpinned", action="store_true",
                   help="suppress unpinned-dependency warnings")
    p.add_argument("--json", action="store_true", help="emit JSON")
    p.add_argument("--min-severity", default="info", choices=list(SEV_RANK),
                   help="report findings at or above this severity "
                        "(default: info, i.e. report everything)")
    args = p.parse_args(argv)

    if not os.path.exists(args.path):
        print(f"error: path not found: {args.path}", file=sys.stderr)
        return 2

    try:
        result = run(args.path, online=args.online,
                     show_unpinned=not args.no_unpinned,
                     min_severity=args.min_severity)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if not result["files"]:
        print(f"error: no dependency file found. Supported: {SUPPORTED}",
              file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        vulns = result["vulnerabilities"]
        print(f"[dependency-check] scanned {result['dependency_count']} "
              f"dependencies from {len(result['files'])} file(s)\n")
        if vulns:
            print(f"Known vulnerabilities ({len(vulns)}):")
            for v in vulns:
                print(f"  [{v['severity'].upper():<8}] {v['package']} "
                      f"{v['version']}  {v['id']}: {v['summary']}")
        else:
            print("No known vulnerabilities in the offline DB. [OK]")
        if result["unpinned"]:
            print(f"\nUnpinned dependencies ({len(result['unpinned'])}):")
            for w in result["unpinned"]:
                print(f"  - {w['package']} ({w['version']})")

    return 1 if result["vulnerabilities"] or result["unpinned"] else 0

if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
    raise SystemExit(main())
