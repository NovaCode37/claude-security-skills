---
name: dependency-check
description: >-
  Audit project dependencies for known-vulnerable versions and risky pinning.
  Parses requirements.txt, pyproject.toml, package.json, go.mod and the
  package-lock.json / poetry.lock lockfiles, matches a bundled offline advisory
  DB, optionally queries OSV.dev live, and warns about unpinned versions. Use
  when the user asks to "check dependencies for vulnerabilities", "audit my
  requirements.txt / package.json", "scan for vulnerable packages", or "is my
  dependency tree secure".
license: MIT
---

# Dependency Check

Scans Python (`requirements.txt`, `pyproject.toml`, `poetry.lock`), npm
(`package.json`, `package-lock.json`) and Go (`go.mod`) dependency files for
known-vulnerable versions and supply-chain risks. **Offline by default** — it
ships a bundled advisory database so it runs in air-gapped CI — with an optional
live OSV.dev lookup. Pure standard library.

## When to use this skill

- "Are any of my dependencies vulnerable?"
- "Audit requirements.txt / package.json."
- "Check for vulnerable / outdated packages before release."

## What it reports

- **Known vulnerabilities** — version matches against the bundled advisory DB
  (or OSV.dev with `--online`), with CVE/ID, severity and summary.
- **Unpinned dependencies** — ranges (`^`, `~`, `>=`) or missing pins that make
  builds non-reproducible and widen supply-chain exposure.

## How to run it

```bash
# Offline scan (bundled advisory DB)
python skills/dependency-check/checker.py requirements.txt
python skills/dependency-check/checker.py package.json

# Scan a directory (auto-discovers both manifest types)
python skills/dependency-check/checker.py .

# Live advisory lookup via OSV.dev
python skills/dependency-check/checker.py requirements.txt --online

# JSON output
python skills/dependency-check/checker.py . --json

# Only report MEDIUM or higher findings (unpinned warnings are LOW)
python skills/dependency-check/checker.py . --min-severity medium
```

**Exit codes:** `0` clean · `1` findings reported · `2` no manifest / usage
error. Unpinned dependencies are reported, so they fail the build too; suppress
them with `--no-unpinned`, or raise `--min-severity` to filter advisory
findings out of both the report and the exit code.

## Recommended workflow for Claude

1. Run offline first for a fast baseline, then `--online` for full coverage if
   the user has network access.
2. For each vulnerable package, recommend the **minimum fixed version** and
   note breaking-change risk.
3. Encourage exact pins (`==` / lockfiles) for reproducible, auditable builds.

## Note

The bundled DB is intentionally small (well-known historical CVEs) so the tool
is self-contained and testable. For comprehensive coverage use `--online`
(OSV.dev) or integrate a dedicated scanner; treat the offline DB as a fast
first pass.

## Lockfiles

`package-lock.json` (v1, v2 and v3) and `poetry.lock` record what is actually
installed, transitive dependencies included, so they are where vulnerable
versions usually turn up. When a lockfile sits next to its manifest, the
directory scan reads the lockfile instead of the manifest, so nothing is
reported twice; the manifest is still used to tell direct dependencies from
transitive ones.

A finding on a transitive dependency names the chain that pulled it in, e.g.
`pulled in by webpack > terser`, in the summary and in the JSON `via` field.
Fix it by upgrading the first package in the chain, or override the version
(`overrides` in package.json, an explicit constraint in pyproject.toml).

`poetry.lock` is read with a small built-in reader, so it works on Python 3.9+
without `tomllib`. `--online` sends OSV.dev one batched query per 1000
packages, so large lockfiles stay fast.

## Go indirect dependencies

`go.mod` requirements are scanned whether direct or marked `// indirect`.
Findings for indirect requirements are labelled and keep the advisory severity.
Usually update the direct dependency that brings the module in, or add an explicit
`require` to override its version. The optional `--online` OSV check includes these
requirements too; offline checks still use only the bundled advisory database.
