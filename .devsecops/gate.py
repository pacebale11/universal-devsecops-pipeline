#!/usr/bin/env python3
"""Turns scanner output into one decision and one report. Standard library only.

gate.py evaluate          read the SARIF files, apply policy.toml, write the reports, exit 1 to block
gate.py policy KEY        print a policy value for the shell scripts
gate.py gitleaks-config   print a gitleaks configuration with the policy's excluded paths
"""
from __future__ import annotations

import argparse
import collections
import datetime as dt
import fnmatch
import hashlib
import json
import os
import pathlib
import re
import sys
import tomllib

HERE = pathlib.Path(__file__).resolve().parent
LEVELS = ["low", "medium", "high", "critical"]
TITLES = {
    "secrets": "Secrets",
    "sast": "Code (SAST)",
    "dependencies": "Dependencies",
    "iac": "Infrastructure code",
    "image": "Container image",
}
MAX_LISTED = 50


def load_toml(name: str) -> dict:
    return tomllib.loads((HERE / name).read_text(encoding="utf-8"))


# ------------------------------------------------------------------ reading
def severity_of(result: dict, rule: dict, category: str) -> str:
    if category == "secrets":
        return "critical"
    score = rule.get("properties", {}).get("security-severity")
    try:
        value = float(score)
    except (TypeError, ValueError):
        level = result.get("level") or rule.get("defaultConfiguration", {}).get("level") or "warning"
        return {"error": "high", "warning": "medium"}.get(level, "low")
    return "critical" if value >= 9 else "high" if value >= 7 else "medium" if value >= 4 else "low"


def category_of(scanner: str, rule: dict) -> str:
    if scanner != "trivy":
        return scanner
    return "iac" if "misconfiguration" in rule.get("properties", {}).get("tags", []) else "dependencies"


def read_sarif(path: pathlib.Path, scanner: str) -> list[dict]:
    findings = []
    for run in json.loads(path.read_text(encoding="utf-8")).get("runs", []):
        rules = {rule["id"]: rule for rule in run["tool"]["driver"].get("rules", [])}
        for result in run.get("results") or []:
            rule_id = result.get("ruleId", "unknown")
            rule = rules.get(rule_id, {})
            category = category_of(scanner, rule)
            location = (result.get("locations") or [{}])[0].get("physicalLocation", {})
            text = result.get("message", {}).get("text", "")
            where = location.get("artifactLocation", {}).get("uri", "").removeprefix("./")
            if scanner == "image" and where.endswith(".tar"):
                where = "image"  # An operating system package: the archive's own path says nothing.
            fixed = re.search(r"^Fixed Version:[ \t]*(.*)$", text, re.M)
            package = re.search(r"^Package: (.+)$", text, re.M)
            installed = re.search(r"^Installed Version: (.+)$", text, re.M)
            summary = (rule.get("shortDescription", {}).get("text") or text).strip().splitlines()
            if package:
                title = f"{package[1]} {installed[1] if installed else ''}".strip()
                title += f", fixed in {fixed[1]}" if fixed and fixed[1].strip() else ", no fix released"
            elif scanner == "sast":
                title = (text.strip().splitlines() or [rule_id])[0]
            else:
                title = summary[0] if summary else rule_id
            findings.append({
                "category": category,
                "id": rule_id,
                "severity": severity_of(result, rule, category),
                "path": where,
                "line": location.get("region", {}).get("startLine", 1),
                "title": title[:240],
                # Unknown counts as fixable, so that a format change cannot open the gate.
                "fixable": not (fixed and not fixed[1].strip()),
            })
    return findings


def sanitize(path: pathlib.Path, scanner: str) -> list[str]:
    """Remove source snippets and author details: reports may be public. Returns the scanner's warnings."""
    warnings = []
    data = json.loads(path.read_text(encoding="utf-8"))
    for run in data.get("runs", []):
        # GitHub refuses two results from one tool, here Trivy, unless their categories differ.
        run["automationDetails"] = {"id": f"devsecops/{scanner}/"}
        for invocation in run.get("invocations") or []:
            for item in invocation.get("toolExecutionNotifications") or []:
                # The first line names the file. The lines after it quote the source.
                text = (item.get("message", {}).get("text", "").splitlines() or ["Unknown problem"])[0]
                item["message"] = {"text": text}
                warnings.append(text)
        for result in run.get("results") or []:
            result["partialFingerprints"] = {
                key: value for key, value in result.get("partialFingerprints", {}).items() if key == "commitSha"
            }
            for key in ("fingerprints", "fixes", "codeFlows"):
                result.pop(key, None)
            for location in result.get("locations") or []:
                for region in ("region", "contextRegion"):
                    location.get("physicalLocation", {}).get(region, {}).pop("snippet", None)
    path.write_text(json.dumps(data), encoding="utf-8")
    return warnings


def repair_merge_paths(path: pathlib.Path, tree: pathlib.Path, exclude: list[str]) -> None:
    """Gitleaks reports a file from a merge conflict as b/NAME, so an excluded folder is not recognized."""
    data = json.loads(path.read_text(encoding="utf-8"))
    for run in data.get("runs", []):
        kept = []
        for result in run.get("results") or []:
            for location in result.get("locations") or []:
                file = location.get("physicalLocation", {}).get("artifactLocation", {})
                name = file.get("uri", "")
                if name.startswith("b/") and not (tree / name).exists() and (tree / name[2:]).exists():
                    file["uri"] = name[2:]
            where = [item.get("physicalLocation", {}).get("artifactLocation", {}).get("uri", "")
                     for item in result.get("locations") or []]
            if not where or not all(any(name.startswith(f"{item}/") for item in exclude) for name in where):
                kept.append(result)
        run["results"] = kept
    path.write_text(json.dumps(data), encoding="utf-8")


# Where each package manager keeps exact versions. Trivy reads these files.
LOCKS = {
    "package.json": ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"),
    "pyproject.toml": ("uv.lock", "poetry.lock", "pdm.lock", "Pipfile.lock", "pylock.toml", "requirements.txt"),
    "composer.json": ("composer.lock",),
    "Gemfile": ("Gemfile.lock",),
    "build.gradle": ("gradle.lockfile",),
    "build.gradle.kts": ("gradle.lockfile",),
    ".csproj": ("packages.lock.json", "Directory.Packages.props"),
}


def has_dependencies(kind: str, text: str) -> bool:
    if kind == "package.json":
        return bool(json.loads(text).get("dependencies"))
    if kind == "composer.json":  # "php" and "ext-json" are not packages, those have a slash.
        return any("/" in name for name in json.loads(text).get("require", {}))
    if kind == "pyproject.toml":
        data = tomllib.loads(text)
        return bool(data.get("project", {}).get("dependencies") or data.get("tool", {}).get("poetry"))
    pattern = {
        "Gemfile": r"^\s*gem\b",
        ".csproj": r"<PackageReference\b",
    }.get(kind, r"^\s*(implementation|api|compileOnly|runtimeOnly)\b")
    return bool(re.search(pattern, text, re.M))


def unlocked(tree: pathlib.Path, exclude: list[str]) -> list[str]:
    """Dependency files without exact versions. No scanner can check those, and it would not say so."""
    missing = []
    for path in sorted(tree.rglob("*")):
        name = path.relative_to(tree).as_posix()
        kind = ".csproj" if path.suffix == ".csproj" else path.name
        plain = re.fullmatch(r"requirements.*\.txt", path.name)
        if not (plain or kind in LOCKS) or not path.is_file():
            continue
        if "node_modules/" in name or any(name.startswith(f"{item}/") for item in exclude):
            continue
        # A workspace keeps its lock file in a parent folder.
        folders = [folder for folder in path.parents if folder == tree or tree in folder.parents]
        try:
            text = path.read_text(encoding="utf-8-sig")
            if plain:
                lines = [line.strip() for line in text.splitlines()]
                bad = any(re.match(r"[A-Za-z0-9]", line) and "==" not in line for line in lines)
            else:
                bad = has_dependencies(kind, text) and not any(
                    (folder / lock).exists() for folder in folders for lock in LOCKS[kind])
        except (ValueError, AttributeError):
            bad = True
        if bad:
            missing.append(name)
    return missing


def java_lookups(log: str) -> tuple[list[str], list[str]]:
    """Java packages that Trivy could not look up. It skips what they depend on without saying so.

    Returns those no server gave an answer for, and those that do not exist on the public servers."""
    answers: dict[str, bool] = {}
    for url, code in re.findall(r'Failed to fetch\s+url="([^"]+\.pom)"(?:\s+statusCode=(\d+))?', log):
        answers[url] = code.startswith("4")  # A definite "no". Anything else may be different next time.
    unanswered, unknown = set(), set()
    for group, name, version in re.findall(r"([\w.-]+):([\w.-]+):(\S+) was not found in local/remote", log):
        folder = f"/{group.replace('.', '/')}/{name}/{version}/"
        asked = [definite for url, definite in answers.items() if folder in url]
        # The last server is Maven Central, see trivy.yaml. It has no snapshots.
        failed = asked and not asked[-1] and not version.endswith("-SNAPSHOT")
        (unanswered if failed else unknown).add(f"{group}:{name}:{version}")
    return sorted(unanswered), sorted(unknown)


# ----------------------------------------------------------------- deciding
def identity(finding: dict) -> tuple:
    # No line number: moving old code around must not make it "new".
    return finding["category"], finding["id"], finding["path"], finding["title"]


def mark_existing(findings: list[dict], base: list[dict]) -> None:
    remaining = collections.Counter(identity(item) for item in base)
    for finding in findings:
        if remaining[identity(finding)] > 0:
            remaining[identity(finding)] -= 1
            finding["status"] = "existing"


def valid_exceptions(config: dict, policy: dict, today: dt.date) -> tuple[list[dict], list[str]]:
    valid, problems = [], []
    limit = policy.get("exceptions", {}).get("max_days", 90)
    for entry in config.get("exception", []):
        name = entry.get("id", "(no id)")
        missing = [key for key in ("id", "path", "reason", "owner", "created", "expires") if not entry.get(key)]
        if missing:
            problems.append(f"Exception {name} is ignored: missing {', '.join(missing)}.")
        elif entry["created"] > today or (entry["expires"] - entry["created"]).days > limit:
            problems.append(f"Exception {name} is ignored: it must start today or earlier and last at most {limit} days.")
        elif entry["expires"] < today:
            problems.append(f"Exception {name} expired on {entry['expires']}.")
        else:
            valid.append(entry)
    return valid, problems


def decide(findings: list[dict], policy: dict, exceptions: list[dict]) -> None:
    for finding in findings:
        rule = policy["gate"][finding["category"]]
        if finding.get("status") == "existing":
            continue
        if any(e["id"] == finding["id"] and fnmatch.fnmatchcase(finding["path"], e["path"]) for e in exceptions):
            finding["status"] = "accepted"
        elif LEVELS.index(finding["severity"]) < LEVELS.index(rule["block_at"]):
            finding["status"] = "reported"
        elif rule.get("fixable_only") and not finding["fixable"]:
            finding["status"] = "reported"
        else:
            finding["status"] = "blocking"


# ---------------------------------------------------------------- reporting
def md(text: object) -> str:
    """Paths and messages come from the code under test, so they are untrusted."""
    cleaned = re.sub(r"\s+", " ", str(text)).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return re.sub(r"([\\`|\[\]*_@#!])", lambda match: f"&#{ord(match[1])};", cleaned)


def table(findings: list[dict]) -> list[str]:
    lines = ["| Severity | Check | Where | Finding |", "|---|---|---|---|"]
    for item in findings[:MAX_LISTED]:
        where = f"{item['path']}:{item['line']}" if item["category"] != "image" else item["path"]
        lines.append(f"| {item['severity']} | {TITLES[item['category']]} | {md(where)} | "
                     f"{md(item['title'])} ({md(item['id'])}) |")
    if len(findings) > MAX_LISTED:
        lines.append(f"\n{len(findings) - MAX_LISTED} more in `findings.json`.")
    return lines


def render(findings: list[dict], errors: list[str], notes: list[str], args, categories: list[str]) -> str:
    blocking = [item for item in findings if item["status"] == "blocking"]
    others = [item for item in findings if item["status"] != "blocking"]
    if errors:
        verdict = "BLOCKED: a scan did not finish"
    elif blocking:
        verdict = f"BLOCKED: {len(blocking)} finding{'s' if len(blocking) != 1 else ''} to fix"
    else:
        verdict = "PASSED"
    lines = [f"## Security gate: {verdict}", "", f"`{args.mode}` scan, {args.seconds} seconds. " + (
        f"Compared with `{args.base[:12]}`: code findings that were already there do not block."
        if args.base else "Every finding counts, new or not."), ""]
    if args.timings:
        lines += [f"Time per step, in seconds and mostly in parallel: {args.timings}.", ""]
    lines += [f"- **Error:** {md(error)}" for error in errors] + [f"- **Note:** {md(note)}" for note in notes]
    lines += [*([""] if errors or notes else []), "| Check | Blocking | Reported only | Already there | Accepted |", "|---|---|---|---|---|"]
    for category in categories:
        count = collections.Counter(item["status"] for item in findings if item["category"] == category)
        lines.append(f"| {TITLES[category]} | {count['blocking']} | {count['reported']} | "
                     f"{count['existing']} | {count['accepted']} |")
    if blocking:
        lines += ["", "### Fix these to merge", "", *table(blocking)]
        if any(item["category"] == "secrets" for item in blocking):
            lines += ["", "A leaked secret must be **revoked**, not only deleted: it stays in the git history."]
    if others:
        lines += ["", "<details><summary>Not blocking</summary>", "", *table(others), "", "</details>"]
    return "\n".join(lines) + "\n"


def workflow_escape(text: object, prop: bool = False) -> str:
    value = str(text).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return value.replace(":", "%3A").replace(",", "%2C") if prop else value


def evaluate(args) -> int:
    policy = load_toml("policy.toml")
    reports = pathlib.Path(args.reports)
    findings, base, errors, notes, categories = [], [], [], [], []
    args.timings = ", ".join(
        f"{path.name} {path.read_text().split()[-1]}" for path in sorted((reports / "status").glob("*")))

    for scanner in args.expect.split(","):
        categories += ["dependencies", "iac"] if scanner == "trivy" else [scanner]
        status, sarif = reports / "status" / scanner, reports / "sarif" / f"{scanner}.sarif"
        try:
            if status.read_text().split()[0] != "ok":
                raise ValueError("the scanner failed, see its log")
            if scanner == "secrets":
                repair_merge_paths(sarif, reports / "tmp" / "tree", policy["scan"]["exclude"])
            warnings = sanitize(sarif, scanner)
            if warnings:
                notes.append(f"{scanner} could not read everything, {len(warnings)} "
                             f"problem{'s' if len(warnings) != 1 else ''}: {'; '.join(warnings[:5])}")
            findings += read_sarif(sarif, scanner)
            if args.base and scanner == "trivy":
                base += read_sarif(reports / "base" / "trivy.sarif", scanner)
        except (OSError, ValueError, KeyError, IndexError) as error:
            sarif.unlink(missing_ok=True)  # Never publish a report that could not be sanitized.
            errors.append(f"{scanner}: {error}")

    exceptions, problems = valid_exceptions(load_toml("exceptions.toml"), policy, dt.date.today())
    notes += problems
    changes = reports / "tmp" / "policy-changes.txt"
    if changes.exists() and (names := changes.read_text().splitlines()):
        notes.append(f"This change edits the pipeline or its policy, review it carefully: {', '.join(names[:10])}")

    if "trivy" in args.expect.split(",") and (names := unlocked(reports / "tmp" / "tree", policy["scan"]["exclude"])):
        notes.append("Dependencies NOT checked, because there is no lock file or exact version: "
                     f"{', '.join(names[:10])}")

    log = reports / "tmp" / "trivy.log"
    if log.exists():
        unanswered, unknown = java_lookups(log.read_text(encoding="utf-8", errors="replace"))
        if unanswered:
            errors.append("trivy: the Maven servers did not answer, so what these Java packages depend on was not "
                          f"checked. Run the scan again later: {', '.join(unanswered[:10])}")
        if unknown:
            notes.append("Java packages that are not on Maven Central. What they depend on is NOT checked: "
                         f"{', '.join(unknown[:10])}")

    mark_existing(findings, base)
    decide(findings, policy, exceptions)
    findings.sort(key=lambda item: (-LEVELS.index(item["severity"]), item["category"], item["path"], item["line"]))
    blocking = [item for item in findings if item["status"] == "blocking"]
    passed = not blocking and not errors

    report = render(findings, errors, notes, args, categories)
    (reports / "report.md").write_text(report, encoding="utf-8")
    (reports / "findings.json").write_text(json.dumps(
        {"passed": passed, "mode": args.mode, "errors": errors, "notes": notes, "findings": findings}, indent=2))
    # GitLab shows this format in the merge request.
    (reports / "gl-code-quality-report.json").write_text(json.dumps([{
        "description": f"{TITLES[item['category']]}: {item['title']}",
        "check_name": item["id"],
        "fingerprint": hashlib.sha256(repr((*identity(item), item["line"], index)).encode()).hexdigest(),
        "severity": {"critical": "blocker", "high": "critical", "medium": "major", "low": "minor"}[item["severity"]],
        "location": {"path": item["path"], "lines": {"begin": item["line"]}},
    } for index, item in enumerate(findings)]))

    print(report)
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as handle:
            handle.write(report)
    if os.environ.get("GITHUB_ACTIONS") == "true":
        for item in blocking[:10]:
            print(f"::error file={workflow_escape(item['path'], True)},line={item['line']},"
                  f"title={workflow_escape(item['id'], True)}::{workflow_escape(item['title'])}")
    return 0 if passed else 1


def print_policy(key: str) -> None:
    value = load_toml("policy.toml")
    for part in key.split("."):
        value = value[part]
    print("\n".join(value) if isinstance(value, list) else value)


def print_gitleaks_config() -> None:
    print("[extend]\nuseDefault = true")
    paths = [f"^(\\./)?{re.escape(path)}/" for path in load_toml("policy.toml")["scan"]["exclude"]]
    if paths:
        print("[[allowlists]]\ndescription = \"Paths excluded in policy.toml\"")
        print("paths = [" + ", ".join(f"'''{path}'''" for path in paths) + "]")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("policy").add_argument("key")
    commands.add_parser("gitleaks-config")
    run = commands.add_parser("evaluate")
    run.add_argument("--reports", required=True)
    run.add_argument("--mode", required=True)
    run.add_argument("--expect", required=True)
    run.add_argument("--base", default="")
    run.add_argument("--seconds", default="?")
    args = parser.parse_args()
    if args.command == "policy":
        print_policy(args.key)
    elif args.command == "gitleaks-config":
        print_gitleaks_config()
    else:
        return evaluate(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
