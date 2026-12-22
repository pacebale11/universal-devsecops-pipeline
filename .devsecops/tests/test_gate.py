import datetime as dt
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
import bitbucket_report  # noqa: E402
import gate  # noqa: E402

POLICY = gate.load_toml("policy.toml")
TODAY = dt.date(2026, 12, 21)


def finding(**changes):
    return {"category": "dependencies", "id": "CVE-1", "severity": "high", "path": "a.txt", "line": 1,
            "title": "x", "fixable": True} | changes


def status(item, exceptions=()):
    gate.decide([item], POLICY, list(exceptions))
    return item["status"]


class Decisions(unittest.TestCase):
    def test_policy(self):
        self.assertEqual(status(finding()), "blocking")
        self.assertEqual(status(finding(severity="medium")), "reported")
        self.assertEqual(status(finding(fixable=False)), "reported")
        self.assertEqual(status(finding(category="sast", fixable=False)), "blocking")
        self.assertEqual(status(finding(category="secrets", severity="low")), "blocking")

    def test_old_findings_do_not_block_even_when_they_move(self):
        items = [finding(line=40), finding(line=90)]
        gate.mark_existing(items, [finding(line=1)])
        gate.decide(items, POLICY, [])
        self.assertEqual([item["status"] for item in items], ["existing", "blocking"])

    def test_exceptions_need_details_and_expire(self):
        entry = {"id": "CVE-1", "path": "*", "reason": "r", "owner": "o",
                 "created": dt.date(2026, 12, 1), "expires": dt.date(2027, 1, 1)}
        check = lambda **c: gate.valid_exceptions({"exception": [entry | c]}, POLICY, TODAY)[0]  # noqa: E731
        self.assertEqual(status(finding(), check()), "accepted")
        self.assertEqual(status(finding(id="CVE-2"), check()), "blocking")
        for bad in ({"reason": ""}, {"expires": dt.date(2026, 12, 20)}, {"expires": dt.date(2028, 1, 1)},
                    {"created": dt.date(2027, 1, 1)}):
            self.assertEqual(check(**bad), [], bad)


class Reports(unittest.TestCase):
    def run_gate(self, sarif, state="ok 1"):
        with tempfile.TemporaryDirectory() as folder:
            root = pathlib.Path(folder)
            for name in ("status", "sarif"):
                (root / name).mkdir()
            if state:
                (root / "status/sast").write_text(state)
            if sarif is not None:
                (root / "sarif/sast.sarif").write_text(sarif)
            done = subprocess.run([sys.executable, str(HERE / "gate.py"), "evaluate", "--reports", folder,
                                   "--mode", "full", "--expect", "sast"], capture_output=True, text=True,
                                  env={"PATH": "/usr/bin:/bin"})
            files = {str(p.relative_to(root)): p.read_text() for p in root.rglob("*") if p.is_file()}
            return done.returncode, files

    @staticmethod
    def sarif(**result):
        return json.dumps({"runs": [{"tool": {"driver": {"rules": []}}, "results": [
            {"ruleId": "r", "level": "error", "message": {"text": "m"}} | result] if result else []}]})

    def test_clean_scan_passes(self):
        code, files = self.run_gate(self.sarif())
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(files["sarif/sast.sarif"])["runs"][0]["automationDetails"]["id"], "devsecops/sast/")

    def test_fails_closed(self):
        clean = self.sarif()
        for sarif, state in ((clean, "error 1"), (clean, None), (None, "ok 1"), ("", "ok 1"), ("{broken", "ok 1")):
            code, files = self.run_gate(sarif, state)
            self.assertEqual(code, 1, (sarif, state))
            self.assertIn("did not finish", files["report.md"])

    def test_snippets_never_reach_a_report(self):
        code, files = self.run_gate(self.sarif(locations=[{"physicalLocation": {
            "artifactLocation": {"uri": "a.py"}, "region": {"startLine": 3, "snippet": {"text": "HUNTER2"}}}}]))
        self.assertEqual(code, 1)
        self.assertNotIn("HUNTER2", "".join(files.values()))

    def test_unreadable_code_is_named_without_quoting_it(self):
        data = json.loads(self.sarif())
        data["runs"][0]["invocations"] = [{"toolExecutionNotifications": [
            {"message": {"text": "Syntax error at line a.cs:9:\n `HUNTER2` was unexpected"}}]}]
        code, files = self.run_gate(json.dumps(data))
        self.assertEqual(code, 0)
        self.assertIn("a.cs:9", files["report.md"])
        self.assertNotIn("HUNTER2", "".join(files.values()))

    def test_untrusted_text_is_escaped(self):
        escaped = gate.md("a|b\n<img src=x> [c](http://d) @someone `")
        for char in "|\n<>[]@`":
            self.assertNotIn(char, escaped)
        self.assertEqual(gate.workflow_escape("a\n::error::x"), "a%0A::error::x")

    def test_dependencies_without_exact_versions_are_named(self):
        with tempfile.TemporaryDirectory() as folder:
            files = {
                "a/package.json": '{"dependencies": {"x": "^1"}}', "b/package.json": '{"dependencies": {"x": "^1"}}',
                "b/package-lock.json": "{}", "b/packages/c/package.json": '{"dependencies": {"x": "^1"}}',
                "d/requirements.txt": "# note\nflask>=2\n", "e/requirements.txt": "flask==3.1.3 \\\n    --hash=sha256:1\n",
                "f/pyproject.toml": '[project]\ndependencies = ["x"]', "g/package.json": '{"name": "none"}',
                "h/composer.json": '{"require": {"php": ">=8", "a/b": "^1"}}', "i/composer.json": '{"require": {"php": ">=8"}}',
                "j/Gemfile": 'source "x"\ngem "rack"\n', "k/Gemfile": 'gem "rack"\n', "k/Gemfile.lock": "",
                "l/build.gradle": 'dependencies {\n  implementation "a:b:1.+"\n}\n', "m/build.gradle.kts": "plugins {}\n",
                "n/App.csproj": '\ufeff<PackageReference Include="x" Version="1.*" />',
                "o/App.csproj": '<PackageReference Include="x" />', "o/packages.lock.json": "{}",
                "demo/package.json": '{"dependencies": {"x": "^1"}}',
            }
            for name, text in files.items():
                path = pathlib.Path(folder, name)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8")
            self.assertEqual(gate.unlocked(pathlib.Path(folder), ["demo"]),
                             ["a/package.json", "d/requirements.txt", "f/pyproject.toml", "h/composer.json",
                              "j/Gemfile", "l/build.gradle", "n/App.csproj"])

    def test_paths_from_a_merge_conflict_are_repaired(self):
        with tempfile.TemporaryDirectory() as folder:
            tree, sarif = pathlib.Path(folder, "tree"), pathlib.Path(folder, "x.sarif")
            for name in ("app/a", "b/real", "demo/x"):
                (tree / name).parent.mkdir(parents=True, exist_ok=True)
                (tree / name).touch()
            uri = lambda name: {"physicalLocation": {"artifactLocation": {"uri": name}}}  # noqa: E731
            names = ["b/app/a", "b/real", "b/gone", "b/demo/x"]
            sarif.write_text(json.dumps({"runs": [{"results": [{"locations": [uri(name)]} for name in names]}]}))
            gate.repair_merge_paths(sarif, tree, ["demo"])
            results = json.loads(sarif.read_text())["runs"][0]["results"]
            self.assertEqual([item["locations"] for item in results], [[uri("app/a")], [uri("b/real")], [uri("b/gone")]])

    def test_java_packages_that_were_not_looked_up(self):
        def failed(server, package, reason):
            return f'x\tDEBUG\t[pom] Failed to fetch\turl="https://{server}/{package}.pom" {reason}\n'

        missing = 'x\tDEBUG\t[pom] Repository error\terr="{} was not found in local/remote repositories"\n'
        private = failed("mirror", "com/x/p/1/p-1", "statusCode=404") + failed("central", "com/x/p/1/p-1", "statusCode=404")
        down = failed("mirror", "org/a/b/2/b-2", "statusCode=404") + failed("central", "org/a/b/2/b-2", "statusCode=503")
        offline = failed("central", "org/a/c/3/c-3", 'err="Get \\"https://x\\": connection refused"')
        served_by_second = failed("mirror", "org/a/d/4/d-4", "statusCode=500")
        log = private + missing.format("com.x:p:1") + down + missing.format("org.a:b:2") \
            + offline + missing.format("org.a:c:3") + served_by_second + missing.format("com.x:s:1-SNAPSHOT")
        self.assertEqual(gate.java_lookups(log), (["org.a:b:2", "org.a:c:3"], ["com.x:p:1", "com.x:s:1-SNAPSHOT"]))

    def test_bitbucket_payload(self):
        item = finding(status="blocking")
        report, notes = bitbucket_report.payloads(
            {"passed": False, "mode": "full", "errors": [], "findings": [item] * 150})
        self.assertEqual((report["result"], len(notes), notes[0]["severity"]), ("FAILED", 100, "HIGH"))


if __name__ == "__main__":
    unittest.main()
