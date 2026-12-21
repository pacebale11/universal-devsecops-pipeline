#!/usr/bin/env python3
"""Show the gate's result as a Code Insights report on the pull request. Standard library only."""
import json
import os
import pathlib
import urllib.request

# Inside Pipelines this proxy adds the credentials, so no token is stored anywhere.
PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({"http": "http://localhost:29418"}))
BASE = "http://api.bitbucket.org/2.0/repositories/{BITBUCKET_REPO_FULL_NAME}/commit/{BITBUCKET_COMMIT}/reports"


def payloads(data: dict) -> tuple[dict, list[dict]]:
    blocking = [item for item in data["findings"] if item["status"] == "blocking"]
    details = f"{len(blocking)} blocking, {len(data['findings']) - len(blocking)} reported only."
    if data["errors"]:
        details = "A scan did not finish. " + details
    report = {
        "title": f"Security gate ({data['mode']})",
        "details": details + " The full report is in the pipeline artifacts.",
        "report_type": "SECURITY",
        "reporter": "universal-devsecops-pipeline",
        "result": "PASSED" if data["passed"] else "FAILED",
    }
    annotations = [{
        "external_id": f"finding-{index}",
        "annotation_type": "VULNERABILITY",
        "summary": f"{item['title']} ({item['id']})"[:450],
        "severity": item["severity"].upper(),
        "result": "FAILED" if item["status"] == "blocking" else "SKIPPED",
        "path": item["path"],
        "line": item["line"],
    } for index, item in enumerate(data["findings"][:100])]
    return report, annotations


def send(method: str, url: str, body: object) -> None:
    request = urllib.request.Request(url, json.dumps(body).encode(), {"Content-Type": "application/json"}, method=method)
    PROXY.open(request, timeout=30).close()


if __name__ == "__main__":
    result = json.loads(pathlib.Path("devsecops-reports/findings.json").read_text())
    report, annotations = payloads(result)
    url = BASE.format_map(os.environ) + f"/devsecops-{result['mode']}"
    send("PUT", url, report)
    if annotations:
        send("POST", url + "/annotations", annotations)
