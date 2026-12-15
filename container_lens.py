#!/usr/bin/env python3
import argparse
import json
import re
import sys
from pathlib import Path


def finding(severity: str, path: str, evidence: str, recommendation: str) -> dict:
    return {
        "severity": severity,
        "path": path,
        "evidence": evidence,
        "recommendation": recommendation,
    }


def audit_dockerfile(path: Path) -> dict:
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    findings = []
    user_declared = False
    healthcheck_declared = False

    for line_number, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        location = f"{path}:{line_number}"
        instruction = stripped.split(None, 1)[0].upper()
        argument = stripped.split(None, 1)[1] if " " in stripped else ""

        if instruction == "FROM":
            image = argument.strip().split()[0]
            if image.endswith(":latest") or ":" not in image:
                findings.append(finding(
                    "medium",
                    location,
                    f"Unpinned base image: {image}",
                    "Pin the base image by an immutable digest or supported release tag.",
                ))
        elif instruction == "USER":
            user_declared = True
            if argument.strip().lower() in {"root", "0", "0:0"}:
                findings.append(finding(
                    "high",
                    location,
                    "Container declares root user",
                    "Run as a dedicated non-root UID and define a writable data volume explicitly.",
                ))
        elif instruction == "ADD":
            if re.search(r"https?://", argument, re.I):
                findings.append(finding(
                    "medium",
                    location,
                    "ADD copies a remote URL",
                    "Download artifacts outside the build, verify checksums, and copy local files.",
                ))
        elif instruction == "RUN":
            if re.search(r"curl\b.*\|.*(?:sh|bash)|wget\b.*\|.*(?:sh|bash)", argument, re.I):
                findings.append(finding(
                    "high",
                    location,
                    "RUN downloads and pipes content to a shell",
                    "Verify downloaded content, use pinned artifacts, and avoid executing remote scripts.",
                ))
            if re.search(r"\bsudo\b", argument, re.I):
                findings.append(finding(
                    "medium",
                    location,
                    "RUN uses sudo",
                    "Remove sudo from container builds and use the correct build stage user.",
                ))
        elif instruction == "HEALTHCHECK":
            healthcheck_declared = True

    if not user_declared:
        findings.append(finding(
            "low",
            str(path),
            "No USER instruction declared",
            "Declare an explicit non-root runtime user.",
        ))
    if not healthcheck_declared:
        findings.append(finding(
            "low",
            str(path),
            "No HEALTHCHECK instruction declared",
            "Add an application-level healthcheck for orchestration and monitoring.",
        ))

    score = 100
    score -= sum({"high": 15, "medium": 8, "low": 3}[item["severity"]] for item in findings)
    score = max(score, 0)
    return {"file": str(path), "score": score, "findings": findings}


def main() -> int:
    parser = argparse.ArgumentParser(description="Offline Dockerfile risk auditor.")
    parser.add_argument("files", nargs="+")
    parser.add_argument("--json", action="store_true", dest="as_json")
    args = parser.parse_args()

    reports = []
    try:
        for name in args.files:
            reports.append(audit_dockerfile(Path(name)))
    except OSError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1

    if args.as_json:
        print(json.dumps(reports, indent=2))
    else:
        for report in reports:
            print(f"{report['file']}: score {report['score']}/100")
            if not report["findings"]:
                print("  No risky patterns found")
            for item in report["findings"]:
                print(f"  [{item['severity']}] {item['path']} — {item['evidence']}")
                print(f"    {item['recommendation']}")
    return 1 if any(
        item["severity"] == "high"
        for report in reports
        for item in report["findings"]
    ) else 0


if __name__ == "__main__":
    raise SystemExit(main())
