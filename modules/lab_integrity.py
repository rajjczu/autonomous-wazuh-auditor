#!/usr/bin/env python3

import json
import subprocess
import sys
from pathlib import Path
from datetime import datetime, timezone

VERSION = "2.4.2"

BASE = Path("/opt/wazuh-auditor")
REPORT = BASE / "reports/lab-integrity-latest.json"

SSH = [
    "ssh",
    "-i", "/etc/wazuh-auditor/ssh/lab_ed25519",
    "-o", "BatchMode=yes",
    "-o", "IdentitiesOnly=yes",
    "-o", "StrictHostKeyChecking=yes",
    "-o", "UserKnownHostsFile=/etc/wazuh-auditor/ssh/lab_known_hosts",
    "-o", "ConnectTimeout=10",
    "-o", "ServerAliveInterval=10",
    "-o", "ServerAliveCountMax=3",
    "root@192.0.2.44"
]

MANIFEST_CODE = r'''
import hashlib
import json
import xml.etree.ElementTree as ET
from pathlib import Path

base = Path("/var/ossec")

directories = [
    "ruleset",
    "etc/rules",
    "etc/decoders",
    "etc/lists"
]

files = {}
errors = []

for directory in directories:
    root = base / directory

    if not root.is_dir():
        errors.append("Missing directory: " + directory)
        continue

    for p in sorted(root.rglob("*")):
        if p.is_symlink():
            errors.append("Symlink: " + str(p))
            continue

        if not p.is_file():
            continue

        try:
            digest = hashlib.sha256()

            with p.open("rb") as f:
                for chunk in iter(
                    lambda: f.read(65536), b""
                ):
                    digest.update(chunk)

            files[str(p.relative_to(base))] = {
                "sha256": digest.hexdigest(),
                "size": p.stat().st_size
            }

        except OSError as e:
            errors.append(str(e))

try:
    config = (base / "etc/ossec.conf").read_text()

    root = ET.fromstring(
        "<wrapper>" + config + "</wrapper>"
    )

    sections = root.findall("./ossec_config/ruleset")

    if not sections:
        raise ValueError("Missing ruleset section")

    for section in sections:
        for node in section.iter():
            if node.text and not node.text.strip():
                node.text = None
            if node.tail and not node.tail.strip():
                node.tail = None

    data = "".join(
        ET.tostring(s, encoding="unicode")
        for s in sections
    ).encode()

    ruleset_hash = hashlib.sha256(data).hexdigest()

except Exception as e:
    errors.append(str(e))
    ruleset_hash = None

print(json.dumps({
    "files": files,
    "ruleset_hash": ruleset_hash,
    "errors": errors
}))
'''


def manifest(remote=False):
    command = SSH + ["python3 -"] if remote else [
        "python3", "-"
    ]

    p = subprocess.run(
        command,
        input=MANIFEST_CODE,
        text=True,
        capture_output=True,
        timeout=300
    )

    if p.returncode != 0:
        raise RuntimeError(p.stderr)

    return json.loads(p.stdout)


def main():
    report = {
        "version": VERSION,
        "time": datetime.now(timezone.utc).isoformat(),
        "status": "HOLD",
        "deployment_allowed": False
    }

    try:
        local = manifest()
        remote = manifest(remote=True)

        a = local["files"]
        b = remote["files"]

        missing = sorted(set(a) - set(b))
        extra = sorted(set(b) - set(a))

        changed = sorted(
            name for name in set(a) & set(b)
            if a[name] != b[name]
        )

        ruleset_match = (
            local["ruleset_hash"] is not None
            and local["ruleset_hash"]
            == remote["ruleset_hash"]
        )

        report.update({
            "production_files": len(a),
            "sandbox_files": len(b),
            "identical_files": len(set(a) & set(b))
                - len(changed),
            "missing": missing,
            "extra": extra,
            "changed": changed,
            "ruleset_match": ruleset_match,
            "production_errors": local["errors"],
            "sandbox_errors": remote["errors"],
            "production_manifest": local,
            "sandbox_manifest": remote
        })

        if local["errors"] or remote["errors"]:
            report["status"] = "FAIL"

        elif missing or extra or changed or not ruleset_match:
            report["status"] = "DRIFT"

        else:
            report["status"] = "PASS"

    except Exception as e:
        report["status"] = "FAIL"
        report["error"] = str(e)

    REPORT.parent.mkdir(parents=True, exist_ok=True)

    temp = REPORT.with_suffix(".tmp")
    temp.write_text(json.dumps(
        report, indent=2, ensure_ascii=False
    ))
    temp.chmod(0o600)
    temp.replace(REPORT)

    summary = {
        k: v for k, v in report.items()
        if k not in (
            "production_manifest",
            "sandbox_manifest"
        )
    }

    print(json.dumps(summary, indent=2))

    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
