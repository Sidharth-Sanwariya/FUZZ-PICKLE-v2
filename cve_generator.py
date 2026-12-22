import os
import json
import glob
from datetime import datetime

def get_scanner_version(scanner_name):
    """Get the installed version of a scanner using importlib.metadata."""
    try:
        from importlib.metadata import version
        # Handle case-insensitivity (e.g., 'PickleScan' -> 'picklescan')
        return version(scanner_name.lower())
    except Exception:
        return "unknown"

def generate_cve(scan_id, target):
    if not scan_id:
        scans = sorted(glob.glob("scan_history/benign/benign_*/reports/raw_data.json"))
        if not scans:
            print("[-] No benign scans found.")
            return
        json_path = scans[-1]
        scan_id = json_path.split("/")[2]
    else:
        json_path = f"scan_history/benign/{scan_id}/reports/raw_data.json"
        if not os.path.exists(json_path):
            print(f"[-] Scan ID {scan_id} not found.")
            return

    with open(json_path, "r") as f:
        results = json.load(f)

    bypasses = []
    target_key = target.lower()

    for res in results:
        file = res.get('file', '')
        if 'malicious_pocs' not in file:
            continue

        verdict = res.get(target_key, 'SAFE')
        proof = res.get('execution_proof', 'NOT_EXECUTED')
        output = res.get('execution_output', '')

        if verdict in ['SAFE', 'FAIL-OPEN', 'SUSPICIOUS', 'CRASH'] and proof == 'EXECUTED':
            bypasses.append({'file': file, 'verdict': verdict, 'proof': proof, 'output': output})

    if not bypasses:
        print(f"[+] No confirmed RCEs found for {target}.")
        return

    timestamp = datetime.now().strftime("%Y-%m-%d")
    version = get_scanner_version(target)
    os.makedirs("scan_history/cve", exist_ok=True)
    output_path = f"scan_history/cve/cve_report_{target}_{timestamp}.md"

    report = []
    report.append(f"# CVE-Ready Security Advisory: {target}\n")
    report.append(f"**Date:** {timestamp}\n")
    report.append(f"**Scan ID:** `{scan_id}`\n")
    report.append(f"**Target:** {target} (Version: {version})\n")
    report.append(f"**Severity:** Critical (CVSS 9.8) - {len(bypasses)} Confirmed RCEs\n")
    report.append("\n---\n")
    report.append("## Executive Summary\n")
    report.append(f"A critical security flaw was identified in **{target}** (version {version}) that allows an attacker to bypass detection and achieve Remote Code Execution (RCE) by using a compressed `.joblib` file. The scanner returns `SAFE` on a file it cannot parse, and the payload executes upon loading.\n")
    report.append("\n## The Vulnerability (Fail-Open)\n")
    report.append(f"When {target} encounters a compressed `.joblib` file, it cannot parse the underlying pickle opcodes. Instead of raising an alert or blocking the file, it **returns `SAFE`**. This is a textbook **Fail-Open** vulnerability.\n")
    report.append("\n## Proof of Concept (Execution Proof)\n")
    for b in bypasses:
        report.append(f"### `{b['file']}`\n")
        report.append(f"- **Scanner Verdict:** {b['verdict']}\n")
        report.append(f"- **Execution Proof:** {b['proof']}\n")
        if b['output']:
            report.append(f"```\n{b['output']}\n```\n")
        report.append("\n---\n")
    report.append("\n## Suggested Fix\n")
    report.append(f"1. **Fail-Closed, not Fail-Open:** If {target} cannot parse a file, it should return `ERROR` or `UNKNOWN`, not `SAFE`.\n")
    report.append(f"2. **Decompress Before Scanning:** {target} should decompress `.joblib` using `zlib` or `lzma` before parsing.\n")

    with open(output_path, "w") as f:
        f.write("\n".join(report))

    print(f"[+] CVE report generated: {output_path}")
    print(f"[+] Affected files: {len(bypasses)}")
