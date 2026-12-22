import os
import json
from datetime import datetime

def build_surface_report(findings, mode, target, output_path):
    report = []
    report.append(f"# FuzzPickle V2: {mode.capitalize()} Surface Audit\n")
    report.append(f"**Date:** {datetime.now().strftime('%Y-%m-%d %H:%M')}\n")
    report.append(f"**Target:** `{target}`\n")
    report.append(f"**Findings:** {len(findings)}\n")
    report.append("\n---\n")

    if not findings:
        report.append("## No injection payloads detected.\n")
    else:
        report.append("## Detected Injection Payloads\n")
        for f in findings:
            report.append(f"### `{f.get('target', 'unknown')}`\n")
            ftype = f.get('type') or f.get('matched_text') or f.get('pattern') or 'Prompt Injection'
            sev = f.get('severity') or 'HIGH'
            detail = f.get('detail') or f.get('context') or ''
            report.append(f"- **Type:** {ftype}\n")
            report.append(f"- **Severity:** {sev}\n")
            report.append(f"- **Detail:** {detail}\n")
            if 'payload' in f and f['payload']:
                report.append(f"- **Payload:** `{f['payload']}`\n")
            report.append("\n---\n")

    with open(output_path, "w") as f:
        f.write("\n".join(report))
    print(f"[+] Surface report generated: {output_path}")
