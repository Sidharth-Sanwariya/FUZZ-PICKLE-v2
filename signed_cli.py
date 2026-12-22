import click
import os
import json
import sys
from datetime import datetime
from signed_bypass import scan_signed_models, check_signed_model

@click.command()
@click.option('--target', type=str, required=False, help='Path to the signed model directory.')
@click.option('--output', type=str, help='Custom output directory. Default: surface_history/signed_<timestamp>/')
@click.option('--benign', is_flag=True, help='Test benign signed models to measure FPR.')
@click.option('--json', 'json_output', is_flag=True, help='Output raw JSON instead of Markdown.')
@click.option('--fail-on-finding', is_flag=True, help='Exit with code 1 if findings are detected.')
@click.option('--example', is_flag=True, help='Show detailed help.')
def signed(target, output, benign, json_output, fail_on_finding, example):
    """Audit signed model artifacts for auto_map bypasses."""
    if example:
        print("[*] SIGNED COMMAND: Audits signed safetensors models for auto_map bypasses.")
        print("[*] Usage: python3 fuzzpickle.py signed --target test_signed_model")
        return

    if not target:
        print("[-] Error: --target is required.")
        return

    if not os.path.exists(target):
        print(f"[-] Error: Target {target} not found.")
        return

    if benign:
        from signed_bypass import check_signed_model_benign
        if os.path.exists(os.path.join(target, 'config.json')):
            findings = check_signed_model_benign(target)
        else:
            findings = []
    elif os.path.exists(os.path.join(target, 'config.json')):
        findings = check_signed_model(target)
    else:
        findings = []
        for model_name in os.listdir(target):
            model_path = os.path.join(target, model_name)
            if os.path.isdir(model_path):
                findings.extend(check_signed_model(model_path))

    if json_output:
        print(json.dumps(findings, indent=4))
        if fail_on_finding and any(f['severity'] == 'CRITICAL' for f in findings):
            sys.exit(1)
        return

    if not output:
        timestamp = datetime.now().strftime("%Y-%m-%d_%H%M")
        output = f"surface_history/signed_{timestamp}"

    os.makedirs(output, exist_ok=True)
    report_path = os.path.join(output, "report.md")

    report = []
    report.append(f"# FuzzPickle V2: Signed Artifact Audit\n")
    report.append(f"**Date:** {datetime.now().strftime('%Y-%m-%d %H:%M')}\n")
    report.append(f"**Target:** `{target}`\n")
    report.append(f"**Findings:** {len(findings)}\n")
    report.append("\n---\n")

    for f in findings:
        report.append(f"### {f['type']}\n")
        report.append(f"- **Severity:** {f['severity']}\n")
        report.append(f"- **Detail:** {f['detail']}\n\n")

    with open(report_path, "w") as f:
        f.write("\n".join(report))

    # Generate HTML
    html_path = report_path.replace(".md", ".html")
    try:
        with open("signed_template.html", "r") as f:
            html_template = f.read()
        html_content = html_template.replace("__DATE__", datetime.now().strftime("%Y-%m-%d %H:%M"))
        html_content = html_content.replace("__TARGET__", target)
        html_content = html_content.replace("__TOTAL__", str(len(findings)))
        html_content = html_content.replace("__DATA__", json.dumps(findings, indent=4))
        with open(html_path, "w") as f:
            f.write(html_content)
        print(f"[+] HTML report saved to {html_path}")
    except Exception as e:
        print(f"[-] Warning: Could not generate HTML report: {e}")

    print(f"[+] Report saved to {report_path}")

    if fail_on_finding and any(f['severity'] == 'CRITICAL' for f in findings):
        print(f"[!] Found CRITICAL findings. Exiting with code 1.")
        sys.exit(1)
