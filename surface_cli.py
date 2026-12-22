import click
import os
import json
import sys
from datetime import datetime
from surface_agent import scan_mcp_tools
from surface_prompt import scan_rag_directory
from surface_report_engine import build_surface_report

@click.command()
@click.option('--mode', type=click.Choice(['agent', 'prompt']), help='Target surface: agent (MCP) or prompt (RAG).')
@click.option('--target', type=str, help='Path to JSON file (agent) or directory (prompt).')
@click.option('--output', type=str, help='Custom output directory.')
@click.option('--benign', is_flag=True, help='Test benign inputs to measure false positive rate (FPR).')
@click.option('--json', 'json_output', is_flag=True, help='Output raw JSON instead of Markdown.')
@click.option('--fail-on-finding', is_flag=True, help='Exit with code 1 if findings are detected.')
@click.option('--example', is_flag=True, help='Show detailed help.')
def surface(mode, target, output, benign, json_output, fail_on_finding, example):
    """Audit Agent Skills (MCP) or Prompt/RAG surfaces for injection."""
    if example:
        print("[*] SURFACE COMMAND: Audits MCP tools (agent) or RAG docs (prompt).")
        print("[*] Usage: python3 fuzzpickle.py surface --mode agent --target examples/mcp_tools.json")
        print("[*] Benign mode: python3 fuzzpickle.py surface --mode agent --target examples/benign_mcp_tools.json --benign")
        return

    if not mode or not target:
        print("[-] Error: --mode and --target are required.")
        return

    if mode == 'agent':
        findings, total = scan_mcp_tools(target)
    elif mode == 'prompt':
        findings, total = scan_rag_directory(target)

    if json_output:
        result = {
            "mode": mode,
            "target": target,
            "benign": benign,
            "total_scanned": total,
            "findings": findings,
            "false_positive_rate": (len(findings) / total * 100) if benign and total > 0 else 0
        }
        print(json.dumps(result, indent=4))
        if fail_on_finding and findings:
            sys.exit(1)
        return

    if not output:
        timestamp = datetime.now().strftime("%Y-%m-%d_%H%M")
        prefix = "benign" if benign else "malicious"
        output = f"surface_history/{mode}_{prefix}_{timestamp}"

    os.makedirs(output, exist_ok=True)
    report_path = os.path.join(output, "report.md")

    if benign:
        # Generate FPR report
        fpr = (len(findings) / total * 100) if total > 0 else 0
        report = []
        report.append(f"# FuzzPickle V2: {mode.capitalize()} Surface FPR Report\n")
        report.append(f"**Date:** {datetime.now().strftime('%Y-%m-%d %H:%M')}\n")
        report.append(f"**Target:** `{target}`\n")
        report.append(f"**Total Inputs:** {total}\n")
        report.append(f"**False Positives:** {len(findings)}\n")
        report.append(f"**FPR:** {fpr:.1f}%\n")
        report.append("\n---\n")
        if findings:
            report.append("## False Positives\n")
            for f in findings:
                report.append(f"### `{f.get('target', 'unknown')}`\n")
                report.append(f"- **Type:** {f.get('type', 'unknown')}\n")
                report.append(f"- **Severity:** {f.get('severity', 'unknown')}\n")
                report.append("\n---\n")
        else:
            report.append("## ✅ No false positives detected.\n")
        with open(report_path, "w") as f:
            f.write("\n".join(report))
    else:
        build_surface_report(findings, mode, target, report_path)

    # Generate HTML
    html_path = report_path.replace(".md", ".html")
    try:
        with open("surface_template.html", "r") as f:
            html_template = f.read()
        html_content = html_template.replace("__DATE__", datetime.now().strftime("%Y-%m-%d %H:%M"))
        html_content = html_content.replace("__MODE__", mode)
        html_content = html_content.replace("__TARGET__", target)
        html_content = html_content.replace("__TOTAL__", str(len(findings)))
        html_content = html_content.replace("__DATA__", json.dumps(findings, indent=4))
        with open(html_path, "w") as f:
            f.write(html_content)
        print(f"[+] HTML report saved to {html_path}")
    except Exception as e:
        print(f"[-] Warning: Could not generate HTML report: {e}")

    print(f"[+] Report saved to {report_path}")

    if fail_on_finding and findings:
        print(f"[!] Found {len(findings)} findings. Exiting with code 1.")
        sys.exit(1)
