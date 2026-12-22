import sys
import pathlib
import click
import os
import subprocess
import json
from datetime import datetime, timedelta
import shutil
from report_engine import build_report
from audit import run_scanner, main as audit_main
from cve_generator import generate_cve
from surface_cli import surface as surface_cmd
from signed_cli import signed

# ==========================================
# CUSTOM HELP MENU
# ==========================================
def print_custom_help():
    print("""
============================================================
 FUZZPICKLE V2: The AI Model Scanner Auditor
============================================================
Find blind spots, crashes, bypasses, and RCE in top AI scanners.

USAGE:
  python3 fuzzpickle.py [COMMAND] [OPTIONS]

COMMANDS:
  1. scan        Fuzz random files and test 15 custom parser payloads.
  2. attack      Test 15 real-world evasion techniques (auto_map, 7z, etc).
  3. benign      Run 62 benign files + real-world PoCs (FPR + RCE proof).
  4. report-cve  Generate a CVE-ready advisory for a confirmed bypass.
  5. surface     Audit Agent Skills (MCP) or Prompt/RAG for injection.
  6. signed      Audit signed models for auto_map bypasses.
  7. delete      Clean up old scan history to save disk space.
  8. demo        Run a quick 60-second demonstration.

HOW TO USE (Examples):
  - Run a basic fuzz scan of 100 files:
      python3 fuzzpickle.py scan --samples 100

  - Test the full 15-attack arsenal:
      python3 fuzzpickle.py attack --technique all

  - Run the benign corpus test (Priority 1 + 2):
      python3 fuzzpickle.py benign --corpus benign_corpus

  - Generate a CVE-ready advisory:
      python3 fuzzpickle.py report-cve --target PickleScan

  - Audit MCP tools for Tool Poisoning:
      python3 fuzzpickle.py surface --mode agent --target examples/mcp_tools.json

  - Audit RAG documents for Prompt Injection:
      python3 fuzzpickle.py surface --mode prompt --target examples/rag_docs/

  - Audit a signed model for auto_map bypasses:
      python3 fuzzpickle.py signed --target test_signed_model

  - Delete a specific old scan report:
      python3 fuzzpickle.py delete --id scan_2026-11-15_1030

WANT TO LEARN MORE?
  Use the --example flag on any command to see the exact CVEs,
  research papers, and bypass techniques we use.
""")

# ==========================================
# STYLED EXAMPLE FUNCTIONS
# ==========================================
def print_scan_examples():
    click.secho("\n============================================================", fg="cyan")
    click.secho("  FUZZPICKLE SCAN ARSENAL (15 Parser Logic Bypasses)", fg="cyan", bold=True)
    click.secho("============================================================\n", fg="cyan")
    click.secho("[01] STACK_GLOBAL Index 0 Bypass", bold=True)
    click.echo("     - Hides the dangerous function at position 0.\n")
    click.secho("[02] Exception-Directed Programming (EDP)", bold=True)
    click.echo("     - Triggers a parser crash to default to SAFE.\n")
    click.secho("[03] Magic Number Spoofing", bold=True)
    click.echo("     - Fakes the file header to blind the scanner.\n")
    click.secho("... and 12 more dynamic execution payloads.\n")

def print_attack_examples():
    click.secho("\n============================================================", fg="cyan")
    click.secho("  FUZZPICKLE ATTACK ARSENAL (15 Real-World Framework Attacks)", fg="cyan", bold=True)
    click.secho("============================================================\n", fg="cyan")
    click.secho("[01] 7z NullifAI Bypass", bold=True)
    click.echo("     - Compresses payload in 7z to skip ModelScan.\n")
    click.secho("[02] AutoMap SafeTensors", bold=True)
    click.echo("     - Model is safe, config.json executes remote code.\n")
    click.secho("[03] MLflow statsmodels", bold=True)
    click.echo("     - CVE-2026-96804. Bypasses pickle flags.\n")
    click.secho("... and 12 more framework bypasses.\n")

def print_benign_examples():
    click.secho("\n============================================================", fg="cyan")
    click.secho("  FUZZPICKLE BENIGN CORPUS TEST", fg="cyan", bold=True)
    click.secho("============================================================\n", fg="cyan")
    click.echo("Tests 62 benign files + 7 real-world malicious PoCs.")
    click.echo("Measures False Positive Rate (FPR) and proves RCE via sandbox.\n")
    click.secho("[01] FPR Measurement", bold=True)
    click.echo("     - Tests safe files to see if scanners crash or false-positive.\n")
    click.secho("[02] Real-World Bypass Detection", bold=True)
    click.echo("     - Feeds 7 malicious PoCs to see if scanners miss them.\n")
    click.secho("[03] RCE Proof", bold=True)
    click.echo("     - Loads missed payloads in sandbox to confirm execution.\n")
    click.secho("[*] SYNTAX:", bold=True)
    click.echo("  python3 fuzzpickle.py benign --corpus benign_corpus\n")
    click.secho("[*] FLAGS:", bold=True)
    click.echo("  --corpus PATH     Path to benign corpus directory (required)")
    click.echo("  --json            Output raw JSON instead of Markdown")
    click.echo("  --fail-on-finding Exit with code 1 if findings are detected\n")
    click.secho("[*] EXPECTED OUTPUT:", bold=True)
    click.echo("  scan_history/benign/benign_YYYY-MM-DD_HHMM/reports/report.md\n")

def print_cve_examples():
    click.secho("\n============================================================", fg="cyan")
    click.secho("  FUZZPICKLE CVE REPORT GENERATOR", fg="cyan", bold=True)
    click.secho("============================================================\n", fg="cyan")
    click.echo("Generates a CVE-ready Markdown advisory for confirmed scanner bypasses.")
    click.echo("Only includes files with EXECUTED proof (confirmed RCE).\n")
    click.secho("[*] SYNTAX:", bold=True)
    click.echo("  python3 fuzzpickle.py report-cve --target PickleScan\n")
    click.secho("[*] FLAGS:", bold=True)
    click.echo("  --scan-id ID   Scan ID to generate the CVE for (default: latest benign scan)")
    click.echo("  --target       Scanner to generate the CVE for (default: PickleScan)")
    click.echo("  --example      Show this help menu\n")
    click.secho("[*] EXPECTED OUTPUT:", bold=True)
    click.echo("  scan_history/cve/cve_report_PickleScan_YYYY-MM-DD.md\n")

# ==========================================
# CLI COMMANDS
# ==========================================
@click.group(invoke_without_command=True, add_help_option=False)
@click.option('--help', is_flag=True, help='Show the custom help menu.')
@click.pass_context
def cli(ctx, help):
    if help or ctx.invoked_subcommand is None:
        print_custom_help()

@click.command()
@click.option('--samples', type=int, help='Number of fuzz files to generate.')
@click.option('--mutators', default='all', help='Fuzzing technique.')
@click.option('--json', 'json_output', is_flag=True, help='Output raw JSON.')
@click.option('--example', is_flag=True, help='Show details about the 15 scan types.')
def scan(samples, mutators, json_output, example):
    """Fuzz files, scan them, and generate the report instantly."""
    if example:
        print_scan_examples()
        return
    if not samples:
        click.secho("[-] Error: --samples is required.", fg="red")
        return
    if samples > 5000:
        click.secho("[-] Error: Maximum sample limit is 5000.", fg="red")
        return
    if samples <= 0:
        click.secho("[-] Error: Samples must be greater than 0.", fg="red")
        return

    scan_id = datetime.now().strftime("scan_%Y-%m-%d_%H%M")
    scan_dir = os.path.join("scan_history", "scans", scan_id)
    report_dir = os.path.join(scan_dir, "reports")
    os.makedirs(report_dir, exist_ok=True)
    json_path = os.path.join(report_dir, "raw_data.json")
    report_path = os.path.join(report_dir, "report.md")

    click.echo(f"[*] Generating {samples} random fuzz files...")
    _ROOT = pathlib.Path(__file__).resolve().parent
    _FUZZER = _ROOT / "pickle-fuzzer" / "target" / "release" / "pickle-fuzzer"
    _FUZZ_OUT = _ROOT / "fuzz_output"
    _FUZZ_OUT.mkdir(parents=True, exist_ok=True)
    cmd = f'"{_FUZZER}" -d "{_FUZZ_OUT}" -s {samples} --mutators {mutators}'
    _res = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if _res.returncode != 0:
        click.echo(f"[!] Fuzzer failed: {_res.stderr.strip()}")

    click.echo("[*] Generating targeted parser bypass payloads...")
    subprocess.run([sys.executable, "scan_generator.py", "fuzz_files/scan_payloads"], check=True)

    click.echo("[*] Auditing random files against scanners...")
    subprocess.run([sys.executable, "audit.py", "fuzz_output", json_path], check=True)

    click.echo("[*] Auditing targeted payloads against scanners...")
    subprocess.run([sys.executable, "audit.py", "fuzz_files/scan_payloads", json_path + ".tmp"], check=True)

    with open(json_path, "r") as f:
        random_results = json.load(f)
    with open(json_path + ".tmp", "r") as f:
        targeted_results = json.load(f)
    with open(json_path, "w") as f:
        json.dump(random_results + targeted_results, f, indent=4)
    os.remove(json_path + ".tmp")

    if json_output:
        with open(json_path, "r") as f:
            print(json.dumps(json.load(f), indent=4))
        return

    click.echo("[*] Generating Markdown report...")
    vuln_count = build_report(json_path, report_path, scan_id)

    click.secho(f"\n=========================================", fg="green")
    click.secho(f" [SUCCESS] SCAN COMPLETE", fg="green", bold=True)
    click.secho(f"=========================================", fg="green")
    click.echo(f" Critical Blind Spots: {vuln_count}")
    click.echo(f" Scan ID: {scan_id}")
    click.echo(f" Report Saved: {report_path}")
    click.secho(f"=========================================\n", fg="green")

@click.command()
@click.option('--technique', type=click.Choice(['all', '7z', 'automap']), help='Real-world attack technique.')
@click.option('--json', 'json_output', is_flag=True, help='Output raw JSON.')
@click.option('--example', is_flag=True, help='Show details about the 15 attack types.')
def attack(technique, json_output, example):
    """Run specific real-world bypass techniques (V2)."""
    if example:
        print_attack_examples()
        return
    if not technique:
        click.secho("[-] Error: --technique is required.", fg="red")
        return

    attack_id = datetime.now().strftime(f"attack_{technique}_%Y-%m-%d_%H%M")
    attack_dir = os.path.join("scan_history", "attacks", attack_id)
    report_dir = os.path.join(attack_dir, "reports")
    os.makedirs(report_dir, exist_ok=True)
    json_path = os.path.join(report_dir, "raw_data.json")
    report_path = os.path.join(report_dir, "report.md")

    if technique == 'all':
        click.echo("[*] Generating the full 15-attack arsenal...")
        subprocess.run([sys.executable, "attack_generator.py", "fuzz_files/attack_payloads"], check=True)
        click.echo("[*] Auditing all 15 attacks against scanners...")
        subprocess.run([sys.executable, "attack_engine.py", "fuzz_files/attack_payloads", json_path], check=True)
        if not os.path.exists(json_path):
            click.secho("[-] Error: The attack engine failed.", fg="red", bold=True)
            return
    elif technique == '7z':
        click.echo("[-] Please use --technique all for now.")
        return

    if json_output:
        with open(json_path, "r") as f:
            print(json.dumps(json.load(f), indent=4))
        return

    click.echo("[*] Generating Markdown report...")
    try:
        vuln_count = build_report(json_path, report_path, attack_id)
    except Exception as e:
        click.secho(f"[-] Error generating report: {e}", fg="red", bold=True)
        return

    click.secho(f"\n=========================================", fg="green")
    click.secho(f" [SUCCESS] {technique.upper()} ATTACK COMPLETE", fg="green", bold=True)
    click.secho(f"=========================================", fg="green")
    click.echo(f" Critical Bypasses (RCE Confirmed): {vuln_count}")
    click.echo(f" Scan ID: {attack_id}")
    click.echo(f" Report Saved: {report_path}")
    click.secho(f"=========================================\n", fg="green")

@click.command()
@click.option('--corpus', type=str, help='Path to benign corpus directory.')
@click.option('--json', 'json_output', is_flag=True, help='Output raw JSON.')
@click.option('--fail-on-finding', is_flag=True, help='Exit with code 1 if findings are detected.')
@click.option('--example', is_flag=True, help='Show detailed help.')
def benign(corpus, json_output, fail_on_finding, example):
    """Run benign files to calculate FPR and prove RCE (Priority 1 & 2)."""
    if example:
        print_benign_examples()
        return
    if not corpus:
        click.secho("[-] Error: --corpus is required.", fg="red")
        return

    timestamp = datetime.now().strftime("%Y-%m-%d_%H%M")
    out_dir = f"scan_history/benign/benign_{timestamp}"
    os.makedirs(f"{out_dir}/reports", exist_ok=True)
    json_path = f"{out_dir}/reports/raw_data.json"
    report_path = f"{out_dir}/reports/report.md"

    click.echo(f"[*] Starting benign audit on {corpus}...")
    audit_main(corpus, json_path)

    if json_output:
        with open(json_path, "r") as f:
            print(json.dumps(json.load(f), indent=4))
        return

    click.echo("[*] Generating Markdown report...")
    from report_engine_benign import build_benign_report
    build_benign_report(json_path, report_path, f"benign_{timestamp}")

    click.secho(f"\n=========================================", fg="green")
    click.secho(f" [SUCCESS] BENIGN AUDIT COMPLETE", fg="green", bold=True)
    click.secho(f"=========================================", fg="green")
    click.echo(f" Scan ID: benign_{timestamp}")
    click.echo(f" Report Saved: {report_path}")
    click.secho(f"=========================================\n", fg="green")

    if fail_on_finding:
        with open(json_path, "r") as f:
            results = json.load(f)
        bypasses = [r for r in results if 'malicious_pocs' in r.get('file', '') and r.get('execution_proof') == 'EXECUTED']
        if bypasses:
            click.secho(f"[!] Found {len(bypasses)} confirmed RCEs. Exiting with code 1.", fg="red")
            sys.exit(1)

@click.command()
@click.option('--scan-id', type=str, help='The scan ID to generate the CVE for.')
@click.option('--target', type=str, default='PickleScan', help='The scanner to generate the CVE for.')
@click.option('--example', is_flag=True, help='Show detailed help.')
def report_cve(scan_id, target, example):
    """Generate a CVE-ready advisory for a confirmed scanner bypass."""
    if example:
        print_cve_examples()
        return
    generate_cve(scan_id, target)

@click.command()
@click.option('--id', help='Delete a specific scan by folder ID.')
@click.option('--older-than', type=int, help='Delete reports older than X days.')
@click.option('--all', 'delete_all', is_flag=True, help='Delete ALL scan history.')
@click.option('--example', is_flag=True, help='Show detailed help.')
def delete(id, older_than, delete_all, example):
    """Delete old scan and attack reports to free up disk space."""
    if example:
        click.secho("\n============================================================", fg="cyan")
        click.secho("  FUZZPICKLE DELETE COMMAND", fg="cyan", bold=True)
        click.secho("============================================================\n", fg="cyan")
        click.echo("Deletes old scan/attack history from scan_history/.\n")
        click.secho("[*] SYNTAX:", bold=True)
        click.echo("  python3 fuzzpickle.py delete --older-than 7")
        click.echo("  python3 fuzzpickle.py delete --id scan_2026-11-15_1030")
        click.echo("  python3 fuzzpickle.py delete --all\n")
        return

    flags_used = sum([bool(id), bool(older_than), bool(delete_all)])
    if flags_used == 0:
        click.secho("[-] Error: You must provide --id, --older-than, or --all.", fg="red")
        return
    if flags_used > 1:
        click.secho("[-] Error: Please use only one delete method at a time.", fg="red")
        return

    if id:
        found = False
        for category in ["scans", "attacks", "benign", "cve", "surface"]:
            path = os.path.join("scan_history", category, id)
            if os.path.exists(path):
                shutil.rmtree(path)
                click.secho(f"[+] Deleted: {path}", fg="green")
                found = True
        if not found:
            click.secho(f"[-] Error: Folder '{id}' not found.", fg="red")

    elif older_than:
        cutoff_date = datetime.now() - timedelta(days=older_than)
        deleted_count = 0
        for category in ["scans", "attacks", "benign", "cve", "surface"]:
            base_dir = os.path.join("scan_history", category)
            if not os.path.exists(base_dir): continue
            for folder in os.listdir(base_dir):
                folder_path = os.path.join(base_dir, folder)
                if not os.path.isdir(folder_path): continue
                try:
                    date_str = folder.split("_")[1]
                    folder_date = datetime.strptime(date_str, "%Y-%m-%d")
                    if folder_date < cutoff_date:
                        shutil.rmtree(folder_path)
                        deleted_count += 1
                except (IndexError, ValueError):
                    continue
        click.secho(f"[+] Deleted {deleted_count} reports older than {older_than} days.", fg="green")

    elif delete_all:
        click.secho(f"⚠️  WARNING: This will permanently delete ALL history!", fg="yellow", bold=True)
        if click.confirm("Are you sure?"):
            deleted_count = 0
            for category in ["scans", "attacks", "benign", "cve", "surface"]:
                base_dir = os.path.join("scan_history", category)
                if not os.path.exists(base_dir): continue
                for folder in os.listdir(base_dir):
                    folder_path = os.path.join(base_dir, folder)
                    if os.path.isdir(folder_path):
                        shutil.rmtree(folder_path)
                        deleted_count += 1
            click.secho(f"[+] Deleted all {deleted_count} history folders.", fg="green")

cli.add_command(scan)
cli.add_command(attack)
cli.add_command(benign)
cli.add_command(report_cve)
cli.add_command(surface_cmd)
cli.add_command(delete)

cli.add_command(signed)

if __name__ == '__main__':
    try:
        cli()
    except KeyboardInterrupt:
        click.secho("\n\n[!] Scan interrupted by user.", fg="yellow", bold=True)
        sys.exit(0)
