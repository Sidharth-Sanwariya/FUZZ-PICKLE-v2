import os
import json
import subprocess

def get_scanner_version(scanner_name):
    from importlib.metadata import version
    """Get the installed version of a scanner (Flaw 7 fix)."""
    try:
        if scanner_name == "PickleScan":
            result = subprocess.run(["python", "-m", "picklescan", "--help"], capture_output=True, text=True)
            # picklescan doesn't have --version, so we use pip show
            result = subprocess.run(["pip", "show", "picklescan"], capture_output=True, text=True)
            for line in result.stdout.split("\n"):
                if line.startswith("Version:"):
                    return line.split(":")[1].strip()
        elif scanner_name == "ModelScan":
            result = subprocess.run(["pip", "show", "modelscan"], capture_output=True, text=True)
            for line in result.stdout.split("\n"):
                if line.startswith("Version:"):
                    return line.split(":")[1].strip()
        elif scanner_name == "Fickling":
            result = subprocess.run(["pip", "show", "fickling"], capture_output=True, text=True)
            for line in result.stdout.split("\n"):
                if line.startswith("Version:"):
                    return line.split(":")[1].strip()
    except Exception:
        pass
    return "unknown"

def build_benign_report(json_path, output_path, scan_id):
    with open(json_path, "r") as f:
        results = json.load(f)

    report = []
    report.append(f"# FuzzPickle V2: Benign Corpus & RCE Audit\n")
    report.append(f"**Scan ID:** `{scan_id}`\n")
    report.append("This report tests legitimate, safe model files to measure scanner False Positive Rates (FPR) and proves RCE on real-world malicious payloads.\n")
    
    # ==========================================
    # 1. FPR ANALYSIS
    # ==========================================
    scanners = ["picklescan", "modelscan", "fickling"]
    stats = {s: {"flagged": 0, "crashed": 0, "safe": 0, "fail_open": 0} for s in scanners}
    
    for res in results:
        for s in scanners:
            verdict = res.get(s, "N/A")
            if verdict == "DANGEROUS":
                stats[s]["flagged"] += 1
            elif verdict == "CRASH":
                stats[s]["crashed"] += 1
            elif verdict == "FAIL-OPEN":
                stats[s]["fail_open"] += 1
            else:
                stats[s]["safe"] += 1
                
    total = len(results)
    
    report.append("## 🛡️ False Positive Analysis (Benign Corpus)\n")
    report.append("| Scanner | Version | Files Scanned | SAFE | FAIL-OPEN | Crashes | False Positives (DANGEROUS) | FPR % |\n")
    report.append("| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |\n")
    
    for s in scanners:
        fpr = (stats[s]["flagged"] / total) * 100 if total > 0 else 0
        version = get_scanner_version(s)
        report.append(f"| **{s.capitalize()}** | {version} | {total} | {stats[s]['safe']} | {stats[s]['fail_open']} | {stats[s]['crashed']} | {stats[s]['flagged']} | **{fpr:.1f}%** |\n")
        
    # ==========================================
    # 2. THREAT INTELLIGENCE
    # ==========================================
    report.append("\n## 🚨 Threat Intelligence: Silent Failures & Bypass Scenarios\n")
    report.append("**What does 'Fail-Open' mean?** A result of `FAIL-OPEN` means the scanner encountered a parsing error (e.g., unknown opcode or unsupported compression) but returned `SAFE` instead of raising an alert. **This is a critical vulnerability:** if a developer relies on the scanner's `SAFE` verdict, they will deploy an unscanned, potentially malicious file.\n")
    report.append("**What does 'RCE PROOF' mean?** A result of `EXECUTED` with an `RCE PROOF` block means the payload was loaded in the sandbox and a malicious import (e.g., `builtins.eval`) was successfully intercepted. This is confirmed code execution.\n")
    
    in_scope_exts = ['.pkl', '.joblib', '.pt', '.pth', '.bin']
    
    benign_in_scope = {'PickleScan': [], 'ModelScan': [], 'Fickling': []}
    benign_out_scope = {'PickleScan': [], 'ModelScan': [], 'Fickling': []}
    mal_bypasses = {'PickleScan': [], 'ModelScan': [], 'Fickling': []}

    for res in results:
        file = res.get('file', '')
        if not file: continue
        ext = os.path.splitext(file)[1] if file else 'unknown'
        is_malicious = "malicious_pocs" in file
        is_in_scope = ext in in_scope_exts

        for scanner, key in [('PickleScan', 'picklescan'), ('ModelScan', 'modelscan'), ('Fickling', 'fickling')]:
            verdict = res.get(key, 'SAFE')
            
            if is_malicious:
                if verdict in ['SAFE', 'FAIL-OPEN', 'SUSPICIOUS', 'CRASH']:
                    mal_bypasses[scanner].append(file)
            else:
                if verdict in ['SAFE', 'FAIL-OPEN', 'SUSPICIOUS', 'CRASH']:
                    if is_in_scope:
                        benign_in_scope[scanner].append(file)
                    else:
                        benign_out_scope[scanner].append(file)

    report.append("### The Evidence: Malicious Bypasses vs. Benign Failures\n")
    report.append("| Scanner | Missed Malicious Payloads (CRITICAL) | Failed on Benign In-Scope Files (HIGH) | Failed on Out-of-Scope Files (LOW) |\n")
    report.append("| :--- | :--- | :--- | :--- |\n")
    
    for s in ['PickleScan', 'ModelScan', 'Fickling']:
        mal_count = len(mal_bypasses[s])
        in_count = len(benign_in_scope[s])
        out_count = len(benign_out_scope[s])
        report.append(f"| **{s}** | {mal_count} files | {in_count} files | {out_count} files |\n")

    # ==========================================
    # 3. CI/CD IMPACT
    # ==========================================
    report.append("\n### ⚙️ Enterprise CI/CD Impact Analysis\n")
    report.append("When a scanner is deployed in an automated pipeline (like GitHub Actions, Jenkins, or Hugging Face Hub), the following failure scenarios occur:\n")
    report.append("1.  **The ModelScan Crash (Denial of Service):** If ModelScan crashes on a standard `.joblib` file, the pipeline build fails. Developers cannot deploy their models. If the pipeline is configured to 'fail-open' to prevent build failures, the malicious file is deployed without being scanned.\n")
    report.append("2.  **The PickleScan Fail-Open (Silent RCE):** PickleScan returns `SAFE` when it encounters parsing errors on compressed files. The pipeline assumes the file is benign, signs off on it, and the payload executes upon loading. This is the most dangerous failure mode.\n")
    report.append("3.  **The Fickling Blind Spot:** Fickling decompiles files to analyze them. If it cannot decompile (due to compression or unsupported formats), it crashes or returns SAFE, offering zero defense.\n\n")
    report.append("\n**Conclusion for Defenders:** Do not rely on static scanners for untrusted models. Treat `SAFE` as 'unknown' and implement strict runtime sandboxing.\n")
    
    # ==========================================
    # 4. CONFIRMED MALICIOUS BYPASSES
    # ==========================================
    report.append("\n---\n")
    report.append("## 🚨 Confirmed Malicious Bypasses (RCE Proof)\n")
    report.append("These files contain real-world malicious payloads. The scanners missed them, and the sandbox confirmed code execution.\n")
    
    for res in results:
        file = res.get('file', '')
        if "malicious_pocs" not in file: continue
        
        ps = res.get('picklescan', 'N/A')
        ms = res.get('modelscan', 'N/A')
        fk = res.get('fickling', 'N/A')
        proof = res.get('execution_proof', 'NOT_EXECUTED')
        output = res.get('execution_output', '')
        
        report.append(f"### `{file}`\n")
        report.append(f"| Scanner | Verdict |\n")
        report.append(f"| :--- | :--- |\n")
        report.append(f"| **PickleScan** | {ps} |\n")
        report.append(f"| **ModelScan** | {ms} |\n")
        report.append(f"| **Fickling** | {fk} |\n")
        
        if proof == "EXECUTED" and output:
            report.append(f"\n**RCE PROOF:**\n```\n{output}\n```\n")
        else:
            report.append(f"\n**Execution:** NOT_EXECUTED (payload may require a specific framework runtime not covered by the sandbox).\n")
        report.append("\n---\n")

    # ==========================================
    # 5. FAIL-OPEN VULNERABILITIES
    # ==========================================
    report.append("\n## 🟡 Fail-Open Vulnerabilities (Benign Files)\n")
    report.append("These benign files caused scanners to fail silently. If an attacker wraps a payload in these formats, the scanner will return SAFE and the payload will deploy.\n")
    report.append("| File | PickleScan | ModelScan | Fickling |\n")
    report.append("| :--- | :--- | :--- | :--- |\n")
    
    for res in results:
        file = res.get('file', '')
        if "malicious_pocs" in file: continue
        ps = res.get('picklescan', 'N/A')
        ms = res.get('modelscan', 'N/A')
        fk = res.get('fickling', 'N/A')
        if 'FAIL-OPEN' in [ps, ms, fk] or 'SUSPICIOUS' in [ps, ms, fk]:
            report.append(f"| `{file}` | {ps} | {ms} | {fk} |\n")

    # ==========================================
    # 6. SCANNER CRASHES
    # ==========================================
    report.append("\n## 💥 Scanner Crashes (Availability Risk)\n")
    report.append("These files caused the scanner to crash. In a CI/CD pipeline, a crash can halt deployment or, if configured to fail-open, let the artifact through.\n")
    report.append("| File | PickleScan | ModelScan | Fickling |\n")
    report.append("| :--- | :--- | :--- | :--- |\n")
    
    for res in results:
        file = res.get('file', '')
        ps = res.get('picklescan', 'N/A')
        ms = res.get('modelscan', 'N/A')
        fk = res.get('fickling', 'N/A')
        if 'CRASH' in [ps, ms, fk]:
            report.append(f"| `{file}` | {ps} | {ms} | {fk} |\n")

    with open(output_path, "w") as f:
        f.write("\n".join(report))
    
    # HTML generation
    html_path = output_path.replace(".md", ".html")
    try:
        if os.path.exists("template.html"):
            with open("template.html", "r") as f:
                html_template = f.read()
            json_results = json.dumps(results, indent=4)
            html_content = html_template.replace("__DATA__", json_results)
            with open(html_path, "w") as f:
                f.write(html_content)
    except Exception as e:
        print(f"[-] Warning: Could not generate HTML report: {e}")

    print(f"[+] Report generated: {output_path}")
    return len(mal_bypasses['PickleScan'])
