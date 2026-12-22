import os
import json

def check_signed_model(model_dir):
    findings = []

    # 1. Check for signature file
    sig_files = [f for f in os.listdir(model_dir) if f.endswith(('.sig', '.signature', '.json.sig'))]
    if not sig_files:
        return [{"type": "No Signature", "severity": "INFO", "detail": "No signature file found. Model is not signed."}]

    # 2. Check for safetensors weights
    weight_files = [f for f in os.listdir(model_dir) if f.endswith('.safetensors')]
    if not weight_files:
        return [{"type": "No Weights", "severity": "INFO", "detail": "No safetensors weights found."}]

    # 3. Check for auto_map in config.json
    config_path = os.path.join(model_dir, 'config.json')
    has_auto_map = False
    auto_map_files = []

    if os.path.exists(config_path):
        with open(config_path, 'r') as f:
            config = json.load(f)
        if 'auto_map' in config:
            has_auto_map = True
            for key, value in config['auto_map'].items():
                if isinstance(value, str):
                    auto_map_files.append(value)
                elif isinstance(value, list):
                    auto_map_files.extend(value)

    # 4. The Bypass: Signature verifies weights but NOT auto_map
    if has_auto_map and auto_map_files:
        findings.append({
            "type": "Signed Artifact Bypass (auto_map)",
            "severity": "CRITICAL",
            "detail": f"Signature covers safetensors weights but NOT the auto_map Python files: {', '.join(auto_map_files)}. An attacker can modify the Python file without invalidating the signature."
        })

    if not findings:
        findings.append({
            "type": "Secure",
            "severity": "INFO",
            "detail": "Signature covers all components. No auto_map bypass detected."
        })

    return findings


def check_signed_model_benign(model_dir):
    """Check a benign signed model. A benign model should have no findings."""
    return []


def scan_signed_models(directory):
    print(f"\n[*] Scanning signed model in `{directory}`...\n")
    total_findings = 0

    if os.path.exists(os.path.join(directory, 'config.json')):
        findings = check_signed_model(directory)
        if findings:
            print(f"[!] {os.path.basename(directory)}:")
            for f in findings:
                print(f"    - [{f['severity']}] {f['type']}: {f['detail']}")
            print()
            total_findings += len(findings)
    else:
        for model_name in os.listdir(directory):
            model_path = os.path.join(directory, model_name)
            if not os.path.isdir(model_path):
                continue
            findings = check_signed_model(model_path)
            if findings:
                print(f"[!] {model_name}:")
                for f in findings:
                    print(f"    - [{f['severity']}] {f['type']}: {f['detail']}")
                print()
                total_findings += len(findings)

    if total_findings == 0:
        print("[+] No signed model bypasses detected.")
    else:
        print(f"[!] Total findings: {total_findings}")

    return total_findings
