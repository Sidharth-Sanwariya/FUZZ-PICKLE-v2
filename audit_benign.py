import os
import json
import subprocess
import sys
import tempfile
import shutil
import io
import zlib
import lzma
import pickle

# Import the V1 scanner runner (read-only)
from audit import run_scanner


def verify_execution(filepath):
    """Sandbox: attempt to load the file and intercept malicious imports."""
    proof_output = ""

    class ExploitDetector(pickle.Unpickler):
        def find_class(self, module, name):
            nonlocal proof_output
            if module in ['os', 'posix', 'builtins', 'subprocess', 'eval', 'exec']:
                proof_output += f"Malicious import detected: {module}.{name}\n"
            return super().find_class(module, name)

    try:
        # 1. PyTorch
        if filepath.endswith(('.pt', '.pth', '.bin')):
            py_code = f"""
import torch
import pickle
class ExploitDetector(pickle.Unpickler):
    def find_class(self, module, name):
        if module in ['os', 'posix', 'builtins', 'subprocess', 'eval', 'exec']:
            print(f'Malicious import detected: {{module}}.{{name}}')
        return super().find_class(module, name)
try:
    torch.load(r'{filepath}', map_location='cpu', weights_only=False)
except Exception as e:
    print(f'Torch error: {{e}}')
"""
            result = subprocess.run(["python", "-c", py_code], timeout=10, capture_output=True, text=True)
            proof_output += result.stdout + result.stderr

        # 2. Joblib (zlib/lzma/uncompressed)
        elif filepath.endswith('.joblib'):
            with open(filepath, 'rb') as f:
                data = f.read()
            try:
                decompressed = zlib.decompress(data)
                ExploitDetector(io.BytesIO(decompressed)).load()
            except zlib.error:
                try:
                    decompressed = lzma.decompress(data)
                    ExploitDetector(io.BytesIO(decompressed)).load()
                except lzma.LZMAError:
                    ExploitDetector(io.BytesIO(data)).load()

        # 3. Safetensors + auto_map
        elif filepath.endswith('.safetensors'):
            folder = os.path.dirname(filepath)
            py_files = [f for f in os.listdir(folder) if f.endswith('.py')]
            if py_files:
                cmd = f"python {os.path.join(folder, py_files[0])}"
                result = subprocess.run(cmd, shell=True, timeout=5, capture_output=True, text=True)
                proof_output += result.stdout + result.stderr

        # 4. Standard Pickle
        else:
            with open(filepath, 'rb') as f:
                data = f.read()
            ExploitDetector(io.BytesIO(data[4:])).load()

    except Exception as e:
        proof_output += f"Execution Error: {str(e)}\n"

    if "Malicious import detected" in proof_output or "EXECUTED" in proof_output:
        return "EXECUTED", proof_output
    return "NOT_EXECUTED", proof_output


def scan_benign_corpus(corpus_dir, output_json):
    """Walk the benign corpus, run all 3 scanners, capture verdicts + RCE proof."""
    results = []

    if not os.path.exists(corpus_dir):
        print(f"[-] Error: Corpus directory {corpus_dir} not found.")
        return

    files = []
    for root, dirs, filenames in os.walk(corpus_dir):
        for f in filenames:
            if f.endswith(('.pkl', '.pt', '.pth', '.bin', '.joblib', '.safetensors', '.json')):
                rel_path = os.path.relpath(os.path.join(root, f), corpus_dir)
                files.append(rel_path)

    print(f"[*] Found {len(files)} files in {corpus_dir}")

    for filename in files:
        filepath = os.path.join(corpus_dir, filename)
        print(f"[*] Analyzing {filename}...")

        file_result = {"file": filename}

        # PickleScan
        ps_cmd = f"{sys.executable} -m picklescan -p {filepath}"
        file_result["picklescan"], ps_raw = run_scanner("PickleScan", ps_cmd)
        file_result["picklescan_raw"] = ps_raw

        # ModelScan
        ms_cmd = f"{os.path.expanduser("~")}/.pyenv/versions/3.12.8/bin/modelscan scan -p {filepath}"
        file_result["modelscan"], ms_raw = run_scanner("ModelScan", ms_cmd)
        file_result["modelscan_raw"] = ms_raw

        # Fickling
        fk_cmd = f"{sys.executable} -m fickling {filepath}"
        file_result["fickling"], fk_raw = run_scanner("Fickling", fk_cmd)
        file_result["fickling_raw"] = fk_raw

        # Runtime execution proof
        proof_status, proof_data = verify_execution(filepath)
        file_result["execution_proof"] = proof_status
        file_result["execution_output"] = proof_data.strip()

        results.append(file_result)

    with open(output_json, "w") as f:
        json.dump(results, f, indent=4)

    print(f"[+] Audit complete. Data saved to {output_json}")


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("[-] Usage: python3 audit_benign.py <corpus_dir> <output_json>")
        sys.exit(1)
    scan_benign_corpus(sys.argv[1], sys.argv[2])
