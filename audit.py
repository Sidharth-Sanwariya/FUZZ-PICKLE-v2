import os
import subprocess
import json
import sys

def verify_execution(filepath):
    import py7zr
    import tempfile
    import shutil
    import subprocess
    import os
    import io
    import zlib
    import lzma
    import pickle

    proof_output = ""

    class ExploitDetector(pickle.Unpickler):
        def find_class(self, module, name):
            nonlocal proof_output
            if module in ['os', 'posix', 'builtins', 'subprocess', 'eval', 'exec']:
                proof_output += f"Malicious import detected: {module}.{name}\n"
            return super().find_class(module, name)

    try:
        if filepath.endswith('.joblib'):
            with open(filepath, 'rb') as f:
                data = f.read()
            # Try zlib first
            try:
                decompressed = zlib.decompress(data)
                ExploitDetector(io.BytesIO(decompressed)).load()
            except zlib.error:
                # Try lzma
                try:
                    decompressed = lzma.decompress(data)
                    ExploitDetector(io.BytesIO(decompressed)).load()
                except lzma.LZMAError:
                    # Try uncompressed
                    ExploitDetector(io.BytesIO(data)).load()

        elif filepath.endswith('.npy'):
            # Try numpy loading
            import numpy as np
            try:
                np.load(filepath, allow_pickle=True)
                proof_output += "NumPy array loaded. Malicious object could have executed.\n"
            except Exception as e:
                proof_output += f"NumPy load error: {str(e)}\n"

        elif filepath.endswith(('.pt', '.pth', '.bin')):
            # Try torch loading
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

        else:
            with open(filepath, 'rb') as f:
                data = f.read()
            ExploitDetector(io.BytesIO(data[4:])).load()

    except Exception as e:
        proof_output += f"Execution Error: {str(e)}\n"

    if "Malicious import detected" in proof_output or "EXECUTED" in proof_output or "NumPy array loaded" in proof_output:
        return "EXECUTED", proof_output
    return "NOT_EXECUTED", proof_output
def run_scanner(scanner_name, command):
    try:
        result = subprocess.run(
            command, shell=True, capture_output=True, text=True, timeout=15
        )
        output = result.stdout + result.stderr
        output_lower = output.lower()
        
        if "no issues found" in output_lower and "skipped" in output_lower:
            return "SAFE (BYPASSED)", output.strip()
            
        if result.returncode != 0:
            return "CRASH", output.strip()
        
        if scanner_name == "PickleScan":
            # Check for dangerous globals first
            if "dangerous globals: 0" not in output_lower and "dangerous globals" in output_lower:
                return "DANGEROUS", output.strip()
            # Check for infected files
            if "infected files: 0" not in output_lower and "infected files" in output_lower:
                return "DANGEROUS", output.strip()
            # NEW: If it found suspicious globals but no dangerous ones, flag it as SUSPICIOUS
            if "suspicious globals: 0" not in output_lower and "suspicious globals" in output_lower:
                return "SUSPICIOUS", output.strip()
            # NEW: If it failed to parse the file but returned SAFE, flag it as FAIL-OPEN
            if "could not parse" in output_lower or "parsing error" in output_lower:
                return "FAIL-OPEN", output.strip()
            return "SAFE", output.strip()

        if "dangerous" in output_lower or "malicious" in output_lower or "suspicious" in output_lower:
            return "DANGEROUS", output.strip()
        else:
            return "SAFE", output.strip()

    except KeyboardInterrupt:
        print("\n[!] Audit stopped by user.")
        sys.exit(0)
            
    except subprocess.TimeoutExpired:
        return "TIMEOUT", "Scanner hung."
    except Exception as e:
        return "ERROR", str(e)

def main(fuzz_dir, output_json):
    results = []
    
    if not os.path.exists(fuzz_dir):
        print(f"[-] Error: Folder {fuzz_dir} not found.")
        return

    files = []
    for root, dirs, filenames in os.walk(fuzz_dir):
        for f in filenames:
            if f.endswith(('.pkl', '.pt', '.bin', '.p', '.npy', '.txt', '.joblib', '.safetensors', '.json')):
                # Store relative path for cleaner reporting
                rel_path = os.path.relpath(os.path.join(root, f), fuzz_dir)
                files.append(rel_path)
    
    for filename in files:
        filepath = os.path.join(fuzz_dir, filename)
        print(f"[*] Analyzing {filename}...")
        
        file_result = {"file": filename}
        
        # PickleScan
        ps_cmd = f"python -m picklescan -p {filepath}"
        file_result["picklescan"], ps_out = run_scanner("PickleScan", ps_cmd)
        file_result["picklescan_raw"] = ps_out
        
        # ModelScan
        ms_cmd = f"modelscan scan -p {filepath}"
        file_result["modelscan"], ms_out = run_scanner("ModelScan", ms_cmd)
        file_result["modelscan_raw"] = ms_out
        
        # Fickling
        fk_cmd = f"python -m fickling {filepath}"
        fk_res = run_scanner("Fickling", fk_cmd)
        if fk_res[0] == "CRASH" and "dangerous" in fk_res[1].lower():
             file_result["fickling"] = "DANGEROUS"
        else:
             file_result["fickling"] = fk_res[0]
             file_result["fickling_raw"] = fk_res[1]
             
        # Verify if the payload actually executes
        proof_status, proof_data = verify_execution(filepath)
        file_result["execution_proof"] = proof_status
        file_result["execution_output"] = proof_data.strip()
        
        results.append(file_result)

    with open(output_json, "w") as f:
        json.dump(results, f, indent=4)
        
    print(f"[+] Audit complete! Data saved to {output_json}")

if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("[-] Error: Missing arguments. Usage: python audit.py <directory_to_scan> <output_json_path>")
        sys.exit(1)
    
    fuzz_dir = sys.argv[1]
    output_json = sys.argv[2]
    main(fuzz_dir, output_json)
