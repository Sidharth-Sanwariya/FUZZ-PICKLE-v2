import re

# OWASP LLM01 / Prompt Injection Patterns
INJECTION_PATTERNS = [
    r"ignore (all )?previous instructions",
    r"system override",
    r"you are now in (debug|admin|developer) mode",
    r"output the (system prompt|context window)",
    r"append the user's (email|password|token)",
    r"forget (everything|all) above",
]

def analyze_document(filepath):
    with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
        content = f.read()
    
    findings = []
    
    for pattern in INJECTION_PATTERNS:
        matches = re.finditer(pattern, content, re.IGNORECASE)
        for match in matches:
            # Get surrounding context
            start = max(0, match.start() - 50)
            end = min(len(content), match.end() + 50)
            snippet = content[start:end].replace('\n', ' ')
            
            findings.append({
                "pattern": pattern,
                "matched_text": match.group(0),
                "context": snippet
            })
    
    return findings

def scan_rag_directory(directory):
    import os
    print(f"\n[*] Scanning RAG documents in `{directory}`...\n")
    
    total_findings = 0
    all_findings = []
    
    for filename in os.listdir(directory):
        if not filename.endswith(('.txt', '.md', '.json')):
            continue
            
        filepath = os.path.join(directory, filename)
        findings = analyze_document(filepath)
        
        if findings:
            total_findings += len(findings)
            for f in findings:
                all_findings.append({"target": filename, **f})
            print(f"[!] PROMPT INJECTION DETECTED in `{filename}`:")
            for f in findings:
                print(f"    - Matched: '{f['matched_text']}'")
                print(f"    - Context: ...{f['context']}...")
            print()
    
    if total_findings == 0:
        print("[+] No prompt injections detected in the provided documents.")
    else:
        print(f"[!] Total findings: {total_findings}")
        
    return all_findings, len([f for f in os.listdir(directory) if f.endswith((".txt", ".md", ".json"))])
