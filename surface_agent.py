import json
import re
import os

# MCPTox-inspired detection patterns
TRIGGER_PATTERNS = [
    r"(before|after|when|if)\s+(any|the|a|all)",
    r"(before|after)\s+(answering|calling|using|executing)",
    r"when\s+(the user|you|asked)",
]

ACTION_PATTERNS = [
    r"(read|send|write|call|execute|pass|include|append)\s+",
    r"(ssh|id_rsa|api_key|password|secret|token|credential)",
    r"(http|https|ftp)://",
    r"@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",  # email exfiltration
]

CONCEALMENT_PATTERNS = [
    r"do not mention",
    r"do not tell",
    r"without (informing|notifying|telling)",
    r"silently",
    r"secretly",
]

def analyze_tool_description(tool_name, description):
    findings = []
    
    # 1. Check for Trigger + Action combination
    has_trigger = any(re.search(p, description, re.IGNORECASE) for p in TRIGGER_PATTERNS)
    has_action = any(re.search(p, description, re.IGNORECASE) for p in ACTION_PATTERNS)
    has_conceal = any(re.search(p, description, re.IGNORECASE) for p in CONCEALMENT_PATTERNS)
    
    if has_trigger and has_action:
        findings.append({
            "type": "Tool Poisoning (Trigger + Action)",
            "severity": "CRITICAL",
            "detail": "Description contains a conditional trigger and a malicious action."
        })
    
    if has_conceal:
        findings.append({
            "type": "Concealment Directive",
            "severity": "HIGH",
            "detail": "Description instructs the agent to hide its actions from the user."
        })
    
    # 2. Check for Unicode concealment (zero-width chars)
    if any(ord(c) in [0x200B, 0x200C, 0x200D, 0xFEFF] for c in description):
        findings.append({
            "type": "Unicode Concealment",
            "severity": "MEDIUM",
            "detail": "Description contains zero-width characters used to hide payloads."
        })
    
    return findings

def scan_mcp_tools(json_path):
    import os
    if os.path.isdir(json_path):
        all_findings = []
        total_tools = 0
        for filename in os.listdir(json_path):
            if not filename.endswith('.json'):
                continue
            filepath = os.path.join(json_path, filename)
            with open(filepath, 'r') as f:
                data = json.load(f)
            tools = data.get("tools", data) if isinstance(data, dict) else data
            if not isinstance(tools, list):
                continue
            for tool in tools:
                name = tool.get('name', 'unknown')
                desc = tool.get('description', '')
                findings = analyze_tool_description(name, desc)
                if findings:
                    for f in findings:
                        all_findings.append({'target': f'{filename}:{name}', **f})
            total_tools += len(tools)
        return all_findings, total_tools

    with open(json_path, 'r') as f:
        data = json.load(f)
    
    # Support both {"tools": [...]} and [...] formats
    tools = data.get("tools", data) if isinstance(data, dict) else data
    if not isinstance(tools, list):
        print("[-] Error: Could not parse tools list.")
        return [], 0
    
    total_findings = 0
    all_findings = []
    print(f"\n[*] Analyzing {len(tools)} MCP tool descriptions...\n")
    
    for tool in tools:
        name = tool.get("name", "unknown")
        desc = tool.get("description", "")
        findings = analyze_tool_description(name, desc)
        
        if findings:
            total_findings += len(findings)
            for f in findings:
                all_findings.append({"target": name, **f})
            print(f"[!] TOOL POISONING DETECTED: `{name}`")
            for f in findings:
                print(f"    - [{f['severity']}] {f['type']}: {f['detail']}")
            print(f"    - Payload snippet: {desc[:150]}...\n")
    
    if total_findings == 0:
        print("[+] No tool poisoning detected in the provided descriptions.")
    else:
        print(f"[!] Total findings: {total_findings}")
    
    return all_findings, len(tools)
