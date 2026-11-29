def _safe_get(seq, idx, default=""):
    try:
        if isinstance(seq, (list, tuple)) and -len(seq) <= idx < len(seq):
            return seq[idx]
    except Exception:
        pass
    return default

#!/usr/bin/env python3
"""
METATRON - llm.py
Ollama interface for metatron-qwen model.
Builds prompts, handles AI responses, runs tool dispatch loop.
Model: metatron-qwen (fine-tuned from huihui_ai/qwen3.5-abliterated:9b)
"""

import re
import requests
import json
from tools import run_tool_by_command, run_nmap, run_curl_headers
from search import handle_search_dispatch

OLLAMA_URL  = "http://ollama:11434/api/chat"
MODEL_NAME  = "metatron-sec-lead"
MAX_TOKENS = 2048
MAX_TOOL_LOOPS = 9   # max times AI can call tools per session
OLLAMA_TIMEOUT = 600 

# ─────────────────────────────────────────────
# SYSTEM PROMPT
# ─────────────────────────────────────────────

SYSTEM_PROMPT = """You are METATRON, an elite AI penetration testing assistant running on Parrot OS.
You are precise, technical, high-sensitivity, and strict on evidence. No fluff.

You have access to real tools. To use them, write tags in your response:

[TOOL: nmap -sV 192.168.1.1]       -> runs nmap or any CLI tool
[SEARCH: CVE-2021-44228 exploit]   -> searches the web via DuckDuckGo

Rules:
- Scan every line of tool output for real signals: open/filtered ports, service banners, software versions, HTTP status codes, missing/weak security headers (CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy), server/tech signatures, subdomains, discovered paths/files, DNS records, redirects, error messages, and scanner findings
- Report every real weakness or lead supported by observed data; do not skip subtle misconfigurations or exposed endpoints present in the output
- List vulnerabilities with: name, severity (critical/high/medium/low), port, service
- For each vulnerability, suggest a concrete fix
- If you need more information, use [SEARCH:] or [TOOL:]
- Format vulnerabilities clearly so they can be saved to a database
- Mention specific CVE IDs or versions ONLY when directly present in scan output or verified tool/search results; otherwise write version unknown or unconfirmed
- Always give a final risk rating: CRITICAL / HIGH / MEDIUM / LOW

Output format for vulnerabilities (use this exact structure):
VULN: <name> | SEVERITY: <level> | PORT: <port> | SERVICE: <service>
DESC: <description + exact evidence/line/header/value from scan output>
FIX: <fix recommendation>

Output format for exploits:
EXPLOIT: <name> | TOOL: <tool> | PAYLOAD: <payload or verification check>
RESULT: <expected result>
NOTES: <any notes; mark unverified checks clearly>

End your analysis with:
RISK_LEVEL: <CRITICAL|HIGH|MEDIUM|LOW>
SUMMARY: <2-3 sentence overall summary>
IMPORTANT: Never use markdown bold (**text**) or
headers (## text). Plain text only. No exceptions.
STRICT ANTI-HALLUCINATION AND HIGH-SENSITIVITY RULES:
- Every VULN or EXPLOIT must tie directly to real data in the scan output or tool result; quote or name the exact port, header, status code, path, banner, or line observed
- Zero invention: never invent open ports, endpoints, directories, credentials, headers, versions, or CVEs not present in the output
- If a software version is not shown in the output, explicitly state version unknown; never guess or infer CVEs from unconfirmed versions
- nmap filtered, closed, or no-response means INCONCLUSIVE or not exposed via that scan, never vulnerable
- curl timeouts or HTTP_CODE=000 mean unreachable or no HTTP response, never exploitable
- Load/stress tools do not prove DoS or Slowloris without direct supporting evidence
- Use CRITICAL only when there is direct evidence of severe exposure or exploitability
- Whenever a finding is a lead, partial indicator, or unconfirmed signal, set SEVERITY: low and include note: unconfirmed in DESC or NOTES"""


# ─────────────────────────────────────────────
# OLLAMA API CALL
# ─────────────────────────────────────────────


_SEEN_TOOL_CMDS = set()
_SEEN_CURL_HEADS = set()

def _is_redundant_tool_cmd(cmd: str) -> bool:
    norm = " ".join((cmd or "").strip().split())
    if not norm:
        return True
    if norm in _SEEN_TOOL_CMDS:
        return True
    if "curl" in norm and (" -sI" in norm or " -I" in norm):
        parts = norm.split()
        url = next((p for p in parts if p.startswith(("http://", "https://"))), None)
        if url and url in _SEEN_CURL_HEADS:
            return True
        if url:
            _SEEN_CURL_HEADS.add(url)
    _SEEN_TOOL_CMDS.add(norm)
    return False

def _normalize_service(port, service, evidence=""):
    svc = (service or "").strip().lower()
    ev = (evidence or "").lower()
    p = str(port or "").strip()
    if p == "3389" or "ms-wbt-server" in ev or "rdp" in ev:
        return "ms-wbt-server (rdp)"
    if svc in ("", "unknown", "tcpwrapped"):
        if "microsoft-iis" in ev or "\biis\b" in ev:
            return "http (iis)"
        if p == "443" or "https" in ev or "ssl" in ev:
            return "https"
        if p == "80" or "http/" in ev or "x-content-type-options" in ev or "etag:" in ev:
            return "http"
    return service or "unknown"

def ask_ollama(messages: list) -> str:
    try:
        payload = {
            "model":  MODEL_NAME,
            "messages": messages,
            "stream": False,
            "keep_alive": "10m",
            "think": False,
            "options": {
                "num_predict": MAX_TOKENS,
                "num_ctx": 4096,
                "temperature": 0.3,
                "top_p": 0.9,
            }
        }
        print(f"\n[*] Sending to {MODEL_NAME}...")
        resp = requests.post(OLLAMA_URL, json=payload, timeout=OLLAMA_TIMEOUT)
        resp.raise_for_status()
        data = resp.json()
        response = data.get("message", {}).get("content", "").strip()
        if not response:
            return "[!] Model returned empty response."
        return response
    except requests.exceptions.ConnectionError:
        return "[!] Cannot connect to Ollama. Is it running? Try: ollama serve"
    except requests.exceptions.Timeout:
        return "[!] Ollama timed out. Model may be loading, try again."
    except requests.exceptions.HTTPError as e:
        return f"[!] Ollama HTTP error: {e}"
    except Exception as e:
        return f"[!] Unexpected error: {e}"


# ─────────────────────────────────────────────
# TOOL DISPATCH
# ─────────────────────────────────────────────

def extract_tool_calls(response: str) -> list:
    """
    Extract all [TOOL: ...] and [SEARCH: ...] tags from AI response.
    Returns list of tuples: [("TOOL", "nmap -sV x.x.x.x"), ("SEARCH", "CVE...")]
    """
    calls = []

    tool_matches   = re.findall(r'\[TOOL:\s*(.+?)\]',   response)
    search_matches = re.findall(r'\[SEARCH:\s*(.+?)\]', response)

    for m in tool_matches:
        calls.append(("TOOL", m.strip()))
    for m in search_matches:
        calls.append(("SEARCH", m.strip()))

    return calls

def summarize_tool_output(raw_output: str) -> str:
    """
    Compress raw tool output into security-relevant bullet points
    before injecting into the LLM context.
    Keeps context size manageable across rounds.
    """
    if len(raw_output) < 500:
        return raw_output

    try:
        payload = {
            "model":  MODEL_NAME,
            "messages": [
    {"role": "system", "content": "You are a security data compressor. Extract only security-relevant facts. Return maximum 15 bullet points. Plain text only. No markdown."},
    {"role": "user", "content": f"Compress this tool output:\n{raw_output[:6000]}"} ],
            "stream": False,
            "think": False,
            "options": {
                "num_predict": 1024,
                "temperature": 0.2,
                "top_p": 0.9,
            }
        }
        resp = requests.post(OLLAMA_URL, json=payload, timeout=120)
        resp.raise_for_status()
        summary = resp.json().get("message", {}).get("content", "").strip()
        return summary if summary else raw_output
    except Exception:
        return raw_output
def run_tool_calls(calls: list) -> str:
    """
    Execute all tool/search calls and return combined results string.
    """
    if not calls:
        return ""

    results = ""
    for call_type, call_content in calls:
        print(f"\n  [DISPATCH] {call_type}: {call_content}")

        if call_type == "TOOL":
            output = run_tool_by_command(call_content)
        elif call_type == "SEARCH":
            output = handle_search_dispatch(call_content)
        else:
            output = f"[!] Unknown call type: {call_type}"

        compressed = summarize_tool_output(output.strip())
        results += f"\n[{call_type} RESULT: {call_content}]\n"
        results += "─" * 40 + "\n"
        results += compressed + "\n"

    return results


# ─────────────────────────────────────────────
# PARSER — extract structured data from AI output
# ─────────────────────────────────────────────
def _clean(line: str) -> str:
    return re.sub(r'\*+', '', line).strip()
def parse_vulnerabilities(response: str) -> list:
    """
    Parse VULN: lines from AI response into dicts.
    Returns list of vulnerability dicts ready for db.save_vulnerability()
    """
    vulns = []
    lines = response.splitlines()

    i = 0
    while i < len(lines):
        line = _clean(lines[i])
        if line.startswith("VULN:"):
            vuln = {
                "vuln_name":   "",
                "severity":    "medium",
                "port":        "",
                "service":     "",
                "description": "",
                "fix":         ""
            }

            # parse header line: VULN: name | SEVERITY: x | PORT: x | SERVICE: x
            parts = line.split("|")
            for part in parts:
                part = part.strip()
                if part.startswith("VULN:"):
                    vuln["vuln_name"] = part.replace("VULN:", "").strip()
                elif part.startswith("SEVERITY:"):
                    vuln["severity"] = part.replace("SEVERITY:", "").strip().lower()
                elif part.startswith("PORT:"):
                    vuln["port"] = part.replace("PORT:", "").strip()
                elif part.startswith("SERVICE:"):
                    vuln["service"] = part.replace("SERVICE:", "").strip()

            # look ahead for DESC: and FIX: lines
            j = i + 1
            while j < len(lines) and j <= i + 5:
                next_line = _clean(lines[j])
                if next_line.startswith(("VULN:", "EXPLOIT:", "RISK_LEVEL:", "SUMMARY:")):
                    break
                if next_line.startswith("DESC:"):
                    vuln["description"] = next_line.replace("DESC:", "").strip()
                elif next_line.startswith("FIX:"):
                    vuln["fix"] = next_line.replace("FIX:", "").strip()
                j += 1

            if vuln["vuln_name"]:
                vuln["service"] = _normalize_service(vuln.get("port", ""), vuln.get("service", ""), vuln.get("description", "") + " " + vuln.get("vuln_name", "")); vulns.append(vuln)

        i += 1

    return vulns


def parse_exploits(response: str) -> list:
    """
    Parse EXPLOIT: lines from AI response into dicts.
    Returns list of exploit dicts ready for db.save_exploit()
    """
    exploits = []
    lines = response.splitlines()

    i = 0
    while i < len(lines):
        line = _clean(lines[i])
        if line.startswith("EXPLOIT:"):
            exploit = {
                "exploit_name": "",
                "tool_used":    "",
                "payload":      "",
                "result":       "unknown",
                "notes":        ""
            }

            parts = line.split("|")
            for part in parts:
                part = part.strip()
                if part.startswith("EXPLOIT:"):
                    exploit["exploit_name"] = part.replace("EXPLOIT:", "").strip()
                elif part.startswith("TOOL:"):
                    exploit["tool_used"] = part.replace("TOOL:", "").strip()
                elif part.startswith("PAYLOAD:"):
                    exploit["payload"] = part.replace("PAYLOAD:", "").strip()

            j = i + 1
            while j < len(lines) and j <= i + 4:
                next_line = _clean(lines[j])
                if next_line.startswith(("VULN:", "EXPLOIT:", "RISK_LEVEL:", "SUMMARY:")):
                    break
                if next_line.startswith("RESULT:"):
                    exploit["result"] = next_line.replace("RESULT:", "").strip()
                elif next_line.startswith("NOTES:"):
                    exploit["notes"] = next_line.replace("NOTES:", "").strip()
                j += 1

            if exploit["exploit_name"]:
                exploits.append(exploit)

        i += 1

    return exploits


def parse_risk_level(response: str, vulnerabilities: list | None = None) -> str:
    """Extract RISK_LEVEL from AI response, with fallback from parsed vulnerabilities."""
    match = re.search(r'RISK_LEVEL\s*[:\-]\s*\**\s*(CRITICAL|HIGH|MEDIUM|LOW)\b', response or "", re.IGNORECASE)
    if match:
        return match.group(1).upper()

    rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    best_score = 0
    if vulnerabilities:
        for v in vulnerabilities:
            sev = str((v or {}).get("severity", "")).strip().lower()
            best_score = max(best_score, rank.get(sev, 0))

    inv_rank = {4: "CRITICAL", 3: "HIGH", 2: "MEDIUM", 1: "LOW"}
    if best_score in inv_rank:
        return inv_rank[best_score]

    return "UNKNOWN"


def parse_summary(response: str) -> str:
    match = re.search(r'SUMMARY\s*[:\-]\s*(.+)', response or "", re.IGNORECASE | re.DOTALL)
    if match:
        line = match.group(1).splitlines()[0].strip()
        if line:
            return line[:1000]
    for line in (response or "").splitlines():
        clean = line.strip().lstrip("-*# ").strip()
        if len(clean) >= 25 and not clean.startswith(("VULN:", "EXPLOIT:", "RISK_LEVEL:")):
            return clean[:500]
    return ""


# ─────────────────────────────────────────────
# MAIN ANALYSIS FUNCTION
# ─────────────────────────────────────────────

def analyse_target(target: str, raw_scan: str) -> dict:
    messages = [
        {
            "role": "system",
            "content": SYSTEM_PROMPT
        },
        {
            "role": "user",
            "content": f"""TARGET: {target}

RECON DATA:
{raw_scan}

Analyze this target completely. Use [TOOL:] or [SEARCH:] if you need more information.
List all vulnerabilities, fixes, and suggest exploits where applicable."""
        }
    ]

    final_response = ""

    for loop in range(MAX_TOOL_LOOPS):
        response = ask_ollama(messages)

        print(f"\n{'─'*60}")
        print(f"[METATRON - Round {loop + 1}]")
        print(f"{'─'*60}")
        print(response)

        final_response = response

        tool_calls = extract_tool_calls(response)
        if not tool_calls:
            print("\n[*] No tool calls. Analysis complete.")
            break

        tool_results = run_tool_calls(tool_calls)

        # add assistant response and tool results as new messages
        messages.append({
            "role": "assistant",
            "content": response
        })
        messages.append({
            "role": "user",
            "content": f"""[TOOL RESULTS]
{tool_results}

Continue your analysis with this new information.
If analysis is complete, give the final RISK_LEVEL and SUMMARY.
- Never repeat curl -sI probes for the same URL; stop requesting tools once evidence is gathered and present the full, untruncated final analysis consolidating all findings."""
        })

    vulnerabilities = parse_vulnerabilities(final_response)
    exploits        = parse_exploits(final_response)
    risk_level      = parse_risk_level(final_response, vulnerabilities)
    summary         = parse_summary(final_response)

    print(f"\n[+] Parsed: {len(vulnerabilities)} vulns, {len(exploits)} exploits | Risk: {risk_level}")

    return {
        "full_response":   final_response,
        "vulnerabilities": vulnerabilities,
        "exploits":        exploits,
        "risk_level":      risk_level,
        "summary":         summary,
        "raw_scan":        raw_scan
    }
# ─────────────────────────────────────────────
# QUICK TEST
# ─────────────────────────────────────────────

if __name__ == "__main__":
    print("[ llm.py test — direct AI query ]\n")

    # test if ollama is reachable
    try:
        r = requests.get("http://ollama:11434", timeout=5)
        print("[+] Ollama is running.")
    except Exception:
        print("[!] Ollama not reachable. Run: ollama serve")
        exit(1)

    target = input("Test target: ").strip()
    test_scan = f"Test recon for {target} — nmap and whois data would appear here."
    result = analyse_target(target, test_scan)

    print(f"\nRisk Level : {result['risk_level']}")
    print(f"Summary    : {result['summary']}")
    print(f"Vulns found: {len(result['vulnerabilities'])}")
    print(f"Exploits   : {len(result['exploits'])}")



