import os
import json
import time
import re
import requests
from dotenv import load_dotenv
from bson import ObjectId
from datetime import datetime
# --- HexStrike MCP RPC wrapper (Primary) + optional Cohere fallback ---
HEXSTRIKE_MCP_URL = os.getenv("HEXSTRIKE_MCP_URL", "").strip() or None
HEXSTRIKE_MCP_API_KEY = os.getenv("HEXSTRIKE_MCP_API_KEY", "").strip() or None
COHERE_API_KEY = os.getenv("COHERE_API_KEY", "").strip() or None

# Try to import cohere (optional for fallback)
try:
    import cohere
    COHERE_AVAILABLE = True
except ImportError:
    COHERE_AVAILABLE = False

class HexStrikeRPCClient:
    def __init__(self, base_url: str, api_key: str = None, timeout: int = 30):
        self.base_url = base_url.rstrip("/") if base_url else None
        self.api_key = api_key
        self.timeout = timeout

    def safe_post(self, endpoint: str, json_data: dict):
        if not self.base_url:
            raise RuntimeError("HEXSTRIKE_MCP_URL not configured")
        url = f"{self.base_url.rstrip('/')}/{endpoint.lstrip('/')}"
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        resp = requests.post(url, json=json_data, headers=headers, timeout=self.timeout)
        resp.raise_for_status()
        try:
            return resp.json()
        except Exception:
            return {"success": False, "error": "invalid_json_response", "raw": resp.text}

# Initialize HexStrike MCP client (Primary LLM backend)
hexstrike_rpc_client = None
if HEXSTRIKE_MCP_URL:
    try:
        hexstrike_rpc_client = HexStrikeRPCClient(HEXSTRIKE_MCP_URL, HEXSTRIKE_MCP_API_KEY)
    except Exception:
        hexstrike_rpc_client = None

# Initialize Cohere client (Fallback LLM backend)
cohere_client = None
COHERE_V2 = False
if COHERE_API_KEY and COHERE_AVAILABLE:
    try:
        cohere_client = cohere.ClientV2(api_key=COHERE_API_KEY)
        COHERE_V2 = True
    except Exception:
        try:
            cohere_client = cohere.Client(COHERE_API_KEY)
            COHERE_V2 = False
        except Exception:
            cohere_client = None

def call_cohere_chat(message_text, temperature=0.3, max_tokens=500):
    """
    Unified LLM caller:
     - Primary: HexStrike MCP RPC when HEXSTRIKE_MCP_URL is configured
     - Fallback: Cohere client if HexStrike MCP is unavailable
    Returns plain text response (string).
    """
    # Try HexStrike MCP first
    if hexstrike_rpc_client:
        payload = {"prompt": message_text, "temperature": temperature, "max_tokens": max_tokens}
        try:
            resp = hexstrike_rpc_client.safe_post("api/llm/chat", payload)
            if isinstance(resp, dict):
                if resp.get("success"):
                    return resp.get("response") or resp.get("text") or ""
                return resp.get("response") or resp.get("text") or json.dumps(resp)
            return str(resp)
        except Exception as e:
            print(f"⚠️ HexStrike MCP error: {e}, falling back to Cohere...")
            # Fall through to Cohere fallback
    
    # Fallback to Cohere if HexStrike MCP unavailable
    if cohere_client:
        try:
            if COHERE_V2:
                out = cohere_client.generate(model="command-xlarge-nightly", prompt=message_text, max_tokens=max_tokens, temperature=temperature)
                return out.generations[0].text if getattr(out, "generations", None) else str(out)
            else:
                resp = cohere_client.chat(messages=[{"role": "user", "content": message_text}], temperature=temperature, max_tokens=max_tokens)
                return getattr(resp, "text", None) or (resp.generations[0].text if getattr(resp, "generations", None) else str(resp))
        except Exception as e:
            raise RuntimeError(f"Cohere API error: {e}")
    
    raise RuntimeError("No LLM backend available: set HEXSTRIKE_MCP_URL (preferred) or COHERE_API_KEY (fallback)")


# Try loading .env from several likely locations so the project works
# whether run locally or inside the container. Order:
# 1) Backend/.env (local backend folder)
# 2) repo root .env (when docker-compose provides it)
# 3) default load_dotenv() (current working directory)
base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
dotenv_candidates = [
    os.path.join(base_dir, '.env'),
    os.path.join(base_dir, '..', '.env'),
    None,
]

for p in dotenv_candidates:
    try:
        if p:
            load_dotenv(dotenv_path=p)
        else:
            load_dotenv()
    except Exception:
        continue

# Verify at least one LLM backend is configured
if not HEXSTRIKE_MCP_URL and not COHERE_API_KEY:
    raise ValueError(
        "⚠️ No LLM backend configured — set HEXSTRIKE_MCP_URL (preferred) or COHERE_API_KEY (fallback) in environment"
    )

if HEXSTRIKE_MCP_URL:
    print("✅ HexStrike MCP is configured (Primary backend)")
elif COHERE_API_KEY:
    print("✅ Cohere API is configured (Fallback backend)")

# === TERMINATION CONFIGURATION ===
MAX_SCAN_DEPTH = 3  # Maximum recursion depth
MAX_TOTAL_COMMANDS = 20  # Maximum total commands per subdomain
MIN_TIME_BETWEEN_COMMANDS = 2  # Minimum seconds between commands
MAX_SCAN_DURATION = 1800  # Maximum scan duration in seconds (30 minutes)
TERMINATION_KEYWORDS = [
    "no vulnerabilities found",
    "scan complete",
    "no interesting findings",
    "target unreachable",
    "connection refused",
    "timeout",
    "no response"
]

class ScanTerminator:
    """Class to manage scan termination conditions"""
    
    def __init__(self, max_depth=3, max_commands=20, max_duration=1800):
        self.max_depth = max_depth
        self.max_commands = max_commands
        self.max_duration = max_duration
        self.start_time = time.time()
        self.command_count = 0
        self.consecutive_failures = 0
        self.max_consecutive_failures = 3
        
    def should_terminate(self, current_depth, scan_data, last_output=""):
        """
        Determine if scanning should terminate based on multiple conditions
        """
        reasons = []
        
        # Check depth limit
        if current_depth >= self.max_depth:
            reasons.append(f"Maximum depth reached ({current_depth}/{self.max_depth})")
            
        # Check command count
        if self.command_count >= self.max_commands:
            reasons.append(f"Maximum commands executed ({self.command_count}/{self.max_commands})")
            
        # Check time limit
        elapsed_time = time.time() - self.start_time
        if elapsed_time >= self.max_duration:
            reasons.append(f"Maximum scan duration reached ({elapsed_time:.0f}s/{self.max_duration}s)")
            
        # Check for termination keywords in output
        if last_output and any(keyword in last_output.lower() for keyword in TERMINATION_KEYWORDS):
            reasons.append("Termination keywords found in output")
            
        # Check consecutive failures
        if self.consecutive_failures >= self.max_consecutive_failures:
            reasons.append(f"Too many consecutive failures ({self.consecutive_failures})")
            
        # Check if no new findings in recent scans
        executed_commands = scan_data.get("executed_commands", [])
        if len(executed_commands) >= 5:
            recent_outputs = [cmd.get("output", "") for cmd in executed_commands[-3:]]
            if all(len(output.strip()) < 50 for output in recent_outputs):
                reasons.append("No significant findings in recent scans")
        
        return reasons
    
    def increment_command_count(self):
        self.command_count += 1
        
    def record_failure(self):
        self.consecutive_failures += 1
        
    def record_success(self):
        self.consecutive_failures = 0
        
    def get_status(self):
        elapsed = time.time() - self.start_time
        return {
            "elapsed_time": elapsed,
            "commands_executed": self.command_count,
            "consecutive_failures": self.consecutive_failures,
            "time_remaining": max(0, self.max_duration - elapsed)
        }

# Initialize terminator (you should pass this as parameter to your scanning function)
terminator = ScanTerminator(MAX_SCAN_DEPTH, MAX_TOTAL_COMMANDS, MAX_SCAN_DURATION)

# === Fetch CVEs from NVD ===
def get_cve_info(tech_stack):
    if not tech_stack or not isinstance(tech_stack, list):
        print(f"⚠️ Invalid tech_stack parameter: {type(tech_stack)}")
        return []

    base_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    final_results = []
    total_limit = 10
    max_retries = 2

    def clean_tech(tech):
        # Remove version numbers and special characters
        cleaned = tech.replace(":", " ").replace("/", " ").strip()
        # Take only the first word (e.g., "Bootstrap" from "Bootstrap:1")
        return cleaned.split()[0] if cleaned else tech

    print(f"🔍 Starting CVE lookup for {len(tech_stack)} technologies...")
    
    for idx, tech in enumerate(tech_stack, 1):
        cleaned_tech = clean_tech(tech)
        print(f"  [{idx}/{len(tech_stack)}] Searching CVEs for: {cleaned_tech} (original: {tech})")

        for attempt in range(max_retries):
            try:
                time.sleep(1.8)  # Respect NVD rate limit (increased from 1.6)
                params = {
                    "keywordSearch": cleaned_tech,
                    "resultsPerPage": 3
                }

                response = requests.get(base_url, params=params, timeout=10)
                
                if response.status_code == 200:
                    data = response.json()
                    vulns = data.get("vulnerabilities", [])
                    print(f"  ✅ Found {len(vulns)} CVEs for {cleaned_tech}")
                    
                    for vuln in vulns:
                        if len(final_results) >= total_limit:
                            break

                        cve_id = vuln["cve"]["id"]
                        descriptions = vuln["cve"].get("descriptions", [])
                        desc = descriptions[0]["value"] if descriptions else "No description available"

                        severity = "Unknown"
                        metrics = vuln["cve"].get("metrics", {})
                        if "cvssMetricV31" in metrics:
                            severity = metrics["cvssMetricV31"][0].get("cvssData", {}).get("baseSeverity", "Unknown")
                        elif "cvssMetricV2" in metrics:
                            severity = metrics["cvssMetricV2"][0].get("baseSeverity", "Unknown")

                        final_results.append({
                            "cve": cve_id,
                            "desc": desc[:200] + "..." if len(desc) > 200 else desc,  # Truncate long descriptions
                            "severity": severity,
                            "technology": tech  # Store original tech name
                        })
                    break  # Success, exit retry loop
                    
                elif response.status_code == 403:
                    print(f"  ⚠️ NVD API rate limit hit for {cleaned_tech}, attempt {attempt + 1}/{max_retries}")
                    time.sleep(5)  # Wait longer on rate limit
                else:
                    print(f"  ⚠️ NVD API error {response.status_code} for {cleaned_tech}")
                    break  # Don't retry on other errors
                    
            except requests.Timeout:
                print(f"  ⏱️ Timeout fetching CVEs for {clean_tech}, attempt {attempt + 1}/{max_retries}")
            except Exception as e:
                print(f"  ❌ Error fetching CVEs for {clean_tech}: {str(e)}")
                break  # Don't retry on unexpected errors

        if len(final_results) >= total_limit:
            print(f"  🎯 Reached CVE limit ({total_limit}), stopping search")
            break

    print(f"✅ CVE lookup complete: {len(final_results)} total CVEs found")
    return final_results

# === Helper function to call Cohere API ===
def call_cohere_chat(message_text, temperature=0.3, max_tokens=500):
    """Helper function to handle both v1 and v2 Cohere API calls"""
    # Prefer HexStrike MCP
    if hexstrike_rpc_client:
        payload = {"prompt": message_text, "temperature": temperature, "max_tokens": max_tokens}
        try:
            resp = hexstrike_rpc_client.safe_post("api/llm/chat", payload)
            if isinstance(resp, dict):
                if resp.get("success"):
                    return resp.get("response") or resp.get("text") or ""
                return resp.get("response") or resp.get("text") or json.dumps(resp)
            return str(resp)
        except Exception:
            # if MCP fails, try Cohere fallback below
            pass

    # Cohere fallback (if available)
    if client:
        try:
            if COHERE_V2:
                out = client.generate(model="command-xlarge-nightly", prompt=message_text, max_tokens=max_tokens, temperature=temperature)
                return out.generations[0].text if getattr(out, "generations", None) else str(out)
            else:
                resp = client.chat(messages=[{"role": "user", "content": message_text}], temperature=temperature, max_tokens=max_tokens)
                return getattr(resp, "text", None) or (resp.generations[0].text if getattr(resp, "generations", None) else str(resp))
        except Exception as e:
            raise RuntimeError(f"LLM backend error: {e}")

    raise RuntimeError("No LLM backend available: set HEXSTRIKE_MCP_URL or COHERE_API_KEY")


# === Helper to expand generic risk test suggestions into concrete, levelled commands ===
def expand_risk_tests(tests_list, sd):
    """
    Convert generic human-readable test suggestions into concrete commands grouped by level.
    Returns a flat list of command strings (prefixed with Level markers for UI grouping).
    """
    if not tests_list or not isinstance(tests_list, list):
        return []

    subdomain = sd.get('subdomain') or 'TARGET'
    # Prefer full URL when available
    target_url = sd.get('httpx_url') or f"https://{subdomain}"
    open_ports = sd.get('open_ports') or (sd.get('nmap', {}) or {}).get('open_ports', []) or []
    ports_str = ",".join(str(p) for p in open_ports[:6]) if open_ports else "22,80,443,2000,5060"

    expanded = []

    for t in tests_list:
        if not isinstance(t, str):
            continue
        
        # First, replace any placeholders in the command
        t = t.replace('<subdomain>', subdomain)
        t = t.replace('<url>', target_url)
        t = t.replace('<target>', subdomain)
        t = t.replace('<domain>', subdomain)
        
        low = t.lower()

        # NMAP commands - expand into multiple specific scans
        if 'nmap' in low:
            # Level 1: Service enumeration and version detection
            expanded.append(f"Level 1: nmap -sV -sC -p {ports_str} {subdomain}")
            if open_ports:
                # Add port-specific vuln scans
                expanded.append(f"Level 1: nmap -p {ports_str} --script vuln {subdomain}")
                if 22 in open_ports:
                    expanded.append(f"Level 1: nmap -p 22 --script ssh-auth-methods,ssh-brute {subdomain}")
                if 5060 in open_ports:
                    expanded.append(f"Level 1: nmap -sU -p 5060 --script sip-methods,sip-enum-users {subdomain}")
                if 3306 in open_ports:
                    expanded.append(f"Level 1: nmap -p 3306 --script mysql-vuln-cve2012-2122,mysql-enum {subdomain}")
            # Full port scan if suggested
            if '-p-' in t or 'all port' in low:
                expanded.append(f"Level 1: nmap -p- -T4 {subdomain}")

        # NIKTO commands - expand into comprehensive web scans
        elif 'nikto' in low:
            expanded.append(f"Level 2: nikto -h {target_url} -o nikto_{subdomain}.txt")
            expanded.append(f"Level 2: nikto -h {target_url} -Tuning 123456789 -o nikto_full_{subdomain}.txt")

        # OWASP ZAP commands - use ZAP Python API + alternative tools
        elif 'zap' in low or 'owasp' in low:
            # Primary: ZAP API scan (requires ZAP daemon running)
            expanded.append(f"Level 2: zap-scan {target_url}")
            # Alternatives: nikto, nuclei, whatweb (run regardless of ZAP availability)
            expanded.append(f"Level 2: nikto -h {target_url} -Tuning 123456789 -o zap_alternative_{subdomain}.txt")
            expanded.append(f"Level 2: nuclei -u {target_url} -t vulnerabilities/ -severity high,critical")
            expanded.append(f"Level 2: whatweb {target_url} --aggression 3")

        # NUCLEI commands - expand into CVE-specific and tech-specific scans
        elif 'nuclei' in low:
            expanded.append(f"Level 2: nuclei -u {target_url} -t cves/ -severity high,critical -o nuclei_cve_{subdomain}.txt")
            expanded.append(f"Level 2: nuclei -u {target_url} -t exposures/ -o nuclei_exposures_{subdomain}.txt")
            expanded.append(f"Level 2: nuclei -u {target_url} -t misconfiguration/ -o nuclei_misconfig_{subdomain}.txt")

        # WHATWEB commands
        elif 'whatweb' in low:
            expanded.append(f"Level 2: whatweb {target_url} --aggression 3")
            expanded.append(f"Level 2: whatweb {target_url} --aggression 3 --log-json whatweb_{subdomain}.json")

        # Port scanning suggestions (generic) -> Level 1 discovery commands
        elif 'port scan' in low or ('identify' in low and 'port' in low):
            expanded.append(f"Level 1: nmap -sV -sC -p {ports_str} {subdomain}")
            expanded.append(f"Level 1: nmap -Pn -sV --script=vuln {subdomain}")
            if 22 in open_ports:
                expanded.append(f"Level 1: nmap -p 22 --script ssh-auth-methods {subdomain}")
            if 5060 in open_ports:
                expanded.append(f"Level 1: nmap -sU -p 5060 --script sip-methods,sip-enum-users {subdomain}")

        # Web application vulnerability scan suggestions -> Level 2
        elif 'vulnerability scan' in low or 'web application' in low or 'cms' in low or 'application security' in low:
            expanded.append(f"Level 2: nikto -h {target_url} -o nikto_{subdomain}.txt")
            expanded.append(f"Level 2: nuclei -u {target_url} -t cves/,exposures/ -severity high,critical -o nuclei_{subdomain}.txt")
            expanded.append(f"Level 2: whatweb {target_url} --aggression 3")
            expanded.append(f"Level 2: curl -I {target_url}/.well-known/security.txt")
            expanded.append(f"Level 2: curl -I {target_url}/robots.txt")
            expanded.append(f"Level 2: curl -I {target_url}/.git/config")

        # Simulate attack / Metasploit / Brute-force -> Level 3 (manual/exploit stage)
        elif 'metasploit' in low or 'simulate' in low or ('assess' in low and 'exploit' in low) or 'brute' in low or 'hydra' in low or 'medusa' in low:
            if 'brute' in low or 'hydra' in low or 'credentials' in low:
                # Brute-force specific commands
                if 22 in open_ports:
                    expanded.append(f"Level 3: nmap -p 22 --script ssh-brute --script-args userdb=/usr/share/wordlists/metasploit/unix_users.txt {subdomain}")
                if 21 in open_ports:
                    expanded.append(f"Level 3: nmap -p 21 --script ftp-brute {subdomain}")
                expanded.append(f"Level 3: # Manual: Use hydra for targeted brute-force: hydra -L users.txt -P passwords.txt {subdomain} ssh/ftp/http")
            else:
                expanded.append(f"Level 3: sqlmap -u {target_url} --batch --risk=1 --level=1")
                expanded.append(f"Level 3: # Manual: Review Level 1-2 findings and execute targeted exploits")

        # Cloud infrastructure review suggestions -> Level 2 commands
        elif 'google cloud' in low or 'gcloud' in low or 'infrastructure' in low or 'cloud' in low:
            expanded.append(f"Level 2: dig {subdomain} CNAME")
            expanded.append(f"Level 2: dig {subdomain} TXT")
            expanded.append(f"Level 2: dig {subdomain} NS")
            expanded.append(f"Level 2: dig {subdomain} MX")
            expanded.append(f"Level 2: curl -I {target_url}")

        # Fallback: try to convert descriptive suggestion into concrete commands
        else:
            # If suggestion mentions 'port' or 'scan', default to nmap
            if 'port' in low and 'scan' in low:
                expanded.append(f"Level 1: nmap -sV -sC -p {ports_str} {subdomain}")
                expanded.append(f"Level 1: nmap -p {ports_str} --script vuln {subdomain}")
            elif 'web' in low or 'http' in low or 'application' in low:
                expanded.append(f"Level 2: nikto -h {target_url}")
                expanded.append(f"Level 2: whatweb {target_url} --aggression 3")
                expanded.append(f"Level 2: curl -I {target_url}")
            elif 'dns' in low:
                expanded.append(f"Level 2: dig {subdomain} ANY")
                expanded.append(f"Level 2: dig {subdomain} TXT")
            else:
                # Keep original but with concrete values
                expanded.append(f"Level 2: {t}")

    # Deduplicate while preserving order
    seen = set()
    deduped = []
    for cmd in expanded:
        if cmd not in seen:
            deduped.append(cmd)
            seen.add(cmd)

    # Limit to a reasonable amount to avoid overly large arrays stored in DB
    return deduped[:15]  # Increased to 15 to allow more commands

# === Enhanced Risk Score + Recommendations with Tests ===
def get_risk_score_and_suggestions(subdomain_data):
    def _sanitize(obj):
        # Recursively convert non-JSON types (ObjectId, datetime) to strings
        if isinstance(obj, ObjectId):
            return str(obj)
        if isinstance(obj, datetime):
            return obj.isoformat()
        if isinstance(obj, dict):
            return {k: _sanitize(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [_sanitize(v) for v in obj]
        return obj

    sd = _sanitize(subdomain_data)
    
    # 🔥 CRITICAL: Truncate large fields to avoid token limit (132k tokens)
    # Extract only essential fields for risk scoring
    compact_sd = {
        "subdomain": sd.get("subdomain"),
        "httpx_url": sd.get("httpx_url"),
        "httpx_status_code": sd.get("httpx_status_code"),
        "httpx_tech": sd.get("httpx_tech", [])[:10],  # Limit to 10 techs
        "httpx_title": sd.get("httpx_title", "")[:200],  # Limit title length
        "open_ports": sd.get("open_ports", []),
        "nmap": {
            "open_ports": sd.get("nmap", {}).get("open_ports", [])
        } if sd.get("nmap") else {},
        "cohere_cves": sd.get("cohere_cves", [])[:5],  # Limit to 5 CVEs
        "nuclei_results": len(sd.get("nuclei_results", [])),  # Just count
        "ffuf_results": len(sd.get("ffuf_results", [])),  # Just count, not full data
    }
    
    message = f"""
You are a cybersecurity expert evaluating a subdomain based on scan data. Analyze the provided JSON input and perform the following tasks:

1. Assign a **risk score from 0 to 10**:
   - 0-2 = Low risk (basic services, patched software)
   - 3-5 = Medium risk (some exposed services, minor vulnerabilities)  
   - 6-8 = High risk (critical services exposed, known vulnerabilities)
   - 9-10 = Critical risk (RCE vulnerabilities, admin panels, severe misconfigurations)

2. Provide a **clear justification**. Mention key risks such as:
   - Vulnerable technologies with CVE references
   - Open ports and exposed services
   - Security misconfigurations
   - Authentication weaknesses

3. Suggest **three actionable security recommendations**

4. Suggest **specific penetration tests** to validate the findings

Respond ONLY in valid JSON format:
{{
  "risk_score": <int>,
  "reason": "<detailed reason mentioning specific findings>",
  "suggestions": ["<actionable_tip1>", "<actionable_tip2>", "<actionable_tip3>"],
  "tests": ["<test_command1>", "<test_command2>", "<test_command3>"]
}}

Scan data (truncated for API limits):
{json.dumps(compact_sd, indent=2)}
"""

    try:
        raw = call_cohere_chat(message, temperature=0.3, max_tokens=700)
        match = re.search(r"\{[\s\S]*\}", raw)
        if match:
            parsed = json.loads(match.group())
            # Ensure all required fields exist
            required_fields = ["risk_score", "reason", "suggestions", "tests"]
            for field in required_fields:
                if field not in parsed:
                    parsed[field] = [] if field in ["suggestions", "tests"] else "Unknown"

            # Post-process tests: expand human-readable suggestions into concrete, levelled commands
            try:
                parsed_tests = parsed.get('tests', [])
                expanded = expand_risk_tests(parsed_tests, sd)
                # If expansion produced concrete commands, replace tests with them
                if expanded:
                    parsed['tests'] = expanded
            except Exception as e:
                print(f"⚠️ expand_risk_tests failed: {e}")

            return parsed
        else:
            raise ValueError("No valid JSON found.")
    except Exception as e:
        print("⚠️ Risk scoring error:", e)
        print("🔁 Falling back to heuristic risk scoring...")
        
        # ENHANCED Fallback: intelligent heuristic risk scoring with detailed analysis
        risk_score = 0
        reasons = []
        suggestions = []
        tests = []
        
        # Check open ports with detailed analysis
        open_ports = sd.get('open_ports') or sd.get('nmap', {}).get('open_ports', [])
        if isinstance(open_ports, list) and len(open_ports) > 0:
            risk_score += min(len(open_ports), 3)
            port_str = ", ".join(str(p) for p in open_ports[:5])
            reasons.append(f"{len(open_ports)} open ports detected ({port_str})")
            suggestions.append(f"Review necessity of {len(open_ports)} open ports; close unused ports and implement strict firewall rules")
            tests.append(f"nmap -sV -sC -p {','.join(map(str, open_ports[:5]))} {sd.get('subdomain', 'target')}")
        
        # Check for sensitive ports with specific recommendations
        sensitive_ports = {
            22: ('SSH', 'Implement key-based authentication, disable password login, and use fail2ban'),
            23: ('Telnet', 'CRITICAL: Disable Telnet immediately and use SSH instead'),
            3306: ('MySQL', 'Ensure database is not exposed; bind to localhost and use VPN for remote access'),
            3389: ('RDP', 'Use strong passwords, enable NLA, and restrict access via firewall'),
            5060: ('SIP', 'Implement SIP authentication and rate limiting to prevent toll fraud'),
            5900: ('VNC', 'Use SSH tunneling for VNC access and enable strong authentication'),
            27017: ('MongoDB', 'Enable authentication and bind to localhost; never expose to internet')
        }
        for port in open_ports if isinstance(open_ports, list) else []:
            if port in sensitive_ports:
                risk_score += 2
                service, recommendation = sensitive_ports[port]
                reasons.append(f"⚠️ {service} exposed on port {port} - high security risk")
                suggestions.append(recommendation)
                tests.append(f"nmap -sV -sC -p {port} --script=vuln {sd.get('subdomain', 'target')}")
        
        # Check HTTP status with redirect analysis
        status = sd.get('httpx_status_code')
        url = sd.get('httpx_url', f"https://{sd.get('subdomain', 'target')}")
        if status:
            if status >= 200 and status < 300:
                risk_score += 1
                reasons.append(f"Web service accessible (HTTP {status})")
                tests.append(f"curl -v {url}")
            elif status >= 300 and status < 400:
                reasons.append(f"Redirect detected (HTTP {status}) - verify destination security")
                suggestions.append("Analyze redirect chain for open redirect vulnerabilities")
                tests.append(f"curl -L -v {url}")
            elif status == 401 or status == 403:
                reasons.append(f"Authentication/Authorization required (HTTP {status})")
                suggestions.append("Test for authentication bypass and weak credentials")
                tests.append(f"curl -v -H 'X-Forwarded-For: 127.0.0.1' {url}")
        
        # Check technologies with specific CVE concerns
        techs = sd.get('httpx_tech', [])
        if isinstance(techs, list) and len(techs) > 0:
            risk_score += 1
            tech_str = ", ".join(str(t) for t in techs[:4])
            reasons.append(f"{len(techs)} technologies detected: {tech_str}")
            suggestions.append(f"Verify all {len(techs)} detected technologies are updated to latest secure versions")
            
            # Technology-specific tests
            for tech in techs:
                tech_lower = str(tech).lower()
                if 'wordpress' in tech_lower:
                    tests.append(f"wpscan --url {url} --enumerate vp,vt,u --api-token YOUR_TOKEN")
                elif 'apache' in tech_lower or 'nginx' in tech_lower:
                    tests.append(f"curl -I {url}")
                elif 'php' in tech_lower:
                    tests.append(f"curl {url}?test=phpinfo")
        
        # Check CVEs with severity analysis
        cves = sd.get('cohere_cves', []) or sd.get('cves', [])
        if isinstance(cves, list) and len(cves) > 0:
            high_severity = sum(1 for c in cves if isinstance(c, dict) and c.get('severity', '').upper() in ['HIGH', 'CRITICAL'])
            if high_severity > 0:
                risk_score += min(high_severity * 3, 5)
                reasons.append(f"🔴 {high_severity} HIGH/CRITICAL CVEs identified - immediate patching required")
                suggestions.append(f"URGENT: Patch {high_severity} critical vulnerabilities identified in CVE scan")
            else:
                risk_score += min(len(cves), 3)
                reasons.append(f"{len(cves)} CVEs identified")
                suggestions.append("Review and patch all identified vulnerabilities according to severity")
            
            # Add CVE-specific tests
            for cve in cves[:2]:  # Test top 2 CVEs
                if isinstance(cve, dict) and cve.get('cve'):
                    tests.append(f"# Test for {cve.get('cve')}: nmap --script vuln {sd.get('subdomain', 'target')}")
        
        # Check for cloud services (lower risk but still needs hardening)
        server_header = sd.get('httpx_server', '')
        if 'cloudflare' in str(server_header).lower():
            reasons.append("Cloudflare WAF detected - good baseline protection")
            risk_score = max(0, risk_score - 1)  # Reduce risk slightly
        elif 'google' in str(server_header).lower():
            reasons.append("Google Cloud infrastructure detected")
        
        # Cap risk score at 10
        risk_score = min(risk_score, 10)
        
        # Generate comprehensive suggestions if none
        if not suggestions:
            suggestions = [
                "Implement comprehensive security monitoring with intrusion detection",
                "Conduct regular penetration testing and vulnerability assessments",
                "Enable strict firewall rules with default-deny policy"
            ]
        
        # Generate intelligent test commands if none
        if not tests:
            subdomain = sd.get('subdomain', 'target')
            tests = [
                f"nmap -sV -sC {subdomain}",
                f"curl -v {url}",
                f"dig {subdomain} TXT",
                f"whatweb {url} --aggression 3"
            ]
        
        return {
            "risk_score": risk_score,
            "reason": "Heuristic analysis: " + "; ".join(reasons) if reasons else "Limited scan data available",
            "suggestions": suggestions[:3],
            "tests": tests[:3]
        }

# === Scan Comparison ===
def generate_scan_comparison_report(previous_scan, latest_scan, subdomain):
    message = f"""
Compare the following two scans for the subdomain '{subdomain}'. Highlight:
- Key differences in subdomains and vulnerabilities
- Improvements and new risks
- Suggestions to mitigate new risks

Previous Scan:
{json.dumps(sanitize(previous_scan), indent=2)}

Latest Scan:
{json.dumps(sanitize(latest_scan), indent=2)}
"""

    try:
        return call_cohere_chat(message, temperature=0.6, max_tokens=700)
    except Exception as e:
        raise RuntimeError(f"Cohere call failed: {e}")

# === Enhanced Get Next Commands with Termination Logic ===
def get_next_commands(scan_data, scan_terminator=None):
    """
    Enhanced function to get next commands based on scan context and previous outputs
    Now includes proper termination logic
    """
    
    # Extract context information
    subdomain = scan_data.get("subdomain", "target")
    url = scan_data.get("httpx_url", f"http://{subdomain}")
    current_depth = scan_data.get("current_depth", 0)
    last_output = scan_data.get("last_command_output", "")
    executed_commands = scan_data.get("executed_commands", [])
    
    # Check termination conditions if terminator is provided
    if scan_terminator:
        termination_reasons = scan_terminator.should_terminate(current_depth, scan_data, last_output)
        if termination_reasons:
            print(f"🛑 TERMINATING SCAN - Reasons: {'; '.join(termination_reasons)}")
            print(f"📊 Final Status: {scan_terminator.get_status()}")
            return {
                "commands": [],
                "explanation": f"Scan terminated: {'; '.join(termination_reasons)}",
                "terminated": True,
                "termination_reasons": termination_reasons,
                "final_status": scan_terminator.get_status(),
                "context_depth": current_depth
            }
    
    # Check for obvious termination conditions even without terminator
    if current_depth >= MAX_SCAN_DEPTH:
        print(f"🛑 Maximum depth {MAX_SCAN_DEPTH} reached")
        return {
            "commands": [],
            "explanation": f"Maximum scan depth ({MAX_SCAN_DEPTH}) reached",
            "terminated": True,
            "context_depth": current_depth
        }
    
    if len(executed_commands) >= MAX_TOTAL_COMMANDS:
        print(f"🛑 Maximum commands {MAX_TOTAL_COMMANDS} executed")
        return {
            "commands": [],
            "explanation": f"Maximum commands ({MAX_TOTAL_COMMANDS}) executed",
            "terminated": True,
            "context_depth": current_depth
        }
    
    # Build context-aware message
    context_info = ""
    if current_depth > 0:
        context_info = f"""
**CONTEXT:** This is depth {current_depth} of recursive scanning.

**PREVIOUS COMMAND OUTPUT:**
{last_output[:1000]}{'...(truncated)' if len(last_output) > 1000 else ''}

**ALREADY EXECUTED COMMANDS:**
{[cmd.get('command', 'Unknown') for cmd in executed_commands[-5:]]}

**INSTRUCTION:** Based on the above output, suggest follow-up commands to investigate deeper or exploit findings.
**IMPORTANT:** If the previous output shows no interesting findings or vulnerabilities, suggest fewer or no commands.
"""

    def _sanitize_local(o):
        if isinstance(o, ObjectId):
            return str(o)
        if isinstance(o, datetime):
            return o.isoformat()
        if isinstance(o, dict):
            return {k: _sanitize_local(v) for k, v in o.items()}
        if isinstance(o, list):
            return [_sanitize_local(v) for v in o]
        return o

    # Extract only essential fields to avoid token limit (132k token limit)
    # Limit arrays to prevent massive token usage
    tech_list = scan_data.get("httpx_tech", [])
    if isinstance(tech_list, list):
        tech_list = tech_list[:10]  # Only first 10 technologies
    
    ports_list = scan_data.get("open_ports", scan_data.get("nmap", {}).get("open_ports", []))
    if isinstance(ports_list, list):
        ports_list = ports_list[:20]  # Only first 20 ports
    
    essential_data = {
        "subdomain": scan_data.get("subdomain"),
        "httpx_url": scan_data.get("httpx_url"),
        "httpx_status_code": scan_data.get("httpx_status_code"),
        "httpx_title": str(scan_data.get("httpx_title", ""))[:200],  # Limit title to 200 chars
        "httpx_tech": tech_list,
        "httpx_server": str(scan_data.get("httpx_server", ""))[:100],  # Limit server string
        "open_ports": ports_list,
        "dnsx_a": scan_data.get("dnsx_a", [])[:5],  # Only first 5 IPs
        "nuclei_info": [],  # Skip nuclei info to save tokens
        "risk_score": scan_data.get("risk_score"),
        "current_depth": current_depth,
        "executed_commands_count": len(executed_commands)
    }

    message = f"""
You are an elite penetration testing expert specializing in systematic security assessment and exploitation.

{context_info}

**SCAN DATA ANALYSIS:**
{json.dumps(_sanitize_local(essential_data), indent=2)}

**CRITICAL MISSION:** Generate 3 SPECIFIC, ACTIONABLE commands based on ACTUAL findings in the scan data above.

**AVAILABLE TOOLS (ONLY use these - verify they exist):**
- nmap -sV -p <ports> <target> (detailed service/version enumeration on specific ports)
- nmap -sC -p <port> <target> (run default NSE scripts on specific port)
- curl -I <url> (HTTP header inspection, SSL/TLS verification, redirect analysis)
- curl -v <url> (verbose HTTP analysis with full headers and response)
- dig <domain> <record_type> (DNS record enumeration: A, AAAA, MX, TXT, CNAME, NS, SOA)
- whatweb <url> --aggression 3 (aggressive web technology fingerprinting)
- sqlmap -u "<url>" --batch --risk=1 --level=1 (SQL injection detection)
- wpscan --url <url> --enumerate vp,vt,u --api-token <token> (WordPress vulnerability scan)
- zap-scan <url> (OWASP ZAP spider and vulnerability scan)
- nikto -h <url> (web server vulnerability scanner)
- nuclei -u <url> -t <templates> (fast vulnerability scanner using templates)

**COMMAND GENERATION RULES:**
1. **ANALYZE FIRST:** Look at open_ports, httpx_url, httpx_tech, httpx_status_code, httpx_title, redirects
2. **BE SPECIFIC:** Use actual ports, URLs, and technologies from scan data
3. **AVOID GENERIC:** Don't suggest "scan all ports" if specific ports are already known
4. **TARGET WEAKNESSES:**
   - If SIP (5060) open → suggest: nmap -sV -sC -p 5060 {subdomain}
   - If cisco-sccp (2000) open → suggest: nmap -sV -sC -p 2000 {subdomain}
   - If specific tech detected → investigate that technology
   - If redirect found → curl -v the redirect target
   - If cloud service detected → probe cloud-specific endpoints
5. **SMART DIRECTORY SCANNING:**
   - If Google Cloud Run detected → try: curl -I {url}/.well-known/security.txt
   - If admin panel suspected → try: curl -I {url}/admin, curl -I {url}/dashboard
   - If API likely → try: curl -I {url}/api/v1, curl -I {url}/graphql
6. **DNS INTELLIGENCE:**
   - If main domain → dig {subdomain} TXT (check for SPF, DMARC)
   - If cloud service → dig {subdomain} CNAME (trace DNS chain)
7. **NO REPEATS:** Check executed_commands list - don't suggest already-run commands
8. **DEPTH AWARENESS:** At depth {current_depth}/{MAX_SCAN_DEPTH}:
   - Depth 0: Focus on discovery (service enum, tech detection, DNS)
   - Depth 1: Focus on investigation (version checks, script scans, endpoint probing)
   - Depth 2+: Focus on exploitation (targeted vulnerability checks)

**TERMINATION CONDITIONS:**
- If no interesting services/findings → suggest ZERO commands
- If all obvious vectors exhausted → suggest ZERO commands
- If target is hardened cloud service with no attack surface → suggest ZERO commands

**OUTPUT FORMAT (plain text, NO numbering, NO markdown, NO quotes around commands):**

<command_1>
<command_2>
<command_3>

**Explanation:** Justify each command based on SPECIFIC findings (e.g., "Port 5060 SIP service detected, checking for SIP vulnerabilities"). If suggesting zero commands, explain why (e.g., "Google Cloud Run service with no exposed attack surface").

**CONTEXT:**
Target: {url}
Domain: {subdomain}
Depth: {current_depth}/{MAX_SCAN_DEPTH}
Commands: {len(executed_commands)}/{MAX_TOTAL_COMMANDS}
Open Ports: {scan_data.get('open_ports', scan_data.get('nmap', {}).get('open_ports', 'Unknown'))}
Technologies: {scan_data.get('httpx_tech', 'Unknown')}
HTTP Status: {scan_data.get('httpx_status_code', 'Unknown')}
"""

    try:
        raw = call_cohere_chat(message, temperature=0.2, max_tokens=800)
        lines = raw.strip().splitlines()
        commands = []
        explanation_lines = []

        # Enhanced parsing to extract commands from anywhere in response
        explanation_started = False
        for line in lines:
            line = line.strip()
            if not line:
                continue
            
            # Check if this line starts explanation
            if any(keyword in line.lower() for keyword in ['explanation:', 'justification:', 'based on', 'reasoning:']):
                explanation_started = True
            
            # Extract commands from numbered lists: "1. **Command:** nmap ..."
            # Match patterns like: "1.", "2.", "3." followed by command or "- " for bullets
            numbered_match = re.match(r'^(?:\d+\.\s*(?:\*\*[^*]+\*\*\s*)?[-:]?\s*)(.+)', line)
            bullet_match = re.match(r'^[-*]\s+(?:`)?(.+?)(?:`)?$', line)
            
            # Check if line contains a command (even within explanation)
            # Look for tool names at start: nmap, curl, dig, whatweb, sqlmap, wpscan, zap-scan, nikto, nuclei, ffuf
            if any(line.startswith(tool) or line.startswith(f"**Command") or (numbered_match and numbered_match.group(1).startswith(tool)) or (bullet_match and bullet_match.group(1).startswith(tool)) for tool in ['nmap', 'curl', 'dig', 'whatweb', 'sqlmap', 'wpscan', 'zap-scan', 'nikto', 'nuclei', 'ffuf']):
                # Extract command, strip markdown formatting
                cmd_line = line
                
                # Try numbered format first
                if numbered_match:
                    cmd_line = numbered_match.group(1)
                elif bullet_match:
                    cmd_line = bullet_match.group(1)
                    
                cmd_line = cmd_line.replace('**Command 1:**', '').replace('**Command 2:**', '').replace('**Command 3:**', '').replace('`', '').strip()
                
                if cmd_line and not cmd_line.startswith('#') and not cmd_line.startswith('**Explanation'):
                    # Replace placeholders with actual values
                    processed_line = cmd_line.replace('<url>', url).replace('<target>', subdomain).replace('<domain>', subdomain)
                    commands.append(processed_line)
                    continue  # Don't add to explanation
            
            if not explanation_started:
                # This is a command line (old logic for backward compatibility)
                if line and not line.startswith('#') and not line.startswith('**') and not line.startswith('*'):
                    # Replace placeholders with actual values
                    processed_line = line.replace('<url>', url).replace('<target>', subdomain).replace('<domain>', subdomain)
                    commands.append(processed_line)
            else:
                explanation_lines.append(line)

        explanation = "\n".join(explanation_lines).strip()
        
        # Remove duplicates while preserving order
        unique_commands = []
        seen = set()
        for cmd in commands:
            if cmd not in seen:
                unique_commands.append(cmd)
                seen.add(cmd)
        
        # Filter out already executed commands
        executed_cmds = [cmd.get('command', '') for cmd in executed_commands]
        filtered_commands = [cmd for cmd in unique_commands if cmd not in executed_cmds]
        
        # Additional termination check based on output analysis
        should_terminate = False
        if not filtered_commands or len(filtered_commands) == 0:
            should_terminate = True
            
        # Check if explanation suggests termination
        if any(term in explanation.lower() for term in ['no commands', 'terminate', 'complete', 'finished', 'no further']):
            should_terminate = True
            
        print(f"🎯 Generated {len(filtered_commands)} new commands for depth {current_depth}")
        print("Commands:", filtered_commands[:3])  # Limit to 3 commands

        # If LLM produced nothing useful, fall back to INTELLIGENT heuristics
        # based on scan_data (open ports, httpx_url, detected techs).
        if (not filtered_commands or len(filtered_commands) == 0) and not should_terminate:
            heuristics = []
            # Prefer explicit httpx_url when present
            target_url = scan_data.get('httpx_url') or scan_data.get('httpx_url_https') or f"https://{subdomain}"

            # Collect open ports from common locations
            ports = []
            nmap_section = scan_data.get('nmap') if isinstance(scan_data.get('nmap'), dict) else {}
            if isinstance(nmap_section, dict):
                ports = nmap_section.get('open_ports') or nmap_section.get('ports') or []
            if not ports:
                ports = scan_data.get('open_ports') or scan_data.get('nmap_open_ports') or []
            # Normalize ports list
            try:
                ports = [int(p) for p in ports]
            except Exception:
                ports = [int(p) for p in ports if isinstance(p, int) or (isinstance(p, str) and p.isdigit())] if ports else []

            # INTELLIGENT PORT-SPECIFIC SCANNING (prioritize interesting services)
            interesting_ports = {
                21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp', 53: 'dns',
                80: 'http', 110: 'pop3', 143: 'imap', 443: 'https', 445: 'smb',
                1433: 'mssql', 2000: 'cisco-sccp', 3306: 'mysql', 3389: 'rdp',
                5060: 'sip', 5432: 'postgres', 5900: 'vnc', 8080: 'http-alt',
                8443: 'https-alt', 27017: 'mongodb'
            }
            
            if ports:
                # Prioritize non-HTTP ports for deep scanning with vulnerability scripts
                non_http_ports = [p for p in ports if p not in [80, 443, 8080, 8443]]
                if non_http_ports:
                    for port in non_http_ports[:3]:  # Scan top 3 non-HTTP ports with NSE vuln scripts
                        service = interesting_ports.get(port, 'unknown')
                        heuristics.append(f"nmap -sV -sC -p {port} --script=vuln {subdomain}")
                        # Add service-specific tests
                        if port == 22:  # SSH
                            heuristics.append(f"nmap -p {port} --script ssh-auth-methods,ssh-publickey-acceptance {subdomain}")
                        elif port == 5060:  # SIP
                            heuristics.append(f"nmap -sU -p {port} --script sip-methods,sip-enum-users {subdomain}")
                        elif port == 3306:  # MySQL
                            heuristics.append(f"nmap -p {port} --script mysql-info,mysql-vuln-cve2012-2122 {subdomain}")
                        elif port == 27017:  # MongoDB
                            heuristics.append(f"nmap -p {port} --script mongodb-info,mongodb-databases {subdomain}")
                else:
                    # All ports are HTTP - do comprehensive version scan
                    port_list = ",".join(str(p) for p in sorted(set(ports)))
                    heuristics.append(f"nmap -sV -sC -p {port_list} {subdomain}")

            # If we have an HTTP(S) URL, do SMART web probing with critical security checks
            if target_url:
                # Check if already did basic curl - avoid repeats
                already_curled = any('curl -I' in cmd.get('command', '') for cmd in executed_commands)
                
                if not already_curled:
                    heuristics.append(f"curl -v {target_url}")  # Verbose for full header analysis
                
                # Check for critical security files and endpoints (prioritized by importance)
                security_paths = [
                    '/.well-known/security.txt',  # Security contact info
                    '/robots.txt',                 # Disallowed paths
                    '/.git/config',                # Exposed git repo
                    '/.env',                       # Environment variables
                    '/admin',                      # Admin panel
                    '/api/v1',                     # API endpoint
                    '/swagger.json',               # API documentation
                    '/.aws/credentials',           # AWS credentials
                    '/wp-admin',                   # WordPress admin
                    '/phpmyadmin'                  # phpMyAdmin
                ]
                for path in security_paths[:6]:  # Check top 6 critical paths
                    heuristics.append(f"curl -I {target_url}{path}")
                
                # Aggressive web tech fingerprinting if not done
                already_whatweb = any('whatweb' in cmd.get('command', '') for cmd in executed_commands)
                if not already_whatweb:
                    heuristics.append(f"whatweb {target_url} --aggression 3")

            # DNS INTELLIGENCE GATHERING (comprehensive record analysis)
            dns_already_checked = any('dig' in cmd.get('command', '') for cmd in executed_commands)
            if not dns_already_checked:
                heuristics.append(f"dig {subdomain} TXT")     # SPF, DMARC, verification records
                heuristics.append(f"dig {subdomain} CNAME")   # DNS chain for cloud providers
                heuristics.append(f"dig {subdomain} MX")      # Mail servers (email security)
                heuristics.append(f"dig {subdomain} NS")      # Name servers (DNS infrastructure)

            # TECHNOLOGY-SPECIFIC PROBES
            techs = scan_data.get('httpx_tech') or scan_data.get('httpx_techs') or scan_data.get('tech') or []
            if isinstance(techs, str):
                techs = [techs]
            
            for tech in techs:
                tech_lower = str(tech).lower() if tech else ''
                if 'wordpress' in tech_lower:
                    heuristics.append(f"wpscan --url {target_url or f'https://{subdomain}'} --enumerate vp,vt,u")
                elif 'joomla' in tech_lower:
                    heuristics.append(f"curl -I {target_url}/administrator")
                elif 'drupal' in tech_lower:
                    heuristics.append(f"curl -I {target_url}/user/login")
                elif 'apache' in tech_lower or 'nginx' in tech_lower:
                    heuristics.append(f"curl -I {target_url}/.htaccess")

            # SQL INJECTION PROBES (if query params found)
            discovered = scan_data.get('discovered_urls') or scan_data.get('httpx_urls') or []
            if isinstance(discovered, str):
                discovered = [discovered]
            for u in discovered:
                try:
                    if isinstance(u, str) and '?' in u:
                        heuristics.append(f'sqlmap -u "{u}" --batch --risk=1 --level=1')
                        break
                except Exception:
                    continue

            # Deduplicate while preserving order
            seen_h = set()
            heur_unique = []
            for h in heuristics:
                if h not in seen_h:
                    heur_unique.append(h)
                    seen_h.add(h)

            # Filter out already executed commands
            executed_cmds_set = {cmd.get('command', '') for cmd in executed_commands}
            heur_unique = [h for h in heur_unique if h not in executed_cmds_set]

            if heur_unique:
                filtered_commands = heur_unique[:6]  # Top 6 most relevant security commands
                should_terminate = False
                explanation = explanation or f'Intelligent heuristics: comprehensive analysis of {len(ports)} open ports, {len(techs)} technologies, and security-critical endpoints.'
                print(f"🔁 Falling back to INTELLIGENT heuristics: generated {len(filtered_commands)} commands")
                print(f"   Commands: {filtered_commands[:3]}...")
            else:
                # Nothing to do — terminate scanning
                should_terminate = True
                explanation = explanation or 'All heuristic vectors exhausted; no further commands available.'
        
        # Update terminator if provided
        if scan_terminator:
            scan_terminator.increment_command_count()
            if filtered_commands:
                scan_terminator.record_success()
            else:
                scan_terminator.record_failure()
        
        return {
            "commands": filtered_commands[:6] if not should_terminate else [],  # Up to 6 important commands
            "explanation": explanation if explanation else "Commands suggested based on scan findings.",
            "context_depth": current_depth,
            "total_generated": len(unique_commands),
            "filtered_out": len(unique_commands) - len(filtered_commands),
            "terminated": should_terminate,
            "termination_reason": "No more commands to execute" if should_terminate else None
        }

    except Exception as e:
        print("⚠️ Error parsing commands and explanation:", e)
        if scan_terminator:
            scan_terminator.record_failure()
        return {
            "commands": [],
            "explanation": f"No commands available due to error: {str(e)}",
            "context_depth": current_depth,
            "total_generated": 0,
            "filtered_out": 0,
            "terminated": True,
            "termination_reason": f"Error: {str(e)}"
        }

# === Enhanced Command Output Analysis ===
def analyze_command_output(command, output, subdomain):
    """
    Analyze command output to identify vulnerabilities and suggest next steps
    Now includes termination recommendations
    """
    def _sanitize_local2(o):
        if isinstance(o, ObjectId):
            return str(o)
        if isinstance(o, datetime):
            return o.isoformat()
        if isinstance(o, dict):
            return {k: _sanitize_local2(v) for k, v in o.items()}
        if isinstance(o, list):
            return [_sanitize_local2(v) for v in o]
        return o

    message = f"""
Analyze this penetration testing command output and identify:

1. **Vulnerabilities found** (with severity)
2. **Interesting findings** (exposed services, directories, etc.)
3. **False positives** to ignore
4. **Immediate next steps** for exploitation
5. **Should scanning continue?** (yes/no based on findings)

**Command:** {command}
**Target:** {subdomain}
**Output:**
{output[:2000]}{'...(truncated)' if len(output) > 2000 else ''}

Respond in JSON format:
{{
  "vulnerabilities": [
    {{"type": "vulnerability_name", "severity": "high/medium/low", "description": "details"}}
  ],
  "interesting_findings": ["finding1", "finding2"],
  "next_exploitation_steps": ["step1", "step2"],
  "confidence": "high/medium/low",
  "continue_scanning": true/false,
  "termination_reason": "reason if continue_scanning is false"
}}
"""

    try:
        raw = call_cohere_chat(message, temperature=0.3, max_tokens=600)
        match = re.search(r"\{[\s\S]*\}", raw)
        if match:
            result = json.loads(match.group())
            # Ensure required fields exist
            if "continue_scanning" not in result:
                result["continue_scanning"] = len(result.get("vulnerabilities", [])) > 0 or len(result.get("interesting_findings", [])) > 0
            return result
        else:
            return {
                "vulnerabilities": [], 
                "interesting_findings": [], 
                "next_exploitation_steps": [], 
                "confidence": "low",
                "continue_scanning": False,
                "termination_reason": "Failed to parse output"
            }
    except Exception as e:
        print(f"⚠️ Output analysis error: {e}")
        return {
            "vulnerabilities": [], 
            "interesting_findings": [], 
            "next_exploitation_steps": [], 
            "confidence": "low",
            "continue_scanning": False,
            "termination_reason": f"Analysis error: {str(e)}"
        }

# === Example usage with termination ===
def run_recursive_scan_with_termination(subdomain, initial_scan_data):
    """
    Example function showing how to implement recursive scanning with proper termination
    """
    print(f"🚀 Starting recursive scan for {subdomain}")
    
    # Initialize terminator
    scan_terminator = ScanTerminator(MAX_SCAN_DEPTH, MAX_TOTAL_COMMANDS, MAX_SCAN_DURATION)
    
    scan_data = initial_scan_data.copy()
    scan_data["subdomain"] = subdomain
    scan_data["current_depth"] = 0
    scan_data["executed_commands"] = []
    
    while True:
        # Get next commands
        result = get_next_commands(scan_data, scan_terminator)
        
        # Check if terminated
        if result.get("terminated", False):
            print(f"✅ Scan completed: {result.get('explanation')}")
            break
            
        commands = result.get("commands", [])
        if not commands:
            print("✅ No more commands to execute")
            break
            
        # Execute commands (you would implement actual command execution here)
        for cmd in commands:
            print(f"🔍 Executing: {cmd}")
            # Simulate command execution
            time.sleep(MIN_TIME_BETWEEN_COMMANDS)
            
            # Add to executed commands
            scan_data["executed_commands"].append({
                "command": cmd,
                "output": "simulated output",  # Replace with actual output
                "timestamp": time.time()
            })
            
            # Check termination after each command
            if scan_terminator.should_terminate(scan_data["current_depth"], scan_data):
                print("🛑 Terminating due to limits")
                return scan_data
        
        # Increment depth for next iteration
        scan_data["current_depth"] += 1
    
    return scan_data

