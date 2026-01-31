"""
Parallel Scanner - Optimized for concurrent execution of scanning tools
Uses concurrent.futures for thread-pool based parallelism and asyncio for I/O optimization
Pipeline: Subfinder -> (DNSx || HTTPx || Nuclei) in parallel
"""
import subprocess
import json
import tempfile
import os
import ssl
import socket
import requests
import shutil
import re
from datetime import datetime
from pathlib import Path
from typing import Generator, Dict, List, Optional, Tuple
from concurrent.futures import ThreadPoolExecutor, as_completed
import pytz
from .tool_manager import get_tool_manager

# Import LLM functions for risk scoring
try:
    from llm.cohere_cve_lookup import get_risk_score_and_suggestions
    LLM_AVAILABLE = True
except ImportError:
    LLM_AVAILABLE = False
    print("⚠️ LLM module not available - risk scoring will be skipped")

# IST timezone
IST = pytz.timezone("Asia/Kolkata")

def log_message(message: str, level: str = "info", subdomain_index: int = None, total_subdomains: int = None) -> str:
    """Create a log message in SSE format"""
    ist_time = datetime.now(IST).isoformat()
    prefix = f"[{subdomain_index}/{total_subdomains}] " if subdomain_index and total_subdomains else ""
    return f"data: {json.dumps({'type': 'log', 'message': f'{prefix}{message}', 'level': level, 'timestamp': ist_time})}\n\n"


def data_message(payload: Dict) -> str:
    """Create a data message in SSE format"""
    return f"data: {json.dumps(payload)}\n\n"


class ParallelScanner:
    """Scanner optimized for parallel execution of tools"""
    
    def __init__(self, max_workers: int = 8):
        """
        Initialize parallel scanner
        
        Args:
            max_workers: Maximum number of concurrent threads (default: 8)
        """
        self.tool_manager = get_tool_manager()
        self.ensure_tools_installed()
        self.max_workers = max_workers
        print(f"🚀 Parallel Scanner initialized with {max_workers} worker threads")
    
    def ensure_tools_installed(self):
        """Ensure all required tools are installed"""
        print("🔧 Checking and installing required tools...")
        results = self.tool_manager.ensure_all_tools()
        
        failed_tools = [tool for tool, status in results.items() if not status]
        if failed_tools:
            print(f"⚠️  Warning: Some tools failed to install: {', '.join(failed_tools)}")
        else:
            print("✅ All tools are ready!")
    
    def run_subfinder(self, domain: str) -> List[str]:
        """
        Run subfinder to enumerate subdomains
        
        Args:
            domain: Target domain
        
        Returns:
            List of discovered subdomains
        """
        subfinder_cmd = self.tool_manager.get_tool_command('subfinder')
        if not subfinder_cmd:
            raise Exception("Subfinder not available")
        
        print(f"🔍 Running Subfinder on {domain}...")
        
        try:
            result = subprocess.run(
                [subfinder_cmd, '-d', domain, '-silent'],
                capture_output=True,
                text=True,
                timeout=300  # 5 minutes timeout
            )
            
            if result.returncode != 0:
                print(f"⚠️  Subfinder warning: {result.stderr}")
            
            subdomains = list(set(result.stdout.strip().splitlines()))
            subdomains = [s.strip() for s in subdomains if s.strip()]
            
            print(f"✅ Subfinder found {len(subdomains)} subdomains")
            return subdomains
            
        except subprocess.TimeoutExpired:
            print("❌ Subfinder timeout after 5 minutes")
            return []
        except Exception as e:
            print(f"❌ Subfinder error: {str(e)}")
            return []
    
    def run_dnsx(self, subdomains: List[str]) -> List[Dict]:
        """
        Run dnsx to resolve DNS records
        
        Args:
            subdomains: List of subdomains to resolve
        
        Returns:
            List of DNS resolution data
        """
        dnsx_cmd = self.tool_manager.get_tool_command('dnsx')
        if not dnsx_cmd or not subdomains:
            return []
        
        print(f"🌐 Running DNSx on {len(subdomains)} subdomains...")
        
        try:
            # Create temp file with subdomains
            with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.txt') as f:
                f.write('\n'.join(subdomains))
                temp_file = f.name
            
            result = subprocess.run(
                [dnsx_cmd, '-l', temp_file, '-json', '-silent', '-a', '-cname', '-mx', '-ns', '-txt', '-resp'],
                capture_output=True,
                text=True,
                timeout=300
            )
            
            # Clean up temp file
            try:
                os.unlink(temp_file)
            except:
                pass
            
            if result.returncode != 0:
                print(f"⚠️  DNSx warning: {result.stderr}")
            
            # Parse JSON output
            dns_results = []
            for line in result.stdout.strip().splitlines():
                if line.strip():
                    try:
                        data = json.loads(line)
                        dns_results.append(data)
                    except json.JSONDecodeError:
                        continue
            
            print(f"✅ DNSx resolved {len(dns_results)} records")
            return dns_results
            
        except subprocess.TimeoutExpired:
            print("❌ DNSx timeout after 5 minutes")
            return []
        except Exception as e:
            print(f"❌ DNSx error: {str(e)}")
            return []
    
    def run_httpx(self, subdomains: List[str]) -> List[Dict]:
        """
        Run httpx to probe HTTP/HTTPS services
        
        Args:
            subdomains: List of subdomains to probe
        
        Returns:
            List of HTTP probe results
        """
        httpx_cmd = self.tool_manager.get_tool_command('httpx')
        if not httpx_cmd or not subdomains:
            return []
        
        print(f"🌐 Running HTTPx on {len(subdomains)} subdomains...")
        
        try:
            # Create temp file with subdomains
            with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.txt') as f:
                f.write('\n'.join(subdomains))
                temp_file = f.name
            
            result = subprocess.run(
                [httpx_cmd, '-l', temp_file, '-json', '-silent', 
                 '-title', '-status-code', '-tech-detect', '-ip', '-cname',
                 '-content-length', '-web-server', '-tls-probe', '-follow-redirects'],
                capture_output=True,
                text=True,
                timeout=600  # 10 minutes for HTTP probing
            )
            
            # Clean up temp file
            try:
                os.unlink(temp_file)
            except:
                pass
            
            if result.returncode != 0:
                print(f"⚠️  HTTPx warning: {result.stderr}")
            
            # Parse JSON output
            http_results = []
            for line in result.stdout.strip().splitlines():
                if line.strip():
                    try:
                        data = json.loads(line)
                        http_results.append(data)
                    except json.JSONDecodeError:
                        continue
            
            print(f"✅ HTTPx probed {len(http_results)} live services")
            return http_results
            
        except subprocess.TimeoutExpired:
            print("❌ HTTPx timeout after 10 minutes")
            return []
        except Exception as e:
            print(f"❌ HTTPx error: {str(e)}")
            return []

    def run_naabu(self, subdomains: List[str]) -> List[Dict]:
        """
        Run naabu to find open ports
        """
        naabu_cmd = self.tool_manager.get_tool_command('naabu')
        if not naabu_cmd or not subdomains:
            return []

        print(f"🚪 Running Naabu on {len(subdomains)} subdomains...")

        try:
            with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.txt') as f:
                f.write('\n'.join(subdomains))
                temp_file = f.name

            result = subprocess.run(
                [naabu_cmd, '-l', temp_file, '-json', '-silent', '-top-ports', '100'],
                capture_output=True,
                text=True,
                timeout=300
            )

            try:
                os.unlink(temp_file)
            except:
                pass

            if result.returncode != 0:
                print(f"⚠️  Naabu warning: {result.stderr}")

            naabu_results = []
            for line in result.stdout.strip().splitlines():
                if line.strip():
                    try:
                        naabu_results.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue

            print(f"✅ Naabu found {len(naabu_results)} open ports")
            return naabu_results
        except subprocess.TimeoutExpired:
            print("❌ Naabu timeout after 5 minutes")
            return []
        except Exception as e:
            print(f"❌ Naabu error: {str(e)}")
            return []

    def run_gau(self, domain: str) -> List[str]:
        """Run gau to collect historical URLs"""
        gau_cmd = self.tool_manager.get_tool_command('gau')
        if not gau_cmd:
            return []

        print(f"🧠 Running GAU on {domain}...")
        try:
            result = subprocess.run(
                [gau_cmd, domain],
                capture_output=True,
                text=True,
                timeout=300
            )
            if result.returncode != 0:
                print(f"⚠️  GAU warning: {result.stderr}")
            urls = [u.strip() for u in result.stdout.splitlines() if u.strip()]
            print(f"✅ GAU found {len(urls)} URLs")
            return urls
        except subprocess.TimeoutExpired:
            print("❌ GAU timeout after 5 minutes")
            return []
        except Exception as e:
            print(f"❌ GAU error: {str(e)}")
            return []

    def run_waybackurls(self, domain: str) -> List[str]:
        """Run waybackurls to collect historical URLs"""
        wayback_cmd = self.tool_manager.get_tool_command('waybackurls')
        if not wayback_cmd:
            return []

        print(f"🧠 Running waybackurls on {domain}...")
        try:
            result = subprocess.run(
                [wayback_cmd],
                input=domain,
                capture_output=True,
                text=True,
                timeout=300
            )
            if result.returncode != 0:
                print(f"⚠️  waybackurls warning: {result.stderr}")
            urls = [u.strip() for u in result.stdout.splitlines() if u.strip()]
            print(f"✅ waybackurls found {len(urls)} URLs")
            return urls
        except subprocess.TimeoutExpired:
            print("❌ waybackurls timeout after 5 minutes")
            return []
        except Exception as e:
            print(f"❌ waybackurls error: {str(e)}")
            return []

    def run_testssl(self, host: str) -> Dict:
        """Run testssl.sh for TLS details (if bash is available)"""
        testssl_path = self.tool_manager.get_tool_command('testssl')
        if not testssl_path:
            return {}

        bash_path = shutil.which('bash')
        if not bash_path:
            print("⚠️  bash not found; skipping testssl.sh")
            return {}

        print(f"🔐 Running testssl.sh on {host}...")
        try:
            result = subprocess.run(
                [bash_path, testssl_path, '--quiet', '--fast', host],
                capture_output=True,
                text=True,
                timeout=600
            )
            if result.returncode != 0:
                print(f"⚠️  testssl warning: {result.stderr}")

            output = result.stdout
            versions = []
            weak_ciphers = []
            deprecated = []

            for line in output.splitlines():
                l = line.strip()
                if not l:
                    continue
                if any(v in l for v in ['TLS 1.3', 'TLS 1.2', 'TLS 1.1', 'TLS 1.0', 'SSL 3', 'SSL 2']):
                    if 'offered' in l or 'supported' in l:
                        match = re.search(r'(TLS\s1\.[0-3]|SSL\s[23])', l)
                        if match:
                            ver = match.group(1)
                            if ver not in versions:
                                versions.append(ver)
                            if ver in ['SSL 2', 'SSL 3', 'TLS 1.0', 'TLS 1.1'] and ver not in deprecated:
                                deprecated.append(ver)
                if any(c in l for c in ['RC4', '3DES', 'NULL', 'EXPORT', 'CBC']) and ('offered' in l or 'accepted' in l):
                    weak_ciphers.append(l)

            return {
                'tls_versions_supported': versions,
                'tls_weak_ciphers': weak_ciphers[:20],
                'tls_deprecated_protocols': deprecated
            }
        except subprocess.TimeoutExpired:
            print("❌ testssl timeout after 10 minutes")
            return {}
        except Exception as e:
            print(f"❌ testssl error: {str(e)}")
            return {}
    
    def run_nuclei(self, urls: List[str], severity: str = None) -> List[Dict]:
        """
        Run nuclei for vulnerability scanning
        
        Args:
            urls: List of URLs to scan
            severity: Filter by severity (critical, high, medium, low, info)
        
        Returns:
            List of vulnerability findings
        """
        nuclei_cmd = self.tool_manager.get_tool_command('nuclei')
        if not nuclei_cmd or not urls:
            return []
        
        print(f"🔍 Running Nuclei on {len(urls)} URLs...")
        
        try:
            # Create temp file with URLs
            with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.txt') as f:
                f.write('\n'.join(urls))
                temp_file = f.name
            
            cmd = [nuclei_cmd, '-l', temp_file, '-json', '-silent', '-timeout', '10', '-retries', '1']
            
            if severity:
                cmd.extend(['-severity', severity])
            
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=1800  # 30 minutes for nuclei scanning
            )
            
            # Clean up temp file
            try:
                os.unlink(temp_file)
            except:
                pass
            
            if result.returncode != 0:
                print(f"⚠️  Nuclei warning: {result.stderr}")
            
            # Parse JSON output
            vulnerabilities = []
            for line in result.stdout.strip().splitlines():
                if line.strip():
                    try:
                        data = json.loads(line)
                        vulnerabilities.append(data)
                    except json.JSONDecodeError:
                        continue
            
            print(f"✅ Nuclei found {len(vulnerabilities)} potential vulnerabilities")
            return vulnerabilities
            
        except subprocess.TimeoutExpired:
            print("❌ Nuclei timeout after 30 minutes")
            return []
        except Exception as e:
            print(f"❌ Nuclei error: {str(e)}")
            return []
    
    def run_complete_scan_parallel(self, domain: str, collection, scan_id: str = None) -> Generator[str, None, None]:
        """
        Run complete scanning pipeline with PARALLEL execution
        
        Key improvements:
        - DNSx, HTTPx, and Nuclei run IN PARALLEL after Subfinder completes
        - Uses ThreadPoolExecutor for concurrent execution
        - Proper task grouping for optimal performance
        
        Args:
            domain: Target domain to scan
            collection: MongoDB collection to store results
            scan_id: Optional scan ID (auto-generated if not provided)
        
        Yields:
            SSE formatted log messages and results
        """
        if scan_id is None:
            scan_id = datetime.now(IST).strftime("%Y%m%d%H%M%S") + "_" + str(os.urandom(4).hex())
        
        yield log_message(f"🚀 Starting PARALLEL comprehensive scan for: {domain}")
        yield log_message(f"📋 Scan ID: {scan_id}")
        
        # Step 1: Subfinder - Enumerate subdomains (must run first)
        yield log_message("🔍 Step 1/4: Enumerating subdomains with Subfinder...")
        subdomains = self.run_subfinder(domain)
        
        if not subdomains:
            yield log_message("❌ No subdomains found. Scan aborted.", "error")
            return
        
        yield log_message(f"✅ Found {len(subdomains)} subdomains", "success")
        
        # Step 2-4: Run DNSx, HTTPx, and Nuclei CONCURRENTLY
        # Using ThreadPoolExecutor for parallel execution
        yield log_message("⚡ Running DNSx, HTTPx, and vulnerability scanning in PARALLEL...")
        
        dns_results = []
        http_results = []
        naabu_results = []
        gau_urls = []
        wayback_urls = []
        
        try:
            with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
                # Submit core tasks
                yield log_message("📤 Submitting all parallel tasks...", "info")
                dns_future = executor.submit(self.run_dnsx, subdomains)
                httpx_future = executor.submit(self.run_httpx, subdomains)
                naabu_future = executor.submit(self.run_naabu, subdomains)
                gau_future = executor.submit(self.run_gau, domain)
                wayback_future = executor.submit(self.run_waybackurls, domain)

                # Collect results with timeouts - DON'T BLOCK INDEFINITELY
                yield log_message("⏳ Collecting DNSx results...", "info")
                try:
                    dns_results = dns_future.result(timeout=300)  # 5 min timeout
                    yield log_message(f"✅ DNSx completed: Resolved {len(dns_results)} records", "success")
                except Exception as e:
                    yield log_message(f"⚠️  DNSx failed: {str(e)}", "warn")
                    dns_results = []

                yield log_message("⏳ Collecting HTTPx results...", "info")
                try:
                    http_results = httpx_future.result(timeout=600)  # 10 min timeout
                    yield log_message(f"✅ HTTPx completed: Found {len(http_results)} live services", "success")
                except Exception as e:
                    yield log_message(f"⚠️  HTTPx failed: {str(e)}", "warn")
                    http_results = []

                yield log_message("⏳ Collecting Naabu results...", "info")
                try:
                    naabu_results = naabu_future.result(timeout=300)  # 5 min timeout
                    yield log_message(f"✅ Naabu completed: Found {len(naabu_results)} open ports", "success")
                except Exception as e:
                    yield log_message(f"⚠️  Naabu failed: {str(e)}", "warn")
                    naabu_results = []

                yield log_message("⏳ Collecting GAU results...", "info")
                try:
                    gau_urls = gau_future.result(timeout=300)  # 5 min timeout
                    yield log_message(f"✅ GAU completed: Found {len(gau_urls)} URLs", "success")
                except Exception as e:
                    yield log_message(f"⚠️  GAU failed: {str(e)}", "warn")
                    gau_urls = []

                yield log_message("⏳ Collecting Waybackurls results...", "info")
                try:
                    wayback_urls = wayback_future.result(timeout=300)  # 5 min timeout
                    yield log_message(f"✅ Waybackurls completed: Found {len(wayback_urls)} URLs", "success")
                except Exception as e:
                    yield log_message(f"⚠️  Waybackurls failed: {str(e)}", "warn")
                    wayback_urls = []
                
                yield log_message("✅ All parallel tasks completed!", "success")
        except Exception as e:
            yield log_message(f"❌ Parallel execution failed: {str(e)}", "error")
        
        # Step 4: Nuclei - Vulnerability scanning (only on live URLs)
        yield log_message("🔄 Processing results and preparing for vulnerability scan...", "info")
        dns_lookup = {}
        for item in dns_results:
            host = item.get('host') or item.get('name')
            if host:
                dns_lookup[host] = item
        http_lookup = {}
        live_urls = []
        for item in http_results:
            input_domain = item.get('input') or item.get('host') or ''
            if not input_domain and item.get('url'):
                # Fallback to hostname from URL
                try:
                    from urllib.parse import urlparse
                    parsed = urlparse(item.get('url'))
                    input_domain = parsed.netloc or parsed.path
                except Exception:
                    input_domain = ''

            if input_domain:
                http_lookup[input_domain] = item
            if item.get('url'):
                live_urls.append(item['url'])
        
        vulnerabilities_by_host = {}
        naabu_lookup: Dict[str, List[int]] = {}
        for entry in naabu_results:
            host = entry.get('host') or entry.get('ip') or entry.get('domain')
            port = entry.get('port')
            if host and port:
                naabu_lookup.setdefault(host, []).append(port)
        
        if live_urls:
            yield log_message(f"🔍 Step 4/4: Scanning {len(live_urls)} live services for vulnerabilities...", "info")
            try:
                yield log_message(f"⏳ Running Nuclei on {len(live_urls)} URLs (this may take a while)...", "info")
                vulnerabilities = self.run_nuclei(live_urls)
                yield log_message(f"✅ Nuclei scan completed", "success")
                
                # Group vulnerabilities by host
                for vuln in vulnerabilities:
                    host = vuln.get('host', vuln.get('matched-at', ''))
                    if host:
                        # Extract hostname from URL
                        try:
                            from urllib.parse import urlparse
                            parsed = urlparse(host)
                            hostname = parsed.netloc or parsed.path
                            
                            if hostname not in vulnerabilities_by_host:
                                vulnerabilities_by_host[hostname] = []
                            vulnerabilities_by_host[hostname].append(vuln)
                        except Exception as parse_err:
                            yield log_message(f"⚠️  Error parsing URL {host}: {str(parse_err)}", "warn")
                            continue
                
                total_vulns = len(vulnerabilities)
                yield log_message(f"✅ Nuclei completed: Found {total_vulns} potential vulnerabilities", "success" if total_vulns > 0 else "info")
            except Exception as nuclei_err:
                yield log_message(f"❌ Nuclei scan error: {str(nuclei_err)[:200]}", "warn")
                vulnerabilities_by_host = {}
        else:
            yield log_message(f"⚠️  Step 4/4: Skipping Nuclei (no live services found)", "warn")
        
        # Combine all data and store in MongoDB
        yield log_message(f"💾 Storing {len(subdomains)} results in database...")
        
        total = len(subdomains)
        stored_count = 0
        
        for idx, subdomain in enumerate(subdomains, 1):
            try:
                # Build comprehensive result document
                result_doc = {
                    "scan_id": scan_id,
                    "domain": domain,
                    "subdomain": subdomain,
                    "scanned_at": datetime.now(IST).isoformat(),
                    "found_by": "subfinder",
                    "executed_commands": []
                }
                
                # Add DNS data
                if subdomain in dns_lookup:
                    dns_data = dns_lookup[subdomain]
                    result_doc.update({
                        f"dnsx_{k}": v for k, v in dns_data.items()
                    })
                    result_doc["executed_commands"].append({
                        "command": f"dnsx -a -cname -mx -ns -txt -resp {subdomain}",
                        "output": f"records: {len(dns_data.get('a', []) or [])}"
                    })
                    
                    # Extract specific DNS fields for easy access
                    result_doc['dns_a'] = dns_data.get('a', [])
                    result_doc['dns_cname'] = dns_data.get('cname', [])
                    result_doc['dns_mx'] = dns_data.get('mx', [])
                    result_doc['dns_ns'] = dns_data.get('ns', [])
                    result_doc['dns_txt'] = dns_data.get('txt', [])
                    result_doc['dnsx_record_type'] = 'CNAME' if dns_data.get('cname') else ('A' if dns_data.get('a') else 'N/A')
                
                # Add HTTP data with proper field extraction
                if subdomain in http_lookup:
                    http_data = http_lookup[subdomain]
                    
                    # Store all raw httpx data
                    result_doc.update({
                        f"httpx_{k}": v for k, v in http_data.items()
                    })
                    
                    # Extract commonly used fields for easier frontend access
                    result_doc['httpx_title'] = http_data.get('title', 'N/A')
                    result_doc['httpx_webserver'] = http_data.get('webserver', 'N/A')
                    result_doc['httpx_tech'] = http_data.get('tech', [])
                    result_doc['httpx_status_code'] = http_data.get('status_code')
                    result_doc['httpx_content_length'] = http_data.get('content_length')
                    result_doc['httpx_url'] = http_data.get('url')
                    result_doc['httpx_host'] = http_data.get('host')
                    result_doc['httpx_ip'] = http_data.get('a', [http_data.get('host')] if http_data.get('host') else [])

                    # Legacy HTTP/HTTPS fields for UI compatibility
                    url = http_data.get('url') or ''
                    status_code = http_data.get('status_code')
                    final_url = http_data.get('final_url') or http_data.get('url')
                    redirect_chain = http_data.get('chain') or http_data.get('redirects') or http_data.get('location')
                    response_time = http_data.get('duration') or http_data.get('time') or http_data.get('response_time')
                    result_doc['httpx_final_url'] = final_url
                    result_doc['httpx_redirect_chain'] = redirect_chain
                    result_doc['httpx_response_time'] = response_time
                    if url.startswith('https://'):
                        result_doc['https'] = [status_code, None, url]
                        result_doc['https_reachable'] = True
                        result_doc['http_reachable'] = False
                    elif url.startswith('http://'):
                        result_doc['http'] = [status_code, None, url]
                        result_doc['http_reachable'] = True
                        result_doc['https_reachable'] = False
                    else:
                        result_doc['http'] = [status_code, None, None]
                        result_doc['https'] = [status_code, None, None]
                        result_doc['http_reachable'] = False
                        result_doc['https_reachable'] = False
                    
                    # Extract TLS/SSL details if present
                    if 'tls' in http_data and isinstance(http_data['tls'], dict):
                        tls_data = http_data['tls']
                        result_doc['httpx_tls_version'] = (
                            tls_data.get('tls_version') or tls_data.get('version') or tls_data.get('protocol') or tls_data.get('ssl_version') or 'N/A'
                        )
                        result_doc['httpx_tls_host'] = http_data.get('host') or subdomain
                        result_doc['httpx_tls_port'] = tls_data.get('port') or http_data.get('port')
                        result_doc['httpx_tls_subject_cn'] = tls_data.get('subject_cn') or tls_data.get('subject_common_name')
                        result_doc['httpx_tls_subject_an'] = tls_data.get('subject_an') or tls_data.get('dns_names')
                        result_doc['httpx_tls_issuer_cn'] = tls_data.get('issuer_cn')
                        result_doc['httpx_tls_issuer_org'] = tls_data.get('issuer_org')
                        result_doc['httpx_tls_not_before'] = tls_data.get('not_before')
                        result_doc['httpx_tls_not_after'] = tls_data.get('not_after')
                        result_doc['httpx_tls_cipher'] = tls_data.get('cipher')
                        result_doc['httpx_tls_wildcard_certificate'] = tls_data.get('wildcard')
                        result_doc['httpx_tls_probe_status'] = True
                    else:
                        result_doc['httpx_tls_probe_status'] = False

                    # Legacy cert field expected by UI (tuple-like array)
                    if result_doc.get('httpx_tls_probe_status'):
                        result_doc['cert'] = [True, result_doc.get('httpx_tls_subject_cn'), result_doc.get('httpx_tls_issuer_cn')]
                    else:
                        result_doc['cert'] = [False]
                    result_doc["executed_commands"].append({
                        "command": f"httpx -silent -status-code -title -tech-detect {subdomain}",
                        "output": f"status: {http_data.get('status_code')} url: {http_data.get('url')}"
                    })

                # Add Naabu ports (and map to nmap-style structure)
                if subdomain in naabu_lookup:
                    ports = sorted(list(set(naabu_lookup[subdomain])))
                    result_doc['naabu'] = {"open_ports": ports}
                    if not result_doc.get('nmap'):
                        result_doc['nmap'] = {"target": subdomain, "open_ports": ports}
                    result_doc["executed_commands"].append({
                        "command": f"naabu -top-ports 100 {subdomain}",
                        "output": f"open_ports: {ports}"
                    })

                # Add historical endpoints (filtered per subdomain)
                if gau_urls:
                    result_doc['gau_urls'] = [u for u in gau_urls if subdomain in u][:200]
                    result_doc["executed_commands"].append({
                        "command": f"gau {domain}",
                        "output": f"urls_for_subdomain: {len(result_doc['gau_urls'])}"
                    })
                if wayback_urls:
                    result_doc['wayback_urls'] = [u for u in wayback_urls if subdomain in u][:200]
                    result_doc["executed_commands"].append({
                        "command": f"waybackurls < {domain}",
                        "output": f"urls_for_subdomain: {len(result_doc['wayback_urls'])}"
                    })

                # Optional: testssl (only when HTTPS reachable)
                if result_doc.get('https_reachable') is True:
                    tls_scan = self.run_testssl(subdomain)
                    if tls_scan:
                        result_doc.update(tls_scan)
                        result_doc["executed_commands"].append({
                            "command": f"testssl.sh --fast {subdomain}",
                            "output": f"tls_versions: {tls_scan.get('tls_versions_supported', [])}"
                        })
                
                # Add vulnerabilities
                if subdomain in vulnerabilities_by_host:
                    host_vulns = vulnerabilities_by_host[subdomain]
                    result_doc['vulnerabilities'] = host_vulns
                    result_doc['vulnerability_count'] = len(host_vulns)

                    # Extract CVEs for UI
                    cves = []
                    cohere_cves = []
                    for v in host_vulns:
                        info = v.get('info', {}) if isinstance(v.get('info', {}), dict) else {}
                        classification = info.get('classification', {}) if isinstance(info.get('classification', {}), dict) else {}
                        cve_ids = classification.get('cve-id') or classification.get('cve') or v.get('cve') or v.get('cve-id')
                        if isinstance(cve_ids, str):
                            cve_ids = [c.strip() for c in cve_ids.split(',') if c.strip()]
                        if isinstance(cve_ids, list):
                            for cve_id in cve_ids:
                                if cve_id and cve_id not in cves:
                                    cves.append(cve_id)
                                    cohere_cves.append({
                                        'cve': cve_id,
                                        'severity': info.get('severity', ''),
                                        'desc': info.get('description', '') or info.get('name', '')
                                    })

                    if cves:
                        result_doc['cves'] = cves
                        result_doc['cohere_cves'] = cohere_cves
                else:
                    result_doc['vulnerabilities'] = []
                    result_doc['vulnerability_count'] = 0

                # Add LLM-based risk scoring
                if LLM_AVAILABLE:
                    try:
                        risk_summary = get_risk_score_and_suggestions(result_doc)
                        result_doc['risk_score'] = risk_summary.get("risk_score", 0)
                        result_doc['risk_reason'] = risk_summary.get("reason", "Not analyzed")
                        result_doc['risk_suggestions'] = risk_summary.get("suggestions", [])
                    except Exception as llm_err:
                        result_doc['risk_score'] = 0
                        result_doc['risk_reason'] = f"LLM analysis failed: {str(llm_err)}"
                        result_doc['risk_suggestions'] = []
                else:
                    result_doc['risk_score'] = 0
                    result_doc['risk_reason'] = "LLM not available"
                    result_doc['risk_suggestions'] = []
                
                # Store in MongoDB
                collection.update_one(
                    {"scan_id": scan_id, "subdomain": subdomain},
                    {"$set": result_doc},
                    upsert=True
                )
                
                stored_count += 1

                # Emit subdomain record to the client for UI updates
                yield data_message(result_doc)
                
                # Yield progress every 10 records
                if idx % 10 == 0 or idx == total:
                    yield log_message(f"💾 Progress: {idx}/{total} records stored", "info")
                
            except Exception as e:
                yield log_message(f"❌ Error storing {subdomain}: {str(e)[:100]}", "warn")
                continue
        
        yield log_message(f"✅ Scan complete! Stored {stored_count}/{len(subdomains)} results", "success")


def run_parallel_scan_streaming(domain: str, collection, scan_id: str = None) -> Generator[str, None, None]:
    """
    Convenience function to run parallel scan
    
    Args:
        domain: Target domain
        collection: MongoDB collection
        scan_id: Optional scan ID
    
    Yields:
        SSE formatted messages
    """
    scanner = ParallelScanner(max_workers=8)
    yield from scanner.run_complete_scan_parallel(domain, collection, scan_id)


if __name__ == "__main__":
    # Test the scanner
    print("🧪 Testing Parallel Scanner...")
    scanner = ParallelScanner()
    print("✅ Scanner initialized successfully!")
