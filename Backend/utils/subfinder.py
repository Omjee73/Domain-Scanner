import subprocess
import os
import json
import datetime
import uuid
import pytz
import io
import contextlib
from concurrent.futures import ThreadPoolExecutor, as_completed
import threading
from llm.cohere_cve_lookup import get_cve_info, get_risk_score_and_suggestions, get_next_commands

# Constant for IST
IST = pytz.timezone("Asia/Kolkata")

# Thread-safe queue for streaming results
results_lock = threading.Lock()

def log(message, level="info"):
    ist_time = datetime.datetime.now(IST).isoformat()
    return f"data: {json.dumps({'type': 'log', 'message': message, 'level': level, 'timestamp': ist_time})}\n\n"

def result(data):
    return f"data: {json.dumps(data)}\n\n"


# def execute_commands_recursively(commands, context_data, depth, max_depth, scan_id, subdomain_index, total_subdomains,row):
#     """
#     Recursively execute commands suggested by Cohere
    
#     Args:
#         commands: List of commands to execute
#         context_data: Current scan data to provide context to Cohere
#         depth: Current recursion depth
#         max_depth: Maximum allowed depth
#         scan_id: Current scan session ID
#         subdomain_index: Current subdomain being processed
#         total_subdomains: Total number of subdomains
    
#     Yields:
#         Log messages and returns list of executed commands
#     """
#     if depth > max_depth:
#         yield log(f"🛑 [{subdomain_index}/{total_subdomains}] Reached maximum recursion depth ({max_depth})", "warn")
#         return []
    
#     if not commands:
#         yield log(f"✅ [{subdomain_index}/{total_subdomains}] No more commands to execute at depth {depth}", "info")
#         return []
    
#     all_executed = []
    
#     for cmd_index, cmd in enumerate(commands, 1):
#         yield log(f"⚙️ [{subdomain_index}/{total_subdomains}] Depth {depth}/{max_depth} - Executing command {cmd_index}/{len(commands)}: `{cmd}`")
        
#         try:
#             # Execute the command and capture output
#             buf = io.StringIO()
#             with contextlib.redirect_stdout(buf):
#                 run_command(cmd)
            
#             output = buf.getvalue().strip()
#             executed_result = {
#                 "command": cmd,
#                 "output": output,
#                 "error": "",
#                 "return_code": 0,
#                 "depth": depth,
#                 "execution_order": len(all_executed) + 1
#             }
            
#             # Log execution result
#             output_preview = output[:200] + '...' if len(output) > 200 else output
#             yield log(f"📤 [{subdomain_index}/{total_subdomains}] Command output: {output_preview}")
            
#             # Update context data with the new command output
#             updated_context = dict(context_data)
#             if "executed_commands" not in updated_context:
#                 updated_context["executed_commands"] = []
#             updated_context["executed_commands"].append(executed_result)
#             updated_context["last_command_output"] = output
#             updated_context["current_depth"] = depth
            
#             # Get next commands from Cohere based on the output
#             try:
#                 yield log(f"🧠 [{subdomain_index}/{total_subdomains}] Asking Cohere for next commands based on output...")
#                 next_steps = get_next_commands(updated_context)
#                 next_commands = next_steps.get("commands", [])
#                 explanation = next_steps.get("explanation", "No explanation provided.")
#                 row[f"depth_{depth}_command"] = next_commands
#                 row[f"depth_{depth}_explanation"] = explanation
#                 executed_result["cohere_explanation"] = explanation
#                 executed_result["suggested_next_commands"] = next_commands
                
#                 if next_commands:
#                     yield log(f"🎯 [{subdomain_index}/{total_subdomains}] Cohere suggested {len(next_commands)} follow-up commands: {', '.join([f'`{cmd[:30]}...`' if len(cmd) > 30 else f'`{cmd}`' for cmd in next_commands])}")
                    
#                     # Recursively execute the suggested commands
#                     recursive_results = []
#                     recursive_generator = execute_commands_recursively(
#                         next_commands, 
#                         updated_context, 
#                         depth + 1, 
#                         max_depth, 
#                         scan_id, 
#                         subdomain_index, 
#                         total_subdomains
#                     )
                    
#                     # Process the generator to separate logs from results
#                     for item in recursive_generator:
#                         if isinstance(item, str) and item.startswith("data: "):
#                             yield item  # Pass through log messages
#                         elif isinstance(item, list):
#                             recursive_results.extend(item)
                    
#                     executed_result["recursive_commands"] = recursive_results
#                 else:
#                     yield log(f"✅ [{subdomain_index}/{total_subdomains}] Cohere found no follow-up commands needed at depth {depth}")
#                     executed_result["recursive_commands"] = []
                    
#             except Exception as cohere_error:
#                 yield log(f"⚠️ [{subdomain_index}/{total_subdomains}] Cohere analysis failed for command `{cmd}`: {str(cohere_error)}", "warn")
#                 executed_result["cohere_error"] = str(cohere_error)
#                 executed_result["recursive_commands"] = []
            
#             all_executed.append(executed_result)
            
#         except Exception as exec_error:
#             error_result = {
#                 "command": cmd,
#                 "output": "",
#                 "error": str(exec_error),
#                 "return_code": -1,
#                 "depth": depth,
#                 "execution_order": len(all_executed) + 1,
#                 "recursive_commands": []
#             }
#             all_executed.append(error_result)
#             yield log(f"❌ [{subdomain_index}/{total_subdomains}] Error executing `{cmd}`: {str(exec_error)}", "error")
    
#     # Return the results at the end
#     return all_executed

# def run_subfinder_dnsx_httpx_stream(domain, collection, max_recursion_depth=3):
#     """
#     Enhanced subdomain scanning with recursive command execution
    
#     Args:
#         domain: Target domain to scan
#         collection: MongoDB collection to store results
#         max_recursion_depth: Maximum depth for recursive command execution (default: 3)
#     """
#     base_dir = os.path.dirname(os.path.abspath(__file__))
#     tools_dir = os.path.join(base_dir, '..', 'tools')
#     suffix = ".exe" if os.name == "nt" else ""

#     subfinder = os.path.join(tools_dir, f"subfinder{suffix}")
#     dnsx = os.path.join(tools_dir, f"dnsx{suffix}")
#     httpx = os.path.join(tools_dir, f"httpx{suffix}")
#     nuclei = os.path.join(tools_dir, f"nuclei{suffix}")

#     scan_id = datetime.datetime.now(IST).strftime("%Y%m%d%H%M%S") + "_" + str(uuid.uuid4())
#     yield log(f"\U0001F680 Starting recursive subdomain scan session: {scan_id} for {domain} (max depth: {max_recursion_depth})")

#     try:
#         proc = subprocess.run(
#             [subfinder, "-d", domain, "-silent"],
#             stdout=subprocess.PIPE,
#             stderr=subprocess.PIPE,
#             text=True,
#             shell=True
#         )

#         if proc.returncode != 0:
#             yield log(f"❌ Subfinder failed: {proc.stderr}", "error")
#             return

#         subdomains = list(set(proc.stdout.strip().splitlines()))
#         yield log(f"✅ Subfinder found {len(subdomains)} subdomains.")

#         if not subdomains:
#             yield log("⚠️ No subdomains found.", "warn")
#             return

#         for i, sub in enumerate(subdomains, 1):
#             yield log(f"\n🔍 [{i}/{len(subdomains)}] Processing subdomain: {sub}")
            
#             row = {
#                 "scan_id": scan_id,
#                 "subdomain": sub,
#                 "subfinder_found": True,
#                 "domain": domain,
#                 "max_recursion_depth": max_recursion_depth,
#                 "scanned_at": datetime.datetime.now(IST).isoformat()
#             }

#             # DNSx scanning
#             dnsx_proc = subprocess.run(
#                 [dnsx, "-silent", "-json"],
#                 input=sub,
#                 stdout=subprocess.PIPE,
#                 stderr=subprocess.PIPE,
#                 text=True,
#                 shell=True
#             )

#             if dnsx_proc.returncode == 0 and dnsx_proc.stdout.strip():
#                 try:
#                     dnsx_entry = json.loads(dnsx_proc.stdout.strip())
#                     row.update({f"dnsx_{k}": v for k, v in dnsx_entry.items()})
#                     yield log(f"✅ [{i}/{len(subdomains)}] DNSx: {sub}")
#                 except Exception as e:
#                     yield log(f"⚠️ [{i}/{len(subdomains)}] DNSx parse error for {sub}: {str(e)}", "warn")
#                     continue
#             else:
#                 yield log(f"❌ [{i}/{len(subdomains)}] DNSx failed or no result for {sub}", "warn")
#                 collection.insert_one(row)
#                 row_to_send = dict(row)
#                 row_to_send.pop("_id", None)
#                 yield result(row_to_send)
#                 continue

#             # HTTPx scanning
#             httpx_proc = subprocess.run(
#                 [httpx, "-silent", "-json", "-tls-probe"],
#                 input=sub.encode(),
#                 stdout=subprocess.PIPE,
#                 stderr=subprocess.PIPE,
#                 text=False,
#                 shell=True
#             )

#             if httpx_proc.returncode == 0 and httpx_proc.stdout.strip():
#                 try:
#                     decoded = httpx_proc.stdout.decode(errors='ignore').strip()
#                     httpx_entry = json.loads(decoded)
#                     for k, v in httpx_entry.items():
#                         if k == "tls" and isinstance(v, dict):
#                             for subk, subv in v.items():
#                                 row[f"httpx_tls_{subk}"] = subv
#                         elif k != "tls":
#                             row[f"httpx_{k}"] = v
#                     yield log(f"✅ [{i}/{len(subdomains)}] HTTPx: {sub}")
#                 except Exception as e:
#                     yield log(f"⚠️ [{i}/{len(subdomains)}] HTTPx parse error for {sub}: {str(e)}", "warn")

#             # Nuclei scanning
#             if "httpx_url" in row:
#                 try:
#                     nuclei_proc = subprocess.run(
#                         [nuclei, "-u", row["httpx_url"], "-json", "-silent"],
#                         stdout=subprocess.PIPE,
#                         stderr=subprocess.PIPE,
#                         text=True,
#                         shell=True
#                     )

#                     if nuclei_proc.returncode == 0 and nuclei_proc.stdout.strip():
#                         nuclei_results = [json.loads(line) for line in nuclei_proc.stdout.strip().splitlines()]
#                         row["vulnerabilities"] = nuclei_results
#                         yield log(f"⚠️ [{i}/{len(subdomains)}] Nuclei found {len(nuclei_results)} issues on {row['httpx_url']}")
#                     else:
#                         yield log(f"✅ [{i}/{len(subdomains)}] No Nuclei issues found on {row['httpx_url']}")
#                 except Exception as e:
#                     yield log(f"❌ Nuclei error on {row['httpx_url']}: {str(e)}", "error")

#             # CVE enrichment with Cohere
#             if "httpx_tech" in row and isinstance(row["httpx_tech"], list):
#                 try:
#                     cve_suggestions = get_cve_info(row["httpx_tech"])
#                     row["cohere_cves"] = cve_suggestions
#                     yield log(f"📌 [{i}/{len(subdomains)}] Cohere suggested {len(cve_suggestions)} CVEs for {sub}")
#                 except Exception as e:
#                     yield log(f"⚠️ Cohere CVE enrichment failed for {sub}: {str(e)}", "warn")

#             # Risk scoring with Cohere
#             try:
#                 risk_summary = get_risk_score_and_suggestions(row)
#                 row["risk_score"] = risk_summary.get("risk_score")
#                 row["risk_reason"] = risk_summary.get("reason")
#                 row["risk_suggestions"] = risk_summary.get("suggestions")
#                 row["risk_tests"] = risk_summary.get("tests")
#                 yield log(f"🔐 [{i}/{len(subdomains)}] Cohere risk score: {row['risk_score']} — {row['risk_reason']}")
#             except Exception as e:
#                 yield log(f"⚠️ Risk scoring failed for {sub}: {str(e)}", "warn")

#             # 🧠 Get initial commands and execute them recursively
#             try:
#                 yield log(f"🧠 [{i}/{len(subdomains)}] Getting initial command suggestions from Cohere...")
#                 initial_steps = get_next_commands(row)
#                 initial_commands = initial_steps.get("commands", [])
#                 initial_explanation = initial_steps.get("explanation", "No explanation provided.")
                
#                 row["initial_explanation"] = initial_explanation
#                 row["initial_commands"] = initial_commands
                
#                 if initial_commands:
#                     yield log(f"🎯 [{i}/{len(subdomains)}] Cohere suggested {len(initial_commands)} initial commands")
                    
#                     # Initialize executed_commands list
#                     all_executed_commands = []
                    
#                     # Execute each initial command with recursion
#                     recursive_generator = execute_commands_recursively(
#                         initial_commands, 
#                         row, 
#                         depth=1, 
#                         max_depth=max_recursion_depth, 
#                         scan_id=scan_id,
#                         subdomain_index=i,
#                         total_subdomains=len(subdomains),
#                         row=row
#                     )
                    
#                     # Process the generator to collect results
#                     for item in recursive_generator:
#                         if isinstance(item, str) and item.startswith("data: "):
#                             yield item  # Pass through log messages
#                         elif isinstance(item, list):
#                             all_executed_commands.extend(item)
                    
#                     # Store all executed commands in the row
#                     row["executed_commands"] = all_executed_commands
                    
#                     # Calculate statistics
#                     total_commands = len([cmd for cmd in all_executed_commands if cmd.get("return_code") == 0])
#                     failed_commands = len([cmd for cmd in all_executed_commands if cmd.get("return_code") != 0])
#                     max_depth_reached = max([cmd.get("depth", 0) for cmd in all_executed_commands], default=0)
                    
#                     row["scan_statistics"] = {
#                         "total_commands_executed": total_commands,
#                         "failed_commands": failed_commands,
#                         "max_depth_reached": max_depth_reached,
#                         "total_commands_with_recursion": len(all_executed_commands),
#                         "recursion_complete": True
#                     }
                    
#                     yield log(f"📊 [{i}/{len(subdomains)}] Recursive execution complete: {total_commands} successful, {failed_commands} failed, max depth: {max_depth_reached}")
#                 else:
#                     yield log(f"✅ [{i}/{len(subdomains)}] Cohere found no initial commands needed")
#                     row["executed_commands"] = []
#                     row["scan_statistics"] = {
#                         "recursion_complete": False, 
#                         "reason": "no_initial_commands",
#                         "total_commands_executed": 0,
#                         "failed_commands": 0,
#                         "max_depth_reached": 0
#                     }

#             except Exception as e:
#                 yield log(f"⚠️ Command execution failed for {sub}: {str(e)}", "error")
#                 row["executed_commands"] = []
#                 row["scan_statistics"] = {
#                     "recursion_complete": False, 
#                     "reason": f"error: {str(e)}",
#                     "total_commands_executed": 0,
#                     "failed_commands": 0,
#                     "max_depth_reached": 0
#                 }

#             # Store results in database
#             collection.insert_one(row)
#             row_to_send = dict(row)
#             row_to_send.pop("_id", None)
#             yield log(f"✅ [{i}/{len(subdomains)}] Stored complete results for: {sub}")
#             yield result(row_to_send)

#         yield log(f"🏁 Recursive scan complete! Processed {len(subdomains)} subdomains with max depth {max_recursion_depth}. Scan ID: {scan_id}", "success")

#     except Exception as e:
#         yield log(f"❌ Pipeline error: {str(e)}", "error")
import subprocess
import os
import json
import datetime
import uuid
from .tool_executor import run_command
import pytz
# Try to import from llm module - works in Docker context where /app is on PYTHONPATH
try:
    from llm.cohere_cve_lookup import get_cve_info, get_risk_score_and_suggestions, get_next_commands
except ImportError:
    # Fallback for local development - try relative import
    try:
        from ..llm.cohere_cve_lookup import get_cve_info, get_risk_score_and_suggestions, get_next_commands
    except ImportError:
        # If both fail, create stub functions
        def get_cve_info(*args, **kwargs):
            return None
        def get_risk_score_and_suggestions(*args, **kwargs):
            return {"risk_score": 0, "suggestions": []}
        def get_next_commands(*args, **kwargs):
            return {}
import io
import contextlib

# Constant for IST
IST = pytz.timezone("Asia/Kolkata")

def log(message, level="info"):
    ist_time = datetime.datetime.now(IST).isoformat()
    return f"data: {json.dumps({'type': 'log', 'message': message, 'level': level, 'timestamp': ist_time})}\n\n"

def result(data):
    return f"data: {json.dumps(data)}\n\n"

def execute_commands_with_recursion(row, level, max_level=3):
    """
    Recursively executes commands suggested by LLM up to max_level depth.
    At level 1, prioritizes risk_tests as seed commands to ensure they execute.
    Returns list of execution results for the current level.
    """
    if level > max_level:
        yield log(f"🛑 Max recursion level {max_level} reached. Stopping.", "info")
        return []
    
    yield log(f"🔄 Level {level}: Analyzing and generating commands...", "info")
    
    # Build proper context for LLM with all required fields
    scan_context = {
        "subdomain": row.get("subdomain", "unknown"),
        "httpx_url": row.get("httpx_url") or row.get("httpx_url_https") or f"https://{row.get('subdomain', 'unknown')}",
        "current_depth": level,
        "httpx_status_code": row.get("httpx_status_code"),
        "httpx_tech": row.get("httpx_tech", []),
        "httpx_title": row.get("httpx_title"),
        "open_ports": row.get("open_ports", []),
        "nmap": row.get("nmap", {}),
        "risk_score": row.get("risk_score"),
        "cves": row.get("cves", []),
        "executed_commands": [],
        "last_command_output": ""
    }
    
    # Collect all previously executed commands from all levels
    for lvl in range(1, level + 1):
        level_key = f"level_{lvl}"
        level_commands = row.get(f"{level_key}_executed_commands", [])
        if level_commands:
            scan_context["executed_commands"].extend(level_commands)
            # Get last output from previous level
            if level_commands and lvl == level - 1:
                scan_context["last_command_output"] = level_commands[-1].get("output", "")
    
    yield log(f"📊 Level {level} Context: {len(scan_context['open_ports'])} ports, {len(scan_context['httpx_tech'])} techs, {len(scan_context['executed_commands'])} prev commands", "info")
    
    # 🎯 LEVEL-SPECIFIC SEED COMMANDS: Filter risk_tests by current level
    commands = []
    explanation = "No explanation provided."
    
    # Get risk_tests and filter by current level
    risk_tests = row.get("risk_tests", [])
    if risk_tests and isinstance(risk_tests, list):
        # Filter to only get commands for current level
        level_prefix = f"Level {level}:"
        level_commands = [cmd for cmd in risk_tests if cmd.startswith(level_prefix)]
        
        if level_commands:
            commands = level_commands  # Use ALL commands for this level (no limit)
            explanation = f"Level {level} seed commands from risk analysis: executing {len(commands)} security tests."
            yield log(f"🎯 Level {level}: Using {len(commands)} risk_tests as seed commands: {commands[:3]}", "info")
        else:
            yield log(f"⚠️ Level {level}: No Level {level} commands in risk_tests, calling LLM...", "warn")
    else:
        yield log(f"⚠️ Level {level}: No risk_tests found, calling LLM for commands...", "warn")
    
    # Get next commands from LLM if no seed commands or for level > 1
    if not commands:
        try:
            yield log(f"🧠 Level {level}: Calling LLM for command suggestions...", "info")
            next_steps = get_next_commands(scan_context)
            
            if not next_steps:
                yield log(f"❌ Level {level}: get_next_commands() returned None or empty", "warn")
                return []
                
            commands = next_steps.get("commands", [])
            explanation = next_steps.get("explanation", "No explanation provided.")
            
            if not commands:
                yield log(f"✋ Level {level}: No commands suggested by LLM. Response: {next_steps}", "warn")
                return []
            
            yield log(f"🎯 Level {level}: LLM suggested {len(commands)} commands: {commands[:3]}", "info")  # Show first 3
            
        except Exception as e:
            yield log(f"❌ Level {level}: LLM command generation FAILED: {str(e)}", "error")
            import traceback
            yield log(f"📜 Traceback: {traceback.format_exc()}", "error")
            row[f"level_{level}_error"] = str(e)
            return []
    
    yield log(f"💡 Level {level} Explanation: {explanation}", "info")
    
    # Store commands and explanation at this level
    level_key = f"level_{level}"
    row[f"{level_key}_commands"] = commands
    row[f"{level_key}_explanation"] = explanation
    
    # Execute each command
    executed_outputs = []
    
    for idx, cmd in enumerate(commands, 1):
        try:
            yield log(f"⚙️ Level {level} [{idx}/{len(commands)}]: Executing: {cmd}", "info")
            
            # Strip "Level X: " prefix if present (for display purposes only)
            clean_cmd = cmd
            if cmd.startswith("Level "):
                # Remove "Level X: " prefix (e.g., "Level 1: nmap..." -> "nmap...")
                parts = cmd.split(": ", 1)
                if len(parts) > 1:
                    clean_cmd = parts[1]
            
            # Show command is running
            yield log(f"⏳ Running: {clean_cmd}", "info")
            
            # Capture both stdout and return value
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                result = run_command(clean_cmd)
            
            # Use return value if available, otherwise use stdout
            output = result if result else buf.getvalue().strip()
            
            # Extract raw_output from dict if result is a dict (nmap returns dict)
            if isinstance(output, dict):
                if 'raw_output' in output:
                    output = output['raw_output']
                elif 'output' in output:
                    output = output['output']
                else:
                    output = str(output)
            
            if not output:
                output = "(Command executed successfully but produced no output)"
            
            executed_outputs.append({
                "command": cmd,
                "output": str(output),
                "error": "",
                "return_code": 0
            })
            
            output_preview = str(output)[:300] + ('...' if len(str(output)) > 300 else '')
            yield log(f"✅ Level {level} [{idx}/{len(commands)}]: {cmd}", "success")
            yield log(f"📤 Output preview: {output_preview}", "info")
            
        except Exception as ex:
            error_msg = str(ex)
            executed_outputs.append({
                "command": cmd,
                "output": "",
                "error": error_msg,
                "return_code": -1
            })
            yield log(f"❌ Level {level}: Error executing {cmd}: {error_msg}", "error")
    
    # Store execution results at this level
    row[f"{level_key}_executed_commands"] = executed_outputs
    yield log(f"✅ Level {level}: Completed execution of {len(executed_outputs)} commands.", "success")
    
    # Update row with latest execution results for next iteration
    row[f"{level_key}_results_summary"] = {
        "total_commands": len(commands),
        "successful": sum(1 for e in executed_outputs if e["return_code"] == 0),
        "failed": sum(1 for e in executed_outputs if e["return_code"] != 0),
        "timestamp": datetime.datetime.now(IST).isoformat()
    }
    
    # Recursively call for next level
    yield log(f"🔁 Moving from Level {level} to Level {level + 1}...", "info")
    yield from execute_commands_with_recursion(row, level + 1, max_level)


def run_subfinder_dnsx_httpx_stream(domain, collection):
    base_dir = os.path.dirname(os.path.abspath(__file__))
    tools_dir = os.path.normpath(os.path.join(base_dir, '..', 'tools'))  # Normalize path to resolve ..
    
    # Detect OS - in Docker it's Linux, locally it's Windows
    is_windows = os.name == "nt"
    
    # Build tool paths - use .exe only on Windows
    if is_windows:
        subfinder = os.path.join(tools_dir, "subfinder.exe")
        dnsx = os.path.join(tools_dir, "dnsx.exe")
        httpx = os.path.join(tools_dir, "httpx.exe")
        nuclei = os.path.join(tools_dir, "nuclei.exe")
    else:
        # Docker/Linux - use binaries without .exe
        subfinder = os.path.join(tools_dir, "subfinder")
        dnsx = os.path.join(tools_dir, "dnsx")
        httpx = os.path.join(tools_dir, "httpx")
        nuclei = os.path.join(tools_dir, "nuclei")
    
    # Debug logging
    import logging
    logging.basicConfig(level=logging.INFO)
    logging.info(f"Tools dir: {tools_dir}")
    logging.info(f"Subfinder path: {subfinder}, exists: {os.path.exists(subfinder)}")
    logging.info(f"DNSx path: {dnsx}, exists: {os.path.exists(dnsx)}")
    logging.info(f"HTTPx path: {httpx}, exists: {os.path.exists(httpx)}")
    logging.info(f"Nuclei path: {nuclei}, exists: {os.path.exists(nuclei)}")

    scan_id = datetime.datetime.now(IST).strftime("%Y%m%d%H%M%S") + "_" + str(uuid.uuid4())
    yield log(f"\U0001F680 Starting subdomain scan session: {scan_id} for {domain}")

    try:
        # ✅ Remove shell=True to fix "no input list provided" error
        proc = subprocess.run(
            [subfinder, "-d", domain, "-silent"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            shell=False,  # Fixed: shell=True conflicts with list arguments
            timeout=300
        )

        if proc.returncode != 0:
            error_msg = proc.stderr.strip() if proc.stderr else proc.stdout.strip()
            yield log(f"❌ Subfinder failed: {error_msg}", "error")
            yield log(f"🔍 Debug - Command: {subfinder} -d {domain} -silent", "info")
            return

        subdomains = list(set(proc.stdout.strip().splitlines()))
        yield log(f"✅ Subfinder found {len(subdomains)} subdomains.")

        if not subdomains:
            yield log("⚠️ No subdomains found.", "warn")
            return

        # 🚀 PARALLEL SCANNING: Use ThreadPoolExecutor for concurrent subdomain processing
        max_workers = min(5, len(subdomains))  # Use 5 parallel workers or fewer if less subdomains
        yield log(f"⚡ Starting PARALLEL scanning with {max_workers} concurrent workers", "info")

        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            # Submit all subdomain processing tasks
            futures = {
                executor.submit(process_single_subdomain, sub, i, len(subdomains), scan_id, domain, collection, dnsx, httpx, nuclei): (i, sub)
                for i, sub in enumerate(subdomains, 1)
            }

            # Process results as they complete (not in order)
            completed = 0
            for future in as_completed(futures):
                completed += 1
                index, subdomain = futures[future]
                
                try:
                    success, row, logs = future.result()
                    
                    # Stream all logs from this subdomain
                    for log_msg in logs:
                        yield log_msg
                    
                    if success:
                        # Normalize and store results
                        row = normalize_scan_row(row)
                        collection.insert_one(row)
                        row_to_send = dict(row)
                        row_to_send.pop("_id", None)
                        yield log(f"✅ [{completed}/{len(subdomains)}] Stored complete results: {subdomain}", "success")
                        yield result(row_to_send)
                    else:
                        yield log(f"⚠️ [{completed}/{len(subdomains)}] Partial results for {subdomain}", "warn")
                        # Still save partial results
                        if row:
                            collection.insert_one(row)
                            row_to_send = dict(row)
                            row_to_send.pop("_id", None)
                            yield result(row_to_send)
                
                except Exception as e:
                    yield log(f"❌ [{completed}/{len(subdomains)}] Error processing {subdomain}: {str(e)}", "error")



            dnsx_proc = subprocess.run(
                [dnsx, "-silent", "-json"],
                input=sub,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                shell=False  # Fixed: removed shell=True
            )

            if dnsx_proc.returncode == 0 and dnsx_proc.stdout.strip():
                try:
                    dnsx_entry = json.loads(dnsx_proc.stdout.strip())
                    row.update({f"dnsx_{k}": v for k, v in dnsx_entry.items()})
                    yield log(f"✅ [{i}/{len(subdomains)}] DNSx: {sub}")
                except Exception as e:
                    yield log(f"⚠️ [{i}/{len(subdomains)}] DNSx parse error for {sub}: {str(e)}", "warn")
                    continue
            else:
                yield log(f"❌ [{i}/{len(subdomains)}] DNSx failed or no result for {sub}", "warn")
                collection.insert_one(row)
                row_to_send = dict(row)
                row_to_send.pop("_id", None)
                yield result(row_to_send)
                continue

            httpx_proc = subprocess.run(
                [httpx, "-silent", "-json", "-tls-probe"],
                input=sub.encode(),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=False,
                shell=False,  # Fixed: removed shell=True
                timeout=30
            )

            if httpx_proc.returncode == 0 and httpx_proc.stdout.strip():
                try:
                    decoded = httpx_proc.stdout.decode(errors='ignore').strip()
                    httpx_entry = json.loads(decoded)
                    for k, v in httpx_entry.items():
                        if k == "tls" and isinstance(v, dict):
                            for subk, subv in v.items():
                                # Normalize keys returned by httpx/tls probe.
                                # Some versions return keys like 'tls_version' which would
                                # cause a DB field named 'httpx_tls_tls_version'. Create
                                # both the original and a normalized key (strip leading 'tls_')
                                # so frontend can reliably read `httpx_tls_version`.
                                norm = subk
                                if norm.startswith("tls_"):
                                    norm = norm[len("tls_"):]
                                row[f"httpx_tls_{subk}"] = subv
                                # also set normalized key (e.g. httpx_tls_version)
                                row[f"httpx_tls_{norm}"] = subv
                        elif k != "tls":
                            row[f"httpx_{k}"] = v
                    yield log(f"✅ [{i}/{len(subdomains)}] HTTPx: {sub}")
                except Exception as e:
                    yield log(f"⚠️ [{i}/{len(subdomains)}] HTTPx parse error for {sub}: {str(e)}", "warn")

            # Nuclei scanning (skip if nuclei doesn't exist)
            if "httpx_url" in row and os.path.exists(nuclei):
                try:
                    nuclei_proc = subprocess.run(
                        [nuclei, "-u", row["httpx_url"], "-json", "-silent"],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        shell=False,  # Fixed: removed shell=True
                        timeout=60
                    )

                    if nuclei_proc.returncode == 0 and nuclei_proc.stdout.strip():
                        nuclei_results = [json.loads(line) for line in nuclei_proc.stdout.strip().splitlines()]
                        row["vulnerabilities"] = nuclei_results
                        yield log(f"⚠️ [{i}/{len(subdomains)}] Nuclei found {len(nuclei_results)} issues on {row['httpx_url']}")
                    else:
                        yield log(f"✅ [{i}/{len(subdomains)}] No Nuclei issues found on {row['httpx_url']}")
                except Exception as e:
                    yield log(f"❌ Nuclei error on {row['httpx_url']}: {str(e)}", "error")

            # CVE Suggestion based on httpx_tech
            if "httpx_tech" in row and isinstance(row["httpx_tech"], list) and len(row["httpx_tech"]) > 0:
                try:
                    yield log(f"🔍 [{i}/{len(subdomains)}] Starting CVE lookup for {len(row['httpx_tech'])} technologies: {row['httpx_tech']}", "info")
                    cve_suggestions = get_cve_info(row["httpx_tech"])
                    row["cohere_cves"] = cve_suggestions
                    yield log(f"📌 [{i}/{len(subdomains)}] Cohere found {len(cve_suggestions)} CVEs for {sub}", "success" if cve_suggestions else "warn")
                except Exception as e:
                    yield log(f"⚠️ Cohere CVE enrichment failed for {sub}: {str(e)}", "warn")
                    import traceback
                    yield log(f"📜 CVE Traceback: {traceback.format_exc()}", "error")
            else:
                yield log(f"⚠️ [{i}/{len(subdomains)}] No technologies detected for CVE lookup (httpx_tech: {row.get('httpx_tech')})", "warn")

            # Risk Scoring
            try:
                risk_summary = get_risk_score_and_suggestions(row)
                row["risk_score"] = risk_summary.get("risk_score")
                row["risk_reason"] = risk_summary.get("reason")
                row["risk_suggestions"] = risk_summary.get("suggestions")
                row["risk_tests"] = risk_summary.get("tests")
                yield log(f"🔐 [{i}/{len(subdomains)}] Cohere risk score: {row['risk_score']} — {row['risk_reason']}")
            except Exception as e:
                yield log(f"⚠️ Risk scoring failed for {sub}: {str(e)}", "warn")

            # 🔄 RECURSIVE COMMAND EXECUTION (3 levels deep)
            yield log(f"🚀 [{i}/{len(subdomains)}] Starting recursive command execution for {sub}...", "info")
            try:
                yield from execute_commands_with_recursion(row, level=1, max_level=3)
                yield log(f"🏆 [{i}/{len(subdomains)}] Completed all recursive levels for {sub}", "success")
            except Exception as e:
                yield log(f"❌ Recursive execution failed for {sub}: {str(e)}", "error")

            # Normalize row to canonical frontend fields (no hardcoded fallbacks)
            def normalize_scan_row(r):
                # TLS / cert normalization: prefer structured httpx tls block, then httpx_* fields, then ssl_certificate
                cert_list = []
                httpx_tls = r.get('httpx_tls') if isinstance(r.get('httpx_tls'), dict) else {}
                # collect available values without hardcoding constants
                subject_cn = httpx_tls.get('subject_cn') or r.get('httpx_tls_subject_cn') or (r.get('ssl_certificate') or {}).get('subject_cn')
                issuer_cn = httpx_tls.get('issuer_cn') or r.get('httpx_tls_issuer_cn') or (r.get('ssl_certificate') or {}).get('issuer_cn')
                not_before = httpx_tls.get('not_before') or r.get('httpx_tls_not_before') or (r.get('ssl_certificate') or {}).get('valid_from')
                not_after = httpx_tls.get('not_after') or r.get('httpx_tls_not_after') or (r.get('ssl_certificate') or {}).get('valid_to')
                tls_version = httpx_tls.get('tls_version') or r.get('httpx_tls_version')
                cipher = httpx_tls.get('cipher') or r.get('httpx_tls_cipher')
                fingerprint = httpx_tls.get('fingerprint_hash') or r.get('httpx_tls_fingerprint_hash') or (r.get('httpx_tls') or {}).get('fingerprint')

                if any([subject_cn, issuer_cn, not_before, not_after, tls_version, cipher, fingerprint]):
                    cert_obj = {}
                    if subject_cn: cert_obj['subject_cn'] = subject_cn
                    if issuer_cn: cert_obj['issuer_cn'] = issuer_cn
                    if not_before: cert_obj['not_before'] = not_before
                    if not_after: cert_obj['not_after'] = not_after
                    if tls_version: cert_obj['tls_version'] = tls_version
                    if cipher: cert_obj['cipher'] = cipher
                    if fingerprint: cert_obj['fingerprint'] = fingerprint
                    cert_list.append(cert_obj)

                # Attach canonical `cert` array only if not present or empty
                if not r.get('cert'):
                    r['cert'] = cert_list

                # FFUF normalization: ensure `ffuf.results` and `ffuf.match_count` exist
                ff = r.get('ffuf', {}) if isinstance(r.get('ffuf'), dict) else {}
                results = ff.get('results') if isinstance(ff.get('results'), list) else []
                ff_url = ff.get('url') or r.get('httpx_url') or r.get('httpx_final_url')
                ff_match_count = ff.get('match_count') if isinstance(ff.get('match_count'), int) else len(results)
                ff_normalized = {'url': ff_url, 'results': results, 'match_count': ff_match_count}
                r['ffuf'] = ff_normalized

                # Executed commands normalization: merge level_X_executed_commands into executed_commands
                if not r.get('executed_commands'):
                    merged = []
                    for k, v in list(r.items()):
                        if k.startswith('level_') and k.endswith('_executed_commands') and isinstance(v, list):
                            merged.extend(v)
                    # Also accept older shape 'level_1_executed_commands'
                    if merged:
                        r['executed_commands'] = merged

                # Ensure top-level nmap open_ports are accessible via r['nmap']['open_ports'] and top-level open_ports
                if 'nmap' in r and isinstance(r.get('nmap'), dict):
                    nmap_open = r['nmap'].get('open_ports') or r['nmap'].get('ports')
                    if nmap_open and not r.get('open_ports'):
                        r['open_ports'] = nmap_open

                # Ensure httpx canonical fields exist (httpx_url, httpx_status_code, httpx_tech)
                httpx = r.get('httpx') if isinstance(r.get('httpx'), dict) else {}
                # Some pipeline stores httpx_* flattened fields already; prefer those
                if not r.get('httpx_url'):
                    r['httpx_url'] = r.get('httpx_url') or r.get('httpx_final_url') or httpx.get('url')
                if not r.get('httpx_status_code'):
                    r['httpx_status_code'] = r.get('httpx_status_code') or httpx.get('status_code') or r.get('httpx_status')
                if not r.get('httpx_tech'):
                    r['httpx_tech'] = r.get('httpx_tech') or httpx.get('tech') or r.get('httpx_techs')

                return r

            # Normalize and then store final row with all levels
            row = normalize_scan_row(row)
            collection.insert_one(row)
            row_to_send = dict(row)
            row_to_send.pop("_id", None)
            yield log(f"✅ [{i}/{len(subdomains)}] Stored complete results: {sub}")
            yield result(row_to_send)

        yield log(f"🏁 Done. Processed {len(subdomains)} subdomains. Scan ID: {scan_id}", "success")

    except Exception as e:
        yield log(f"❌ Pipeline error: {str(e)}", "error")