import logging
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple
import config

logger = logging.getLogger(__name__)

class ScannerNotAvailableError(Exception):
    pass

class ScannerExecutionError(Exception):
    pass

def check_nmap_available() -> Tuple[bool, str]:
    """Check if Nmap executable exists and runs."""
    if not config.NMAP_PATH:
        return False, "Nmap is not installed or not found in system PATH. Install Nmap from https://nmap.org/download.html"
    try:
        proc = subprocess.run([config.NMAP_PATH, "--version"], capture_output=True, text=True, timeout=10)
        if proc.returncode == 0:
            first_line = proc.stdout.splitlines()[0] if proc.stdout else "Nmap available"
            return True, first_line
        return False, f"Nmap exited with code {proc.returncode}: {proc.stderr}"
    except Exception as e:
        return False, f"Failed to execute Nmap: {e}"

def run_nmap_scan(assessment_id: str, host: str, ports: str = None) -> List[Dict[str, Any]]:
    """
    Execute real Nmap port and service detection against an authorized host.
    
    Uses safe arguments:
      -sT : TCP connect scan (unprivileged, non-raw-packet, safe across OS)
      -sV : Probe open ports to determine service/version info
      -Pn : Treat host as online (prevents ICMP blocks from aborting scan)
      -T3 : Normal timing policy (polite, prevents DoS)
      -oX - : Output structured XML to stdout
    """
    is_avail, msg = check_nmap_available()
    if not is_avail:
        raise ScannerNotAvailableError(msg)

    target_ports = ports or config.DEFAULT_PORTS
    args = [
        config.NMAP_PATH,
        "-sV",
        "-sT",
        "-Pn",
        "-T3",
        "-p", target_ports,
        "-oX", "-",
        host
    ]

    logger.info("Starting Nmap scan: %s", " ".join(args))

    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=config.NMAP_TIMEOUT_SECONDS
        )
    except subprocess.TimeoutExpired:
        raise ScannerExecutionError(f"Nmap scan timed out after {config.NMAP_TIMEOUT_SECONDS} seconds.")
    except Exception as e:
        raise ScannerExecutionError(f"Failed to start Nmap process: {e}")

    if proc.returncode != 0 and not proc.stdout:
        err_msg = proc.stderr.strip() or f"Process exited with code {proc.returncode}"
        raise ScannerExecutionError(f"Nmap scan failed: {err_msg}")

    return parse_nmap_xml(proc.stdout, assessment_id, host)

def parse_nmap_xml(xml_content: str, assessment_id: str, host: str) -> List[Dict[str, Any]]:
    """Parse Nmap XML output and normalize into SENTRA findings."""
    if not xml_content or not xml_content.strip():
        logger.warning("Empty Nmap XML output received.")
        return []

    findings = []
    try:
        root = ET.fromstring(xml_content)
    except ET.ParseError as e:
        logger.error("Failed to parse Nmap XML: %s", e)
        raise ScannerExecutionError(f"Failed to parse Nmap XML output: {e}")

    now = datetime.now(timezone.utc).isoformat()
    clean_id = assessment_id.replace("SNT-A-", "").replace("A-", "")[-4:]

    # Inspect hosts
    for host_node in root.findall("host"):
        # Check host status
        status_node = host_node.find("status")
        host_state = status_node.get("state") if status_node is not None else "unknown"

        ports_node = host_node.find("ports")
        if ports_node is None:
            continue

        for port_node in ports_node.findall("port"):
            state_node = port_node.find("state")
            if state_node is None or state_node.get("state") != "open":
                continue

            port_id = port_node.get("portid", "")
            proto = port_node.get("protocol", "tcp")

            service_node = port_node.find("service")
            service_name = service_node.get("name", "unknown") if service_node is not None else "unknown"
            product = service_node.get("product", "") if service_node is not None else ""
            version = service_node.get("version", "") if service_node is not None else ""
            extrainfo = service_node.get("extrainfo", "") if service_node is not None else ""

            # Construct service descriptor
            version_parts = [p for p in [product, version, extrainfo] if p]
            version_str = " ".join(version_parts) if version_parts else "Version not detected"

            # Assign defensive severity & priority based on service exposure
            # Note: An open port is NOT automatically an exploit, but some services require higher vigilance
            severity = "Informational"
            evidence_status = "Supported"

            sensitive_ports = {"21": "FTP", "23": "Telnet", "3389": "RDP", "3306": "MySQL", "5432": "PostgreSQL", "27017": "MongoDB"}
            admin_ports = {"8080", "8443", "9090", "9000", "10000"}

            if port_id in sensitive_ports:
                severity = "Medium"
                title = f"Potentially Sensitive Service Exposed ({sensitive_ports[port_id]} on Port {port_id})"
                desc = f"Service '{sensitive_ports[port_id]}' was detected listening on {host}:{port_id}. Database, remote desktop, and cleartext protocols should not be broadly accessible over untrusted networks."
                remediation = f"Restrict access to {sensitive_ports[port_id]} using firewall rules, a VPN, or bind the service to localhost (127.0.0.1) if external access is not required."
            elif port_id in admin_ports:
                severity = "Low"
                title = f"Alternate HTTP/Admin Port Exposed (Port {port_id})"
                desc = f"An alternate web service ({service_name}) was detected on port {port_id}. Verify that administrative interfaces are protected with strong authentication and access controls."
                remediation = "Ensure strong authentication is enforced and review whether this port needs to be exposed publicly."
            elif port_id in ("80", "443"):
                severity = "Informational"
                title = f"Web Service Discovered ({service_name.upper()} on Port {port_id})"
                desc = f"Detected listening web service on port {port_id} ({version_str}). Expected for web applications."
                remediation = "Ensure modern TLS (TLS 1.2 / 1.3) is enforced on HTTPS and HTTP redirects to HTTPS."
            elif port_id == "22":
                severity = "Informational"
                title = f"SSH Remote Administration Port Open (Port 22)"
                desc = f"SSH server detected ({version_str}). Standard for server administration."
                remediation = "Ensure password authentication is disabled in favor of SSH key pairs, and fail2ban or IP allowlisting is active."
            else:
                severity = "Low"
                title = f"Open Service Detected on Port {port_id} ({service_name})"
                desc = f"Port {port_id}/{proto} was confirmed open and listening. Banner/fingerprint: {version_str}."
                remediation = "Verify that this service is intended to be reachable and update the application to its latest supported release."

            evidence_detail = f"Nmap observed open port {port_id}/{proto}.\nService: {service_name}\nFingerprint: {version_str}"

            finding_id = f"SNT-NMAP-{clean_id}-{port_id}"
            findings.append({
                "id": finding_id,
                "assessment_id": assessment_id,
                "title": title,
                "description": desc,
                "source_scanner": "Nmap",
                "check_id": f"nmap:service/{service_name}",
                "cve_id": "",
                "original_severity": severity,
                "sentra_priority": severity,  # Will be adjusted by prioritizer
                "host": host,
                "port": port_id,
                "protocol": proto,
                "service": service_name,
                "evidence": evidence_detail,
                "raw_output": f"PORT: {port_id}/{proto} open {service_name} {version_str}",
                "remediation": remediation,
                "confidence": 1.0,
                "evidence_status": evidence_status,
                "review_status": "Open",
                "created_at": now
            })

    return findings
