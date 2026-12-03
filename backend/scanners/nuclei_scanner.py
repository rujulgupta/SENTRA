import json
import logging
import os
import re
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse
import config

logger = logging.getLogger(__name__)

# Strict safety exclusions enforced both at YAML metadata inspection time and CLI runtime
UNSAFE_NUCLEI_TAGS = frozenset({
    "dos",
    "fuzz",
    "fuzzing",
    "intrusive",
    "destructive",
    "bruteforce",
    "oast",
    "headless",
    "authenticated",
    "exploit",
    "takeover",
    "rce",
})

UNSAFE_TEMPLATE_DIRS = (
    "dast/",
    "headless/",
    "code/",
    "javascript/",
    "network/",
    "dns/",
    "file/",
    "cloud/",
    "helpers/",
    "profiles/",
    "workflows/",
    "http/default-logins/",
    "http/fuzzing/",
    "http/credential-stuffing/",
)

WEB_PROFILE_DIRS = (
    "ssl",
    "http/misconfiguration",
    "http/exposures",
    "http/technologies",
    "http/miscellaneous",
    "http/vulnerabilities/generic",
)

COMPREHENSIVE_EXTRA_DIRS = (
    "http/vulnerabilities",
    "http/exposed-panels",
    "http/cves",
)

_TAG_LINE_RE = re.compile(r"^\s*tags:\s*([^\n]+)", re.IGNORECASE | re.MULTILINE)
_MAX_REQ_RE = re.compile(r"\bmax-request:\s*(\d+)", re.IGNORECASE)
_UNSAFE_PROTO_RE = re.compile(r"^(?:headless|code|javascript|tcp|network|websocket|dns|file):", re.IGNORECASE | re.MULTILINE)
_ATTACK_BLOCK_RE = re.compile(r"^\s*(?:payloads|attack):", re.IGNORECASE | re.MULTILINE)
_MUTATING_HTTP_RE = re.compile(
    r"(?:\bmethod:\s*(?:POST|PUT|DELETE|PATCH)\b|^\s*(?:POST|PUT|DELETE|PATCH)\s+/)",
    re.IGNORECASE | re.MULTILINE,
)

# Budget conservative request volume so comprehensive scans complete well inside NUCLEI_TIMEOUT_SECONDS
MAX_COMPREHENSIVE_EST_REQUESTS = 5400
_TEMPLATE_SELECTION_CACHE: Dict[Tuple[str, str], List[str]] = {}


class NucleiNotAvailableError(Exception):
    pass


class NucleiExecutionError(Exception):
    pass


def evaluate_template_safety(yaml_text: str, rel_path: str) -> Tuple[bool, str, int]:
    """
    Inspect Nuclei template YAML metadata and request structure against SENTRA's
    explicit non-destructive policy. Never relies solely on CLI -exclude-tags.
    Returns (is_safe, reason, estimated_requests).
    """
    norm_rel = rel_path.replace("\\", "/").lstrip("/").lower()
    for blocked_dir in UNSAFE_TEMPLATE_DIRS:
        if norm_rel.startswith(blocked_dir):
            return False, f"Blocked template directory: {blocked_dir}", 0

    low = (yaml_text or "").lower()
    if "interactsh" in low or re.search(r"\boast\b", low):
        return False, "External OAST/Interactsh callback dependency is disallowed.", 0

    if _UNSAFE_PROTO_RE.search(yaml_text or ""):
        return False, "Non-HTTP/SSL protocol execution block is disallowed.", 0

    if _ATTACK_BLOCK_RE.search(yaml_text or ""):
        # Permit read-only CORS header variations (e.g., cors-misconfig.yaml) without attack modes
        is_readonly_cors = (
            norm_rel.endswith("cors-misconfig.yaml")
            or ("cors" in (yaml_text or "").lower() and "attack:" not in low and "http/vulnerabilities/generic/" in norm_rel)
        )
        if not is_readonly_cors:
            return False, "Payload fuzzing or brute-force attack block is disallowed.", 0

    if _MUTATING_HTTP_RE.search(yaml_text or ""):
        return False, "State-modifying HTTP method (POST/PUT/DELETE/PATCH) is disallowed.", 0

    tag_match = _TAG_LINE_RE.search(yaml_text or "")
    tags = {t.strip().lower() for t in tag_match.group(1).split(",") if t.strip()} if tag_match else set()
    unsafe_hit = tags & UNSAFE_NUCLEI_TAGS
    if unsafe_hit:
        return False, f"Unsafe template tag(s): {', '.join(sorted(unsafe_hit))}", 0

    mr_match = _MAX_REQ_RE.search(yaml_text or "")
    est_requests = int(mr_match.group(1)) if mr_match else 1

    surface_prefixes = ("ssl/", "http/misconfiguration/", "http/exposures/", "http/technologies/", "http/miscellaneous/")
    if norm_rel.startswith(surface_prefixes):
        cap = 65
    elif norm_rel.startswith("http/vulnerabilities/generic/"):
        cap = 35
    else:
        cap = 8
    if est_requests > cap:
        return False, f"max-request {est_requests} exceeds safe cap {cap}.", est_requests

    return True, "safe", est_requests


def _is_cms_plugin_bloat(rel_path: str, yaml_head_lower: str) -> bool:
    norm = rel_path.replace("\\", "/").lower()
    if "/wordpress/" in norm or "/joomla/" in norm or "/drupal/" in norm:
        return True
    if "wp-plugin" in yaml_head_lower or "wordpress" in yaml_head_lower:
        return True
    return False


def select_safe_templates(templates_root: Path, scan_profile: str = "web") -> List[str]:
    """
    Walk installed nuclei-templates, inspect each YAML file through evaluate_template_safety(),
    and return deterministic safe template file paths tailored for 'web' vs 'comprehensive'.
    """
    profile = (scan_profile or "web").lower()
    cache_key = (str(templates_root), profile)
    if cache_key in _TEMPLATE_SELECTION_CACHE:
        return list(_TEMPLATE_SELECTION_CACHE[cache_key])

    if not templates_root.is_dir():
        return []

    dirs_to_scan = list(WEB_PROFILE_DIRS)
    if profile == "comprehensive":
        for d in COMPREHENSIVE_EXTRA_DIRS:
            if d not in dirs_to_scan:
                dirs_to_scan.append(d)

    seen_files = set()
    core_paths: List[str] = []
    extra_vuln_paths: List[Tuple[int, str, int]] = []  # (priority_rank, path, est_reqs)
    core_est_reqs = 0

    for sub in dirs_to_scan:
        subdir = templates_root / sub
        if not subdir.is_dir():
            continue
        is_extra = sub in COMPREHENSIVE_EXTRA_DIRS
        for fpath in sorted(subdir.rglob("*.yaml")):
            resolved = str(fpath)
            if resolved in seen_files:
                continue
            try:
                rel = str(fpath.relative_to(templates_root)).replace("\\", "/")
                yaml_text = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            safe, _reason, est_reqs = evaluate_template_safety(yaml_text, rel)
            if not safe:
                continue

            # Skip narrow CMS plugin fingerprints/CVEs during general discovery unless small generic set
            head_low = yaml_text[:1500].lower()
            if _is_cms_plugin_bloat(rel, head_low):
                continue

            seen_files.add(resolved)
            if not is_extra or rel.lower().startswith("http/vulnerabilities/generic/"):
                core_paths.append(resolved)
                core_est_reqs += est_reqs
            else:
                # Prioritize http/vulnerabilities first, then recent 2020-2026 http/cves, then http/exposed-panels
                if rel.lower().startswith("http/vulnerabilities/"):
                    rank = 0
                elif rel.lower().startswith("http/cves/"):
                    is_recent = any(f"cve-{yr}-" in fpath.name.lower() for yr in range(2020, 2027))
                    rank = 1 if is_recent else 3
                else:
                    rank = 2
                extra_vuln_paths.append((rank, resolved, est_reqs))

    selected = list(core_paths)
    if profile == "comprehensive":
        # Allocate bounded request budgets fairly across vulnerabilities, exposed-panels, and CVEs
        vulns = sorted([x for x in extra_vuln_paths if x[0] == 0], key=lambda item: item[1])
        cves = sorted([x for x in extra_vuln_paths if x[0] in (1, 3)], key=lambda item: (item[0], item[1]))
        panels = sorted([x for x in extra_vuln_paths if x[0] == 2], key=lambda item: item[1])

        def _take_within_budget(items: List[Tuple[int, str, int]], budget_cap: int) -> int:
            used = 0
            for _r, p_str, est_r in items:
                if used + est_r > budget_cap:
                    continue
                selected.append(p_str)
                used += est_r
            return used

        rem = max(0, MAX_COMPREHENSIVE_EST_REQUESTS - core_est_reqs)
        v_used = _take_within_budget(vulns, min(700, rem))
        rem = max(0, rem - v_used)
        p_used = _take_within_budget(panels, min(500, rem))
        rem = max(0, rem - p_used)
        _take_within_budget(cves, min(1000, rem))

    _TEMPLATE_SELECTION_CACHE[cache_key] = selected
    return list(selected)


def build_nuclei_args(
    target_url: str,
    scan_profile: str = "web",
    template_list_file: Optional[str] = None,
) -> List[str]:
    """Construct safe, conservative Nuclei CLI flags for the requested scan profile."""
    args = [
        config.NUCLEI_PATH or "nuclei",
        "-u", target_url,
        "-j",
        "-silent",
        "-duc",
        "-ni",
        "-pt", "http,ssl",
        "-ept", "dns,file,headless,tcp,workflow,websocket,whois,code,javascript",
        "-etags", ",".join(sorted(UNSAFE_NUCLEI_TAGS)),
        "-rate-limit", "30",
        "-timeout", "5",
        "-retries", "1",
        "-max-host-error", "10",
    ]
    if template_list_file:
        args.extend(["-t", template_list_file])
    else:
        tags = (
            "misconfig,misconfiguration,exposure,tech,ssl,token,cors,headers,vuln,cve,panel"
            if (scan_profile or "web").lower() == "comprehensive"
            else "misconfig,misconfiguration,exposure,tech,ssl,token,cors,headers"
        )
        args.extend(["-tags", tags])
    return args


def check_nuclei_available() -> Tuple[bool, str]:
    """Check if Nuclei executable exists and runs."""
    if not config.NUCLEI_PATH:
        return False, "Nuclei is not installed or not found. Install from https://github.com/projectdiscovery/nuclei"
    try:
        proc = subprocess.run([config.NUCLEI_PATH, "-version"], capture_output=True, text=True, timeout=10)
        if proc.returncode == 0:
            output = (proc.stdout or "") + "\n" + (proc.stderr or "")
            lines = [ln.strip() for ln in output.splitlines() if ln.strip()]
            version_line = next((ln for ln in lines if "version" in ln.lower()), lines[0] if lines else "Nuclei available")
            return True, version_line
        return False, f"Nuclei exited with code {proc.returncode}: {proc.stderr}"
    except Exception as e:
        return False, f"Failed to execute Nuclei: {e}"


def run_nuclei_scan(assessment_id: str, target_url: str, scan_profile: str = "web") -> List[Dict[str, Any]]:
    """
    Execute Nuclei non-intrusive HTTP/SSL checks against an authorized URL using
    metadata-vetted safe templates and conservative rate/timeout limits.
    """
    is_avail, msg = check_nuclei_available()
    if not is_avail:
        raise NucleiNotAvailableError(msg)

    templates_root = Path(os.path.expanduser("~")) / "nuclei-templates"
    vetted_templates = select_safe_templates(templates_root, scan_profile=scan_profile)

    list_file_path: Optional[str] = None
    try:
        if vetted_templates:
            tmp = tempfile.NamedTemporaryFile(mode="w", suffix=".txt", encoding="utf-8", delete=False)
            try:
                for tpath in vetted_templates:
                    tmp.write(tpath + "\n")
            finally:
                tmp.close()
            list_file_path = tmp.name

        args = build_nuclei_args(target_url, scan_profile=scan_profile, template_list_file=list_file_path)
        logger.info("Starting Nuclei scan (%s profile, %d vetted templates): %s", scan_profile, len(vetted_templates), " ".join(args))

        try:
            proc = subprocess.run(
                args,
                capture_output=True,
                text=True,
                timeout=config.NUCLEI_TIMEOUT_SECONDS
            )
        except subprocess.TimeoutExpired:
            raise NucleiExecutionError(f"Nuclei scan timed out after {config.NUCLEI_TIMEOUT_SECONDS} seconds.")
        except Exception as e:
            raise NucleiExecutionError(f"Failed to start Nuclei process: {e}")

        if proc.returncode != 0 and not proc.stdout:
            err = proc.stderr.strip() or f"Process exited with code {proc.returncode}"
            logger.warning("Nuclei non-zero exit: %s", err)
            if "no targets" in err.lower() or "connection refused" in err.lower():
                raise NucleiExecutionError(f"Target connection failed: {err}")

        return parse_nuclei_jsonl(proc.stdout, assessment_id, target_url)
    finally:
        if list_file_path and os.path.isfile(list_file_path):
            try:
                os.remove(list_file_path)
            except OSError:
                pass


def _extract_url_host_port_scheme(matched_at: str, target_url: str) -> Tuple[str, str, str]:
    parsed_target = urlparse(target_url)
    parsed_match = urlparse(matched_at) if matched_at else parsed_target
    scheme = (parsed_match.scheme or parsed_target.scheme or "http").lower()
    if scheme not in ("http", "https"):
        scheme = "https" if target_url.lower().startswith("https") else "http"
    host = parsed_target.hostname or parsed_match.hostname or target_url.split("//")[-1].split("/")[0].split(":")[0]
    port_val = parsed_match.port or parsed_target.port
    port = str(port_val) if port_val else ("443" if scheme == "https" else "80")
    return host, port, scheme


def parse_nuclei_jsonl(output_content: str, assessment_id: str, target_url: str) -> List[Dict[str, Any]]:
    """
    Parse Nuclei JSONL output and normalize into SENTRA findings, aggregating
    distinct matcher results belonging to the same (template-id, matched-at) finding.
    """
    if not output_content or not output_content.strip():
        logger.info("No Nuclei findings reported for %s", target_url)
        return []

    now = datetime.now(timezone.utc).isoformat()
    clean_id = assessment_id.replace("SNT-A-", "").replace("A-", "")[-4:]

    severity_map = {
        "critical": "Critical",
        "high": "High",
        "medium": "Medium",
        "low": "Low",
        "info": "Informational",
        "unknown": "Low"
    }

    aggregated: Dict[str, Dict[str, Any]] = {}
    ordered_keys: List[str] = []
    seen_subhits = set()

    for line in output_content.splitlines():
        line = line.strip()
        if not line or not line.startswith("{"):
            continue

        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue

        template_id = item.get("template-id", "unknown-check")
        matched_at = item.get("matched-at", target_url)
        matcher_name = str(item.get("matcher-name") or "").strip()
        extracted_list = [str(r) for r in (item.get("extracted-results") or []) if str(r).strip()]
        curl_cmd = str(item.get("curl-command") or "").strip()

        subhit_sig = (template_id, matched_at, matcher_name, tuple(extracted_list))
        if subhit_sig in seen_subhits:
            continue
        seen_subhits.add(subhit_sig)

        finding_key = f"{template_id}:{matched_at}"
        if finding_key not in aggregated:
            info = item.get("info", {})
            title = info.get("name") or template_id.replace("-", " ").title()
            raw_sev = str(info.get("severity", "info")).lower()
            severity = severity_map.get(raw_sev, "Informational")
            description = info.get("description", "") or f"Nuclei template {template_id} triggered at {matched_at}."
            remediation = info.get("remediation", "")

            cve_id = ""
            classification = info.get("classification", {})
            if classification:
                cve_list = classification.get("cve-id", [])
                if isinstance(cve_list, list) and cve_list:
                    cve_id = cve_list[0]
                elif isinstance(cve_list, str):
                    cve_id = cve_list

            host, port, scheme = _extract_url_host_port_scheme(matched_at, target_url)

            ordered_keys.append(finding_key)
            aggregated[finding_key] = {
                "title": title,
                "description": description,
                "template_id": template_id,
                "cve_id": cve_id,
                "severity": severity,
                "host": host,
                "port": port,
                "service": scheme,
                "matched_at": matched_at,
                "remediation": remediation or "Review server configuration and apply recommended security headers or patch updates.",
                "matchers": [],
                "extracted": [],
                "curl": curl_cmd,
                "raw_lines": [],
            }

        bucket = aggregated[finding_key]
        if matcher_name and matcher_name not in bucket["matchers"]:
            bucket["matchers"].append(matcher_name)
        for val in extracted_list:
            if val not in bucket["extracted"]:
                bucket["extracted"].append(val)
        if not bucket["curl"] and curl_cmd:
            bucket["curl"] = curl_cmd
        if line not in bucket["raw_lines"]:
            bucket["raw_lines"].append(line)

    findings: List[Dict[str, Any]] = []
    for idx, fkey in enumerate(ordered_keys, start=1):
        b = aggregated[fkey]
        evidence_parts = [f"Matched endpoint: {b['matched_at']}"]
        if b["matchers"]:
            evidence_parts.append(f"Observed matchers: {', '.join(b['matchers'])}")
        if b["extracted"]:
            evidence_parts.append(f"Observed values: {', '.join(b['extracted'])}")
        if b["curl"]:
            evidence_parts.append(f"Reproducible check: {b['curl']}")

        raw_joined = "\n".join(b["raw_lines"])
        finding_id = f"SNT-NUC-{clean_id}-{idx:02d}"

        findings.append({
            "id": finding_id,
            "assessment_id": assessment_id,
            "title": b["title"],
            "description": b["description"],
            "source_scanner": "Nuclei",
            "check_id": b["template_id"],
            "cve_id": b["cve_id"],
            "original_severity": b["severity"],
            "sentra_priority": b["severity"],  # Will be adjusted by prioritizer
            "host": b["host"],
            "port": b["port"],
            "protocol": "tcp",
            "service": b["service"],
            "evidence": "\n".join(evidence_parts),
            "raw_output": raw_joined[:4000],
            "remediation": b["remediation"],
            "confidence": 0.95,
            "evidence_status": "Supported",
            "review_status": "Open",
            "created_at": now
        })

    return findings
