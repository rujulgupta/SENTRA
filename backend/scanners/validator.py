import ipaddress
import re
import socket
from urllib.parse import urlparse
from typing import Tuple, Optional

class ValidationError(Exception):
    """Raised when target format, protocol, or scope validation fails."""
    pass

# Prohibited dangerous/metadata IP ranges
PROHIBITED_NETWORKS = [
    ipaddress.ip_network("169.254.0.0/16"),   # Link-local / Cloud metadata (AWS, GCP, Azure 169.254.169.254)
    ipaddress.ip_network("224.0.0.0/4"),     # Multicast
    ipaddress.ip_network("240.0.0.0/4"),     # Reserved
    ipaddress.ip_network("0.0.0.0/8"),       # Current network
]

# Prohibited cloud metadata hostnames
PROHIBITED_HOSTNAMES = {
    "metadata.google.internal",
    "metadata.internal",
    "instance-data",
}

# Strict Domain regex: RFC 1035 / 1123 compliant
DOMAIN_REGEX = re.compile(
    r"^(?=.{3,253}$)([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
)

# Local Lab hostnames
LOCAL_LAB_HOSTNAMES = {"localhost", "training-lab.local", "test.local", "sentra-lab.local"}

def validate_and_normalize_target(raw_target: str, allow_local: bool = True) -> Tuple[str, str, str, str]:
    """
    Validate, sanitize, and normalize an assessment target.
    
    Returns:
        (target_type, normalized_host, normalized_url, display_target)
        - target_type: 'domain' | 'ip' | 'url' | 'local'
        - normalized_host: Hostname or IP suitable for Nmap (e.g. 'example.com' or '192.0.2.1')
        - normalized_url: HTTP/HTTPS URL suitable for Nuclei (e.g. 'https://example.com')
        - display_target: Clean string for reporting
        
    Raises:
        ValidationError if the target is invalid, unsafe, or out of scope.
    """
    if not raw_target or not isinstance(raw_target, str):
        raise ValidationError("Target cannot be empty.")

    target = raw_target.strip()
    if len(target) > 255:
        raise ValidationError("Target address exceeds maximum length of 255 characters.")

    # Prevent command injection / metacharacters
    if any(char in target for char in [";", "&", "|", "`", "$", "(", ")", "<", ">", "\n", "\r", " "]):
        raise ValidationError("Target contains invalid or potentially dangerous characters.")

    target_lower = target.lower()

    # Case 1: URL provided
    if target_lower.startswith(("http://", "https://")):
        try:
            parsed = urlparse(target)
        except Exception as e:
            raise ValidationError(f"Malformed URL: {e}")

        if parsed.scheme not in ("http", "https"):
            raise ValidationError(f"Unsupported URI scheme '{parsed.scheme}'. Only HTTP and HTTPS are permitted.")

        host = parsed.hostname
        if not host:
            raise ValidationError("URL does not contain a valid hostname.")

        port = parsed.port
        host_to_check = host
        target_type = "url"
        normalized_url = f"{parsed.scheme}://{host}{f':{port}' if port else ''}{parsed.path or ''}"
        normalized_host = host
        display_target = normalized_url

    else:
        # Case 2: Plain domain, IP, or local host
        host_to_check = target.split(":")[0]  # strip port if passed
        port = int(target.split(":")[1]) if ":" in target and target.split(":")[1].isdigit() else None
        
        # Check if IP address
        try:
            ip_obj = ipaddress.ip_address(host_to_check)
            target_type = "ip"
            normalized_host = str(ip_obj)
            normalized_url = f"http://{normalized_host}{f':{port}' if port else ''}"
            display_target = f"{normalized_host}{f':{port}' if port else ''}"
        except ValueError:
            # Check local lab names
            if host_to_check.lower() in LOCAL_LAB_HOSTNAMES or host_to_check.lower().endswith(".local"):
                if not allow_local:
                    raise ValidationError("Local lab targets are not permitted in this scan profile.")
                target_type = "local"
                normalized_host = host_to_check.lower()
                normalized_url = f"http://{normalized_host}{f':{port}' if port else ''}"
                display_target = normalized_host
            elif DOMAIN_REGEX.match(host_to_check):
                target_type = "domain"
                normalized_host = host_to_check.lower()
                # Default web check to HTTPS, fallback to HTTP
                normalized_url = f"https://{normalized_host}{f':{port}' if port else ''}"
                display_target = normalized_host
            else:
                raise ValidationError(
                    f"Invalid target format: '{target}'. Must be a valid domain (e.g. example.com), URL, or IPv4 address."
                )

    # Check prohibited hostnames
    if host_to_check.lower() in PROHIBITED_HOSTNAMES:
        raise ValidationError(f"Target '{host_to_check}' is a restricted infrastructure destination.")

    # Resolve IP and enforce SSRF defenses
    _verify_ip_safety(host_to_check, allow_local=allow_local)

    return target_type, normalized_host, normalized_url, display_target

def _verify_ip_safety(host: str, allow_local: bool = True):
    """Resolve host to IP address and verify it is not in a prohibited network."""
    try:
        # First check if host is already an IP
        ip = ipaddress.ip_address(host)
        resolved_ips = [ip]
    except ValueError:
        # Resolve hostname via DNS
        try:
            addr_info = socket.getaddrinfo(host, None)
            resolved_ips = [ipaddress.ip_address(item[4][0]) for item in addr_info]
        except (socket.gaierror, socket.herror) as e:
            # If DNS fails on a domain, check if it's a test/demo domain or local lab
            if (
                host.lower() in LOCAL_LAB_HOSTNAMES
                or host.lower() in ("example.com", "example.org", "example.net")
                or host.lower().endswith((".local", ".example.com", ".example"))
            ):
                return
            raise ValidationError(f"Could not resolve target hostname '{host}': DNS lookup failed.")

    for ip in resolved_ips:
        # Block IPv6 link-local
        if ip.version == 6 and ip.is_link_local:
            raise ValidationError(f"Resolved address '{ip}' is a link-local IPv6 address, which is prohibited.")

        # Check prohibited networks
        for network in PROHIBITED_NETWORKS:
            if ip in network:
                raise ValidationError(f"Resolved address '{ip}' falls in prohibited network '{network}'. Access denied.")

        # If loopback or private IP, verify permission
        if (ip.is_loopback or ip.is_private) and not allow_local:
            raise ValidationError(f"Resolved address '{ip}' is a private or loopback IP, which is not permitted in this configuration.")
