import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scanners.nmap_scanner import parse_nmap_xml
from scanners.nuclei_scanner import parse_nuclei_jsonl

MOCK_NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" version="7.99">
  <host>
    <status state="up" reason="user-set"/>
    <address addr="192.0.2.1" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack"/>
        <service name="ssh" product="OpenSSH" version="8.9p1" method="probed"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack"/>
        <service name="http" product="nginx" version="1.18.0" method="probed"/>
      </port>
      <port protocol="tcp" portid="3306">
        <state state="open" reason="syn-ack"/>
        <service name="mysql" product="MySQL" version="8.0" method="probed"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""

MOCK_NUCLEI_JSONL = """{"template-id":"http-missing-security-headers","info":{"name":"Missing Security Headers","author":["geeknik"],"severity":"low","description":"Web server is missing Content-Security-Policy header."},"matched-at":"https://example.com/","curl-command":"curl -i https://example.com/"}
{"template-id":"git-config-disclosure","info":{"name":"Exposed Git Configuration File","author":["0x_akbarsait"],"severity":"high","description":".git/config is publicly accessible."},"matched-at":"https://example.com/.git/config","extracted-results":["[core]","repositoryformatversion = 0"]}
"""

def test_parse_nmap_xml():
    findings = parse_nmap_xml(MOCK_NMAP_XML, "SNT-A-TEST", "192.0.2.1")
    assert len(findings) == 3
    ports = {f["port"] for f in findings}
    assert ports == {"22", "80", "3306"}
    
    # 3306 should be flagged as Medium severity due to sensitive database service exposure
    mysql_finding = next(f for f in findings if f["port"] == "3306")
    assert mysql_finding["original_severity"] == "Medium"
    assert "MySQL" in mysql_finding["evidence"]

def test_parse_nuclei_jsonl():
    findings = parse_nuclei_jsonl(MOCK_NUCLEI_JSONL, "SNT-A-TEST", "https://example.com")
    assert len(findings) == 2
    titles = [f["title"] for f in findings]
    assert "Missing Security Headers" in titles
    assert "Exposed Git Configuration File" in titles
    
    git_finding = next(f for f in findings if "Git" in f["title"])
    assert git_finding["original_severity"] == "High"
    assert "[core]" in git_finding["evidence"]
