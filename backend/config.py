import os
import shutil
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
ROOT_DIR = BASE_DIR.parent
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(exist_ok=True)

# Load environment variables from backend/.env regardless of working directory
load_dotenv(BASE_DIR / ".env")

# Database
DATABASE_URL = os.getenv("DATABASE_URL", f"sqlite:///{DATA_DIR / 'sentra.db'}")
DB_PATH = DATA_DIR / "sentra.db"

# Gemini AI
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-3.5-flash")

# Detect Nmap executable path
def find_nmap():
    custom_path = os.getenv("NMAP_PATH")
    if custom_path and os.path.isfile(custom_path):
        return custom_path
    
    which_nmap = shutil.which("nmap")
    if which_nmap:
        return which_nmap
        
    common_paths = [
        r"C:\Program Files (x86)\Nmap\nmap.exe",
        r"C:\Program Files\Nmap\nmap.exe",
        "/usr/bin/nmap",
        "/usr/local/bin/nmap"
    ]
    for p in common_paths:
        if os.path.isfile(p):
            return p
    return None

# Detect Nuclei executable path
def find_nuclei():
    custom_path = os.getenv("NUCLEI_PATH")
    if custom_path and os.path.isfile(custom_path):
        return custom_path
        
    local_tool = ROOT_DIR / "tools" / "nuclei" / "nuclei.exe"
    if local_tool.is_file():
        return str(local_tool)
        
    which_nuclei = shutil.which("nuclei")
    if which_nuclei:
        return which_nuclei
        
    common_paths = [
        r"C:\Program Files\Nuclei\nuclei.exe",
        os.path.expanduser("~/go/bin/nuclei.exe"),
        os.path.expanduser("~/go/bin/nuclei"),
        "/usr/local/bin/nuclei",
        "/usr/bin/nuclei"
    ]
    for p in common_paths:
        if os.path.isfile(p):
            return p
    return None

NMAP_PATH = find_nmap()
NUCLEI_PATH = find_nuclei()

# Safe predefined ports for basic discovery
DEFAULT_PORTS = "21,22,25,53,80,110,143,443,465,587,993,995,3000,3306,5432,8000,8080,8443"

# Limits & Timeouts
NMAP_TIMEOUT_SECONDS = int(os.getenv("NMAP_TIMEOUT", "180"))
NUCLEI_TIMEOUT_SECONDS = int(os.getenv("NUCLEI_TIMEOUT", "240"))
MAX_OUTPUT_BYTES = 5 * 1024 * 1024  # 5 MB
