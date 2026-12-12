import csv  # parses local CISA KEV CSV and uploaded vulnerability scanner CSV files
import io # wraps uploaded raw CSV bytes in a text stream for csv.DictReader
import ipaddress # validates IPv4 addresses and classifies private (RFC 1918) vs. external IPs
import re # regular expressions for extracting IOCs (IPs, URLs, emails, CVEs, hashes)
from pathlib import Path # cross-platform filesystem path handling
from typing import Any # type hints for structured dictionary collections
import httpx # HTTP client used for live NIST NVD CVE 2.0 API enrichment

# resolve the absolute path to data/known_vulns.csv relative to this file
KEV_CSV_PATH = Path(__file__).resolve().parent.parent / "data" / "known_vulns.csv"

# official NIST NVD REST API v2.0 endpoint for live CVE enrichment fallback
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# standard RFC 1918 internal/private IPv4 ranges so analysts can tell internal hosts from external attackers
INTERNAL_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]

# ordered regex patterns for deterministic IOC extraction (longer hashes come before shorter hashes)
PATTERNS = [
    ("ip", r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), # IPv4 addresses (e.g., 185.220.101.4)
    ("url", r"https?://[^\s\"'<>]+"), # HTTP/HTTPS URLs
    ("email", r"[\w.+-]+@[\w-]+\.[\w.-]+"), # Email addresses
    ("cve", r"\bCVE-\d{4}-\d{4,7}\b"), # CVE vulnerability identifiers (e.g., CVE-2024-6387)
    ("sha256", r"\b[a-fA-F0-9]{64}\b"),  # 64-hex-char SHA-256 file hashes
    ("sha1", r"\b[a-fA-F0-9]{40}\b"), # 40-hex-char SHA-1 file hashes
    ("md5", r"\b[a-fA-F0-9]{32}\b"), # 32-hex-char MD5 file hashes
]


def extract_iocs(text: str, cap: int = 50) -> list[dict[str, str]]:
    """Deterministically extract and classify IOCs from logs using regex (no AI guessing)."""
    out: list[dict[str, str]] = []  # final list of unique IOC dicts
    seen: set[tuple[str, str]] = set() # tracks (type, value) pairs to avoid duplicates

    for kind, pat in PATTERNS: # iterate through each IOC pattern category
        flags = re.IGNORECASE if kind == "cve" else 0  # match 'cve-' case-insensitively
        for val in re.findall(pat, text, flags=flags):  # find every regex match in the text
            norm_val = val.upper() if kind == "cve" else val  # normalize CVE IDs to uppercase
            note = "" # optional classification note (used for IPs)

            if kind == "ip":  # validate and classify IPv4 addresses
                try:
                    ip = ipaddress.ip_address(norm_val) # reject invalid octets like 999.1.1.1
                except ValueError:
                    continue  # skip non-IP number strings
                if any(ip in net for net in INTERNAL_NETS):
                    note = "internal (RFC 1918)" # private LAN address
                elif ip.is_loopback or ip.is_link_local:
                    note = "loopback/link-local" # localhost (127.x) or APIPA (169.254.x)
                else:
                    note = "external" # public/routable internet IP address

            if (kind, norm_val) not in seen: # only record each unique IOC once
                seen.add((kind, norm_val)) # mark as seen
                out.append({"type": kind, "value": norm_val, "note": note})  # append structured IOC

    return out[:cap]  # cap at 50 IOCs so massive log dumps don't flood the UI


def load_vuln_catalog(csv_path: Path = KEV_CSV_PATH) -> dict[str, dict[str, str]]:
    """Load data/known_vulns.csv into a dictionary keyed by uppercase CVE ID."""
    catalog: dict[str, dict[str, str]] = {}  # dictionary mapping "CVE-YYYY-NNNN" -> row dict
    if not csv_path.exists(): # return empty dict safely if CSV file is missing
        return catalog

    with csv_path.open(mode="r", encoding="utf-8-sig", newline="") as f: # open UTF-8 CSV cleanly
        for row in csv.DictReader(f): # iterate over each CSV row as a dict
            cve_id = (row.get("cveID") or "").strip().upper()  # extract and uppercase the CVE ID
            if cve_id: # store non-empty CVE entries with stripped keys/values
                catalog[cve_id] = {k.strip(): (v or "").strip() for k, v in row.items() if k}
    return catalog # return the indexed CISA KEV catalog


def fetch_live_nvd_cve(cve_id: str) -> str | None:
    """Query the live NIST NVD 2.0 API for a CVE ID not present in the local KEV CSV."""
    try:
        with httpx.Client(timeout=4.0) as client:  # use a strict 4-second timeout so UI never hangs
            resp = client.get(NVD_API_URL, params={"cveId": cve_id})  # send the public CVE ID
            if resp.status_code != 200: # abort gracefully on rate-limit (403/429) or HTTP error
                return None
            vulns = resp.json().get("vulnerabilities", [])  # extract vulnerabilities list from NVD JSON
            if not vulns: # return None if NVD has no record for this CVE
                return None

            cve_obj = vulns[0].get("cve", {})  # grab the first matching CVE object
            descriptions = cve_obj.get("descriptions", [])  # list of localized descriptions
            # pick the English description text
            desc = next((d["value"] for d in descriptions if d.get("lang") == "en"), "No description")

            # extract CVSS v3.1 base severity and numeric score if available
            metrics = cve_obj.get("metrics", {}).get("cvssMetricV31", [])
            severity = (
                f"{metrics[0]['cvssData'].get('baseSeverity')} ({metrics[0]['cvssData'].get('baseScore')})"
                if metrics
                else "UNSCORED"
            )
            # return a compact, single-line summary for prompt injection
            return f"- {cve_id} [LIVE NIST NVD]: Severity={severity} | {desc[:280]}"
    except Exception:
        return None  # never crash triage if the server is offline or NVD times out


def parse_uploaded_csv(file_bytes: bytes, max_rows: int = 25) -> list[dict[str, Any]]:
    """Safely decode and parse an analyst-uploaded vulnerability scanner CSV file."""
    if not file_bytes: # return empty list if no file was uploaded
        return []
    text = file_bytes.decode("utf-8", errors="replace")  # decode bytes safely without crashing on odd chars
    rows: list[dict[str, Any]] = [] # list of cleaned row dictionaries
    for idx, row in enumerate(csv.DictReader(io.StringIO(text))):  # stream rows from memory
        if idx >= max_rows: # cap at 25 rows to stay within vLLM context window
            break
        cleaned = {str(k).strip(): str(v).strip() for k, v in row.items() if k and v}
        if cleaned: # keep non-empty rows
            rows.append(cleaned)
    return rows # return parsed scanner findings


def enrich_with_kev(raw_logs: str, uploaded_rows: list[dict[str, Any]]) -> tuple[str, list[dict[str, str]]]:
    """Extract IOCs and enrich detected CVEs using local CISA KEV CSV first, then live NIST NVD."""
    catalog = load_vuln_catalog() # load local CISA KEV CSV records
    combined = raw_logs + "\n" + "\n".join(str(r) for r in uploaded_rows)  # combine logs + CSV text
    iocs = extract_iocs(combined) # extract all deterministic IOCs (IPs, URLs, CVEs, hashes)
    found_cves = [item["value"] for item in iocs if item["type"] == "cve"]  # filter out just the CVE IDs

    local_hits: list[str] = [] # enrichment lines matched from local CISA KEV CSV
    nvd_hits: list[str] = [] # enrichment lines fetched from live NIST NVD API
    live_calls = 0 # counter capping outbound API calls per request

    for cve in found_cves: # loop through every unique CVE found in the logs/CSV
        if cve in catalog: # priority 1: Check fast offline CISA KEV CSV first
            item = catalog[cve]
            local_hits.append(
                f"- {cve} [CISA KEV]: {item.get('vendorProject')} {item.get('product')} — "
                f"{item.get('vulnerabilityName')} | Ransomware Use: {item.get('knownRansomwareCampaignUse')} | "
                f"Required Action: {item.get('requiredAction')} (Due: {item.get('dueDate')})"
            )
        elif live_calls < 3: # priority 2: Fallback to live NVD API (max 3 lookups/request)
            info = fetch_live_nvd_cve(cve)
            live_calls += 1
            if info:
                nvd_hits.append(info)

    sections: list[str] = [] # assemble non-empty enrichment blocks for the LLM prompt
    if local_hits:
        sections.append("MATCHED CISA KEV LOCAL CATALOG:\n" + "\n".join(local_hits))
    if nvd_hits:
        sections.append("LIVE NIST NVD ENRICHMENT:\n" + "\n".join(nvd_hits))
    if uploaded_rows:
        sections.append(
            f"UPLOADED SCANNER CSV FINDINGS ({len(uploaded_rows)} rows):\n"
            + "\n".join(f"- {r}" for r in uploaded_rows[:15])
        )

    return "\n\n".join(sections), iocs # return (prompt_enrichment_string, extracted_ioc_list)