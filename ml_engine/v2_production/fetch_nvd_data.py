"""
fetch_nvd_data.py

Pulls REAL CVSS v3.1 vector data from the NVD API for each of our 9
vulnerability types (via their CWE ID), and saves the raw sub-metrics
(Attack Vector, Attack Complexity, Privileges Required, User Interaction,
Scope, Confidentiality/Integrity/Availability impact) to a CSV.

Run this LOCALLY (not in a sandboxed environment) - it needs real
internet access to reach services.nvd.nist.gov.

Rate limit note: without an API key, NVD allows 5 requests per 30
seconds. This script sleeps between requests to respect that. If you
want faster pulls, get a free API key at https://nvd.nist.gov/developers/request-an-api-key
and pass it in the headers (see APIKEY_HEADER below).
"""

import requests
import time
import csv
import os
from pathlib import Path
from datetime import datetime, timedelta, timezone

BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def load_nvd_api_key() -> str:
    """
    Attempts to load the NVD API key from:
    1. OS environment variable `NVD_API_KEY`
    2. A local `.env` file in the working directory, script directory, or project root.
    Returns an empty string if no valid key is found.
    """
    if os.environ.get("NVD_API_KEY"):
        return os.environ["NVD_API_KEY"].strip()

    script_dir = Path(__file__).resolve().parent
    search_paths = [
        Path.cwd() / ".env",
        script_dir / ".env",
        script_dir.parent / ".env",
    ]

    for path in search_paths:
        if path.is_file():
            try:
                with open(path, "r", encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if not line or line.startswith("#"):
                            continue
                        if "=" in line:
                            k, v = line.split("=", 1)
                            if k.strip() in ("NVD_API_KEY", "API_KEY"):
                                val = v.strip().strip('"').strip("'")
                                if val and val != "your_nvd_api_key_here":
                                    return val
            except Exception:
                pass

    return ""


# Map each of our 9 vulnerability types to its corresponding CWE ID(s).
CWE_MAP = {
    "XSS": "CWE-79",
    "CSRF": "CWE-352",
    "IDOR": "CWE-639",
    "SQLi": "CWE-89",
    "LFI": "CWE-98",
    "File Upload": "CWE-434",
    "SSRF": "CWE-918",
    "Open Redirect": "CWE-601",
    "Weak Session Handling": "CWE-613",
}

TARGET_PER_TYPE = 150  # stop pulling more windows once we hit this many usable rows
WINDOW_DAYS = 119       # NVD's hard max span per query - cannot exceed this
LOOKBACK_YEARS = 6      # how far back to search for recent, v3.1-scored CVEs


def date_windows(lookback_years: int, window_days: int):
    """Yield (start, end) datetime pairs, each <= window_days apart,
    walking backward from today to `lookback_years` ago."""
    end = datetime.now(timezone.utc).replace(tzinfo=None)
    cutoff = end - timedelta(days=365 * lookback_years)
    while end > cutoff:
        start = max(end - timedelta(days=window_days), cutoff)
        yield start, end
        end = start


def fetch_cves_for_window(start: datetime, end: datetime,
                           results_per_page: int = 2000,
                           api_key: str = "") -> list[dict]:
    """Fetch ALL CVEs published in a <=120-day window (no CWE filter -
    we filter for our target CWEs ourselves afterward, since combining
    cweId with date-range params was returning empty 404s from NVD's
    gateway). Handles pagination if a window has more than one page
    of results.
    """
    all_results = []
    start_index = 0

    while True:
        params = {
            "resultsPerPage": results_per_page,
            "startIndex": start_index,
            "pubStartDate": start.strftime("%Y-%m-%dT00:00:00.000"),
            "pubEndDate": end.strftime("%Y-%m-%dT23:59:59.999"),
        }
        headers = {}
        if api_key:
            headers["apiKey"] = api_key

        response = requests.get(BASE_URL, params=params, headers=headers, timeout=30)
        if response.status_code != 200:
            print(f"    [DEBUG] Status {response.status_code} body: {response.text[:300]}")
            print(f"    [DEBUG] Message header: {response.headers.get('message')}")
        response.raise_for_status()
        data = response.json()

        batch = data.get("vulnerabilities", [])
        all_results.extend(batch)

        total_results = data.get("totalResults", 0)
        start_index += results_per_page
        if start_index >= total_results or not batch:
            break

        time.sleep(1 if api_key else 6)  # respect rate limit between pages

    return all_results


def cwe_ids_for_entry(vuln_entry: dict) -> set[str]:
    """Return the set of CWE IDs (e.g. {'CWE-79'}) listed under this
    CVE's 'weaknesses' field, so we can match it against our CWE_MAP."""
    cve = vuln_entry.get("cve", {})
    found = set()
    for weakness in cve.get("weaknesses", []):
        for desc in weakness.get("description", []):
            value = desc.get("value", "")
            if value.startswith("CWE-"):
                found.add(value)
    return found


def extract_cvss_v31(vuln_entry: dict) -> dict | None:
    """
    Given one 'vulnerabilities[i]' entry from the API response, pull out
    the CVSS v3.1 sub-metrics if present. Returns None if this CVE
    doesn't have a v3.1 vector (common for very old or very new/
    not-yet-scored CVEs) - we just skip those.
    """
    cve = vuln_entry.get("cve", {})
    cve_id = cve.get("id")
    metrics = cve.get("metrics", {})
    v31_list = metrics.get("cvssMetricV31")

    if not v31_list:
        return None  # no v3.1 score available for this CVE, skip it

    cvss_data = v31_list[0]["cvssData"]  # take the first (usually NVD's own) score

    return {
        "cve_id": cve_id,
        "attack_vector": cvss_data.get("attackVector"),
        "attack_complexity": cvss_data.get("attackComplexity"),
        "privileges_required": cvss_data.get("privilegesRequired"),
        "user_interaction": cvss_data.get("userInteraction"),
        "scope": cvss_data.get("scope"),
        "confidentiality": cvss_data.get("confidentialityImpact"),
        "integrity": cvss_data.get("integrityImpact"),
        "availability": cvss_data.get("availabilityImpact"),
        "base_score": cvss_data.get("baseScore"),
    }


def main():
    api_key = load_nvd_api_key()
    if api_key:
        print("[INFO] NVD API key loaded successfully. Fast rate limit active (~50 req/30s).")
    else:
        print("[WARNING] No NVD API key found (checked NVD_API_KEY environment variable and .env files).")
        print("          Proceeding with public unauthenticated rate limits (5 req/30s, 6s sleep between calls).")
        print("          Tip: Get a free API key at https://nvd.nist.gov/developers/request-an-api-key")
        print("          and place `NVD_API_KEY=your_key` in a `.env` file to accelerate fetching.\n")

    # reverse-lookup: CWE ID -> our vuln_type name
    cwe_to_type = {cwe: vtype for vtype, cwe in CWE_MAP.items()}

    counts = {vtype: 0 for vtype in CWE_MAP}
    all_rows = []

    for start, end in date_windows(LOOKBACK_YEARS, WINDOW_DAYS):
        if all(c >= TARGET_PER_TYPE for c in counts.values()):
            break  # every type has enough data, stop early

        print(f"Fetching window {start.date()} to {end.date()}...")
        try:
            raw_results = fetch_cves_for_window(start, end, api_key=api_key)
        except requests.exceptions.RequestException as e:
            print(f"  ERROR: {e}")
            time.sleep(2)
            continue

        matched_this_window = 0
        for entry in raw_results:
            cwe_ids = cwe_ids_for_entry(entry)
            matching_types = {cwe_to_type[c] for c in cwe_ids if c in cwe_to_type}
            if not matching_types:
                continue  # this CVE isn't one of our 9 target types

            extracted = extract_cvss_v31(entry)
            if not extracted:
                continue  # no usable v3.1 data on this CVE

            for vtype in matching_types:
                if counts[vtype] < TARGET_PER_TYPE:
                    row = dict(extracted)
                    row["vuln_type"] = vtype
                    all_rows.append(row)
                    counts[vtype] += 1
                    matched_this_window += 1

        print(f"  -> {len(raw_results)} CVEs in window, {matched_this_window} matched our target types")
        print(f"  Running totals: {counts}")

        time.sleep(1 if api_key else 6)

    print("\nFinal counts per type:")
    for vtype, count in counts.items():
        print(f"  {vtype}: {count}")

    # save everything to CSV
    output_dir = Path(__file__).resolve().parent / "data"
    output_dir.mkdir(parents=True, exist_ok=True)
    output_file = output_dir / "nvd_real_cvss_data.csv"

    if all_rows:
        keys = all_rows[0].keys()
        with open(output_file, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=keys)
            writer.writeheader()
            writer.writerows(all_rows)
        print(f"\nSaved {len(all_rows)} real CVE records -> {output_file}")
    else:
        print("\nNo data collected - check your internet connection or the API status.")


if __name__ == "__main__":
    main()