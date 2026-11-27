# SecJSON

A standalone desktop application for viewing, extracting, and correlating structured log files. Supports JSON, JSONL/NDJSON, CSV, and TSV formats. No internet connection. No third-party libraries. No code execution from uploaded files.

---

## What it does

**SecJSON** opens structured data files and presents them in a clean, paginated table. It auto-detects the data schema from the file itself — whatever columns are in your file, those are what appear in the table. No hardcoded column names, no fake fields.

### File support

| Format | Extension | Notes |
|--------|-----------|-------|
| JSON | `.json` | Single object or array; multi-pass auto-repair parser |
| JSON Lines | `.jsonl`, `.ndjson` | One JSON object per line; stream parsing |
| CSV | `.csv` | Auto-detects delimiter: comma, semicolon, tab, pipe |
| TSV | `.tsv` | Tab-separated values |

### Tabs

**Collections & Records**
- Displays all records from the loaded file, 100 per page
- Columns come directly from the file — nothing added or removed
- Click any column header to sort ascending/descending
- Search box filters across all fields instantly
- Top and bottom pagination: `◀ Prev`, page number entry, `Next ▶`, `Go` button
- Double-click any row to see the full unclipped record in a pop-out window

**Entities (CVEs / IPs / Hashes / URLs)**
- Automatically scans all values for known indicator patterns
- Detected types: CVE IDs, CWE IDs, MITRE ATT&CK technique IDs, CAPEC IDs, Windows Event IDs, IPv4, IPv6, CIDR ranges, MD5/SHA1/SHA256/SHA512 hashes, MAC addresses, URLs, domains, email addresses
- Results shown in a 2×2 panel grouped by category

**Dataset Schema & Metadata**
- Shows a column-by-column type breakdown of the loaded file
- Recognized types: numeric, datetime, timestamp, IPv4, IPv6, URL, hash, boolean, text, and more
- Displays root-level document properties (e.g. INCIDENT\_ID, FILE, EVENT from JSON envelope fields)

**Cross-Host Correlation**
- Load two separate files (File A, File B)
- Click **Run Correlation Analysis** to compare them
- **Found Same** (green): records that are byte-for-byte identical in both files
- **Correlated** (blue): records that share one or more field values (IPs, hostnames, usernames, etc.) but are not identical
- Results split into three tabs: Correlated Matches, Unique to File A, Unique to File B
- Full pagination and search on results
- Same-file comparison correctly returns N matches (not 2N)

---

## Safety

- **No network access** — the application makes zero outbound connections. No imports of `urllib`, `socket`, `requests`, or any network library.
- **No code execution from files** — file content is parsed as plain text via Python's `json` and `csv` standard library parsers. No `eval()`, `exec()`, or `subprocess` calls exist anywhere in the code.
- **Read-only file access** — files are opened with `open(..., 'r', encoding='utf-8-sig', errors='replace')`. No write operations on user files.
- **Extension whitelist** — only `.json`, `.jsonl`, `.ndjson`, `.csv`, `.tsv` are accepted. Any other extension is rejected before reading.
- **25 MB size limit** — files above 25 MB are rejected with a clear message.
- **Prototype pollution blocked** — `__proto__`, `constructor`, and `prototype` keys are stripped from all parsed data before processing.
- **Standard library only** — `tkinter`, `json`, `csv`, `re`, `os`, `io`, `sys`, `threading`, `ipaddress`, `datetime`, `collections`. No pip packages required.

---

## Requirements

- Python 3.9 or later (tested on Python 3.13)
- Tkinter (included with standard Python on Windows and macOS; install separately on Linux)

---

## Running on Windows

```
python secjson.py
```

No installation needed. No `pip install`. Python and its standard library are the only requirements.

---

## Running on Linux

**Ubuntu / Debian / Kali / Mint** — install Tkinter if not already present:

```bash
sudo apt update && sudo apt install -y python3 python3-tk
```

**Fedora / RHEL:**

```bash
sudo dnf install -y python3 python3-tkinter
```

**Arch / Manjaro:**

```bash
sudo pacman -S python tk
```

Then run:

```bash
python3 secjson.py
```

---

## Building a standalone executable (Linux)

To produce a single binary that runs on a machine without Python installed:

```bash
chmod +x build_linux.sh
./build_linux.sh
```

The binary is created at `dist/SecJSON`. Copy it to any Linux machine and run it directly:

```bash
./dist/SecJSON
```

The build script uses PyInstaller and bundles `brand_logo.png`, `brand_logo_36.png`, and `brand_logo_24.png` into the binary. PyInstaller is installed automatically if not found.

---

## Project files

| File | Purpose |
|------|---------|
| `secjson.py` | Entire application — 2,600 lines, single file |
| `brand_logo.png` | Full-resolution logo (297×297) |
| `brand_logo_36.png` | Pre-rendered 36×36 header logo |
| `brand_logo_24.png` | Pre-rendered 24×24 icon |
| `build_linux.sh` | PyInstaller build script for Linux |
| `README.md` | This file |

---

## Keyboard shortcuts

| Action | Key |
|--------|-----|
| Jump to page (top or bottom entry) | `Enter` |
| Open record detail | `Double-click` or `Return` on selected row |
| Close record detail | `Close` button in pop-out |

---

## Supported file examples

Any file in the supported formats will work. The application reads whatever columns exist in the file — there is no required schema.

```json
[
  {"timestamp": "2024-01-01T10:00:00Z", "src_ip": "10.0.0.1", "event": "login", "user": "alice"},
  {"timestamp": "2024-01-01T10:05:00Z", "src_ip": "10.0.0.2", "event": "logout", "user": "bob"}
]
```

```csv
timestamp,src_ip,event,user
2024-01-01T10:00:00Z,10.0.0.1,login,alice
2024-01-01T10:05:00Z,10.0.0.2,logout,bob
```

Both are loaded and displayed identically.
