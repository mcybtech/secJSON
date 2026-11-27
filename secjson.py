#!/usr/bin/env python3
"""
SecJSON - Passive Extraction Engine
Standalone offline desktop application for cybersecurity file analysis.
Supports JSON, JSONL/NDJSON, CSV. Zero networking. Zero execution.
"""

import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import json
import csv
import re
import os
import io
import sys
import collections
import threading
import ipaddress
from datetime import datetime, timezone
from collections import OrderedDict

# ═══════════════════════════════════════════════════════════════════════
# CONSTANTS & ASSETS
# ═══════════════════════════════════════════════════════════════════════

MAX_FILE_SIZE = 25 * 1024 * 1024  # 25 MB
PAGE_SIZE = 100
ALLOWED_EXTENSIONS = frozenset({'.json', '.jsonl', '.ndjson', '.csv', '.tsv'})
UNSAFE_KEYS = frozenset({'__proto__', 'constructor', 'prototype'})

PRIORITY_COLUMNS = [
    'rule.level', 'severity', 'timestamp', '_time', '@timestamp', 'time', 'date', 'datetime',
    'event_type', 'event.category', 'src_ip', 'source.ip', 'data.srcip',
    'dest_ip', 'destination.ip', 'rule.description', 'alert.signature',
    'alert.category', 'cve_id', 'cve', 'cvss_score', 'package',
    'hostname', 'agent.name', 'name', 'id', '_id', 'user.name',
    'process.name'
]

ANCHOR_CENTER_FIELDS = frozenset({
    '#', 'id', 'event_id', 'eventid', 'eventcode', 'rule.level', 'level',
    'severity', 'cvss_score', 'status', 'port', 'dest_port', 'src_port',
    'method', 'protocol', 'action', 'flow_action', 'os', 'category',
    'minimumos', 'criticality', 'state', 'response_code', 'http_status',
    'source', 'match_grade', '_match_grade', '_correlation_source',
    '_match_type', 'process_id', 'time', 'date'
})

MONTH_NAMES = frozenset({'Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'})

# Clean 32x32 cybersecurity shield icon in base64 PNG (replaces default Tk leaf icon)
SHIELD_ICON_B64 = (
    "iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAYAAABzenr0AAAAkUlEQVR4nO3XMQ6AIAyFYeIF"
    "HN3c9Qpez7t5LJ26GCjvNVCJaZNODv+HTKQUM9LMy3577KfxIkI+rNsBr8x0XvAGIAABCEAA"
    "xgUIwgOQjVv+AgtQT29BMAAozl4FC4DiDAIF0HEUgQDMcQFoiBqAuncLQgM0idcQJUDTuIbI"
    "AbrES4g3oGs8B4EeHF4I1/iv5gEd44gnC3dFmAAAAABJRU5ErkJggg=="
)


def load_app_logo():
    """Locates and loads the brand logo with clean fallbacks. Supports PyInstaller sys._MEIPASS."""
    base_dir = getattr(sys, '_MEIPASS', os.path.dirname(os.path.abspath(__file__)))
    logo_36 = os.path.join(base_dir, 'brand_logo_36.png')
    logo_24 = os.path.join(base_dir, 'brand_logo_24.png')
    logo_full = os.path.join(base_dir, 'brand_logo.png')
    if not os.path.isfile(logo_full):
        logo_full = os.path.join(base_dir, 'logo.png')

    header_img = None
    icon_img = None
    full_img = None

    if os.path.isfile(logo_36):
        try:
            header_img = tk.PhotoImage(file=logo_36)
        except Exception:
            pass
    if os.path.isfile(logo_24):
        try:
            icon_img = tk.PhotoImage(file=logo_24)
        except Exception:
            pass
    if os.path.isfile(logo_full):
        try:
            full_img = tk.PhotoImage(file=logo_full)
            if header_img is None:
                sub = max(1, int(full_img.height() / 38))
                header_img = full_img.subsample(sub, sub)
            if icon_img is None:
                sub = max(1, int(full_img.height() / 32))
                icon_img = full_img.subsample(sub, sub)
        except Exception:
            pass

    if header_img is not None:
        if full_img is None:
            full_img = header_img
        if icon_img is None:
            icon_img = header_img
        return full_img, icon_img, header_img

    try:
        shield = tk.PhotoImage(data=SHIELD_ICON_B64)
        return shield, shield, shield
    except Exception:
        return None, None, None

# ═══════════════════════════════════════════════════════════════════════
# PARSING ENGINE (100% Passive - Pure Data Reading - Zero Execution)
# ═══════════════════════════════════════════════════════════════════════

def parse_timestamp(val):
    """Parse various timestamp formats into human-readable string with fast rejection."""
    if val is None:
        return None

    if isinstance(val, dict):
        sec = val.get('seconds') or val.get('_seconds')
        if isinstance(sec, (int, float)) and sec > 1_000_000_000:
            try:
                dt = datetime.fromtimestamp(sec, tz=timezone.utc)
                return dt.strftime('%Y-%m-%d %H:%M:%S')
            except (OSError, ValueError):
                pass
        return None

    if isinstance(val, (int, float)):
        if 1_000_000_000_000 < val < 2_500_000_000_000:
            try:
                dt = datetime.fromtimestamp(val / 1000, tz=timezone.utc)
                return dt.strftime('%Y-%m-%d %H:%M:%S')
            except (OSError, ValueError):
                pass
        if 1_000_000_000 < val < 2_500_000_000:
            try:
                dt = datetime.fromtimestamp(val, tz=timezone.utc)
                return dt.strftime('%Y-%m-%d %H:%M:%S')
            except (OSError, ValueError):
                pass
        if 1_000_000_000_000_000 < val < 2_500_000_000_000_000:
            try:
                dt = datetime.fromtimestamp(val / 1_000_000, tz=timezone.utc)
                return dt.strftime('%Y-%m-%d %H:%M:%S')
            except (OSError, ValueError):
                pass
        return None

    if isinstance(val, str):
        val_stripped = val.strip()
        length = len(val_stripped)

        if length < 5 or length > 40:
            return None

        # Pure time format: HH:MM:SS or HH:MM:SS.mmm
        if re.match(r'^\d{1,2}:\d{2}:\d{2}(?:\.\d+)?$', val_stripped):
            return val_stripped

        # Pure date format: YYYY-MM-DD or YYYY/MM/DD
        if re.match(r'^\d{4}[-/]\d{2}[-/]\d{2}$', val_stripped):
            return val_stripped.replace('/', '-')

        c0 = val_stripped[0]
        if not c0.isdigit() and val_stripped[:3] not in MONTH_NAMES:
            return None

        # Slash-separated date-time: YYYY/MM/DD HH:MM:SS or DD/MM/YYYY or MM/DD/YYYY
        if '/' in val_stripped and ':' in val_stripped:
            for fmt in (
                '%Y/%m/%d %H:%M:%S', '%Y/%m/%d %H:%M',
                '%d/%m/%Y %H:%M:%S', '%m/%d/%Y %H:%M:%S',
                '%d/%m/%Y %I:%M:%S %p', '%m/%d/%Y %I:%M:%S %p',
            ):
                try:
                    dt = datetime.strptime(val_stripped, fmt)
                    return dt.strftime('%Y-%m-%d %H:%M:%S')
                except ValueError:
                    continue

        # ISO 8601
        if re.match(r'^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}', val_stripped):
            for fmt in (
                '%Y-%m-%dT%H:%M:%S.%f%z', '%Y-%m-%dT%H:%M:%S%z',
                '%Y-%m-%dT%H:%M:%S.%f', '%Y-%m-%dT%H:%M:%S',
                '%Y-%m-%d %H:%M:%S.%f', '%Y-%m-%d %H:%M:%S',
            ):
                try:
                    dt = datetime.strptime(val_stripped, fmt)
                    return dt.strftime('%Y-%m-%d %H:%M:%S')
                except ValueError:
                    continue
            cleaned = re.sub(r'([+-]\d{2})(\d{2})$', r'\1:\2', val_stripped)
            for fmt in ('%Y-%m-%dT%H:%M:%S.%f%z', '%Y-%m-%dT%H:%M:%S%z'):
                try:
                    dt = datetime.strptime(cleaned, fmt)
                    return dt.strftime('%Y-%m-%d %H:%M:%S')
                except ValueError:
                    continue

        # Syslog format
        if val_stripped[:3] in MONTH_NAMES:
            m = re.match(
                r'^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})(?:\s+(\d{4}))?',
                val_stripped
            )
            if m:
                months = {'Jan':1,'Feb':2,'Mar':3,'Apr':4,'May':5,'Jun':6,
                           'Jul':7,'Aug':8,'Sep':9,'Oct':10,'Nov':11,'Dec':12}
                mon = months.get(m.group(1))
                if mon is not None:
                    year = int(m.group(4)) if m.group(4) else datetime.now().year
                    day = int(m.group(2))
                    parts = m.group(3).split(':')
                    try:
                        dt = datetime(year, mon, day, int(parts[0]), int(parts[1]), int(parts[2]))
                        return dt.strftime('%Y-%m-%d %H:%M:%S')
                    except ValueError:
                        pass

        # Windows FILETIME
        if re.match(r'^\d{17,18}$', val_stripped):
            ft = int(val_stripped)
            if ft > 100_000_000_000_000_000:
                try:
                    ts_ms = (ft - 116_444_736_000_000_000) / 10_000
                    dt = datetime.fromtimestamp(ts_ms / 1000, tz=timezone.utc)
                    if 2000 < dt.year < 2100:
                        return dt.strftime('%Y-%m-%d %H:%M:%S')
                except (OSError, ValueError):
                    pass

        # Numeric epoch strings
        if re.match(r'^\d{10}$', val_stripped):
            try:
                dt = datetime.fromtimestamp(int(val_stripped), tz=timezone.utc)
                return dt.strftime('%Y-%m-%d %H:%M:%S')
            except (OSError, ValueError):
                pass
        if re.match(r'^\d{13}$', val_stripped):
            try:
                dt = datetime.fromtimestamp(int(val_stripped) / 1000, tz=timezone.utc)
                return dt.strftime('%Y-%m-%d %H:%M:%S')
            except (OSError, ValueError):
                pass

    return None


def flatten_object(obj, prefix='', depth=1, max_depth=5):
    """Recursively flatten a nested dict with dot-notation keys."""
    result = {}
    if not isinstance(obj, dict):
        return obj
    for key, val in obj.items():
        if key in UNSAFE_KEYS:
            continue
        new_key = f'{prefix}.{key}' if prefix else key
        ts = parse_timestamp(val)
        if ts:
            result[new_key] = ts
        elif isinstance(val, dict) and depth < max_depth:
            nested = flatten_object(val, new_key, depth + 1, max_depth)
            if isinstance(nested, dict):
                result.update(nested)
            else:
                result[new_key] = nested
        elif isinstance(val, list):
            if len(val) > 0 and isinstance(val[0], dict):
                result[new_key] = f'[{len(val)} items]'
                result[f'_sub_{new_key}'] = val
            else:
                result[new_key] = ', '.join(str(x) for x in val)
        else:
            result[new_key] = val
    return result


def smart_json_parse(raw_text):
    """Multi-pass auto-repair JSON parser."""
    text = raw_text.strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError as e1:
        repaired = text
        repaired = re.sub(r',\s*([}\]])', r'\1', repaired)
        repaired = re.sub(r'([}\]])\s*([{\[])', r'\1, \2', repaired)
        try:
            return json.loads(repaired)
        except json.JSONDecodeError:
            raise ValueError(f'JSON repair failed: {e1}')


def parse_json_lines(text):
    """Parse JSONL/NDJSON format."""
    records = []
    for line in text.split('\n'):
        line = line.strip()
        if not line:
            continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            try:
                records.append(smart_json_parse(line))
            except ValueError:
                pass
    return records


def parse_csv_records(csv_text):
    """Parse CSV with auto-delimiter detection (comma, semicolon, tab, pipe)."""
    text = csv_text.strip()
    if not text:
        return []

    lines = [line for line in text.splitlines() if line.strip()]
    if not lines:
        return []

    first_line = lines[0]
    counts = {
        ',': first_line.count(','),
        ';': first_line.count(';'),
        '\t': first_line.count('\t'),
        '|': first_line.count('|'),
    }
    delimiter = max(counts, key=counts.get)
    if counts[delimiter] == 0:
        delimiter = ','

    try:
        csv.field_size_limit(10 * 1024 * 1024)
    except Exception:
        pass

    reader = csv.DictReader(io.StringIO(text), delimiter=delimiter)
    records = []
    for row in reader:
        clean = {}
        for k, v in row.items():
            if k is not None:
                clean_k = str(k).strip()
                if clean_k and clean_k not in UNSAFE_KEYS:
                    clean[clean_k] = v
        if clean:
            records.append(clean)
    return records


# ═══════════════════════════════════════════════════════════════════════
# ENTITY SCANNER & INDICATOR VALIDATORS (RFC-Compliant, Zero False Positives)
# ═══════════════════════════════════════════════════════════════════════

RE_CVE = re.compile(r'\bCVE-\d{4}-\d{4,7}\b', re.I)
RE_CWE = re.compile(r'\bCWE-\d+\b', re.I)
RE_MITRE = re.compile(r'\bT\d{4}(?:\.\d{3})?\b')
RE_CAPEC = re.compile(r'\bCAPEC-\d+\b', re.I)
RE_WIN_EVENT = re.compile(r'\b(?:EventID|Event\s+ID|EventCode)[:=\s]+(\d{3,5})\b', re.I)

# Fast time matcher: matches pure time strings like HH:MM:SS or HH:MM or HH:MM:SS.mmm
RE_TIME_PATTERN = re.compile(r'^\d{1,2}:\d{2}(?::\d{2})?(?:\.\d+)?$')

# Strict IPv4 regex: 4 octets (0-255) not flanked by dots or digits
RE_IPV4 = re.compile(
    r'(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\d.])'
)

# Strict RFC-compliant IPv6 regex: MUST contain either '::' (compressed) or exactly 7 colons separating 8 hex groups
# Under NO circumstances will this match timestamps (2 colons) or MAC addresses (5 colons)
RE_IPV6 = re.compile(
    r'(?<![0-9a-zA-Z:])(?:'
    r'(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}'  # 8 groups, 7 colons (full uncompressed)
    r'|'
    r'(?:[0-9a-fA-F]{1,4}:){1,7}:'               # e.g. 2001:db8::
    r'|'
    r':(?::[0-9a-fA-F]{1,4}){1,7}'               # e.g. ::1
    r'|'
    r'(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}'  # e.g. fe80::1
    r'|'
    r'(?:[0-9a-fA-F]{1,4}:){1,5}(?::[0-9a-fA-F]{1,4}){1,2}'
    r'|'
    r'(?:[0-9a-fA-F]{1,4}:){1,4}(?::[0-9a-fA-F]{1,4}){1,3}'
    r'|'
    r'(?:[0-9a-fA-F]{1,4}:){1,3}(?::[0-9a-fA-F]{1,4}){1,4}'
    r'|'
    r'(?:[0-9a-fA-F]{1,4}:){1,2}(?::[0-9a-fA-F]{1,4}){1,5}'
    r'|'
    r'[0-9a-fA-F]{1,4}:(?:(?::[0-9a-fA-F]{1,4}){1,6})'
    r'|'
    r'::'
    r')(?![:0-9a-zA-Z])'
)

RE_CIDR = re.compile(
    r'(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)/\d{1,2}(?![\d.])'
)

RE_HASH = re.compile(r'\b(?:0x)?(?:[a-fA-F0-9]{128}|[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b')
RE_MAC = re.compile(r'\b(?:[0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}\b')
RE_URL = re.compile(r'(?:https?|ftp|sftp|smb)://[^\s"\'<>\])}]+', re.I)
RE_DOMAIN = re.compile(
    r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|io|gov|edu|mil|info|biz|co|internal|local|corp|example|onion|xyz|cloud|dev|app|security)\b',
    re.I
)
RE_EMAIL = re.compile(r'\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b')


def is_valid_ipv4(candidate):
    """Validate IPv4 address using Python ipaddress library."""
    if not candidate or not isinstance(candidate, str):
        return False
    candidate = candidate.strip()
    if candidate.count('.') != 3:
        return False
    for p in candidate.split('.'):
        if not p.isdigit() or not (0 <= int(p) <= 255):
            return False
        if len(p) > 1 and p.startswith('0'):
            return False
    try:
        ipaddress.IPv4Address(candidate)
        return True
    except (ValueError, TypeError):
        return False


def is_valid_ipv6(candidate):
    """Validate IPv6 address: explicitly rejects timestamps (HH:MM:SS), MACs, and non-IPs."""
    if not candidate or not isinstance(candidate, str):
        return False
    candidate = candidate.strip()
    # Explicitly reject pure time formats like 07:55:22
    if RE_TIME_PATTERN.match(candidate):
        return False
    # If no '::', an uncompressed IPv6 MUST have exactly 7 colons (8 parts)
    colons = candidate.count(':')
    if '::' not in candidate and colons != 7:
        return False
    try:
        ipaddress.IPv6Address(candidate)
        return True
    except (ValueError, TypeError):
        return False


def is_valid_cidr(candidate):
    """Validate CIDR network notation."""
    if not candidate or '/' not in candidate:
        return False
    try:
        parts = candidate.strip().split('/')
        if len(parts) != 2 or not parts[1].isdigit():
            return False
        prefix = int(parts[1])
        ip_part = parts[0]
        if '.' in ip_part:
            if not is_valid_ipv4(ip_part) or not (0 <= prefix <= 32):
                return False
        elif ':' in ip_part:
            if not is_valid_ipv6(ip_part) or not (0 <= prefix <= 128):
                return False
        else:
            return False
        ipaddress.ip_network(candidate.strip(), strict=False)
        return True
    except (ValueError, TypeError):
        return False


# ═══════════════════════════════════════════════════════════════════════
# SEMANTIC TYPE INFERENCE & COLUMN PROFILER
# ═══════════════════════════════════════════════════════════════════════

def infer_value_semantic_type(val):
    """Accurately classifies any individual data value into its semantic type."""
    if val is None:
        return 'null'
    if isinstance(val, bool):
        return 'boolean'
    if isinstance(val, (int, float)):
        return 'numeric'
    s = str(val).strip()
    if not s or s.lower() in ('null', 'none', 'nan', 'n/a', '—', '-'):
        return 'null'

    # Boolean
    if s.lower() in ('true', 'false', 'yes', 'no'):
        return 'boolean'

    # Pure time (HH:MM:SS, HH:MM, HH:MM:SS.mmm)
    if RE_TIME_PATTERN.match(s):
        return 'time'

    # Pure date (YYYY-MM-DD or YYYY/MM/DD or DD/MM/YYYY)
    if re.match(r'^\d{4}[-/]\d{2}[-/]\d{2}$', s) or re.match(r'^\d{1,2}[-/]\d{1,2}[-/]\d{4}$', s):
        return 'date'

    # Full timestamp / ISO 8601
    if re.match(r'^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}', s) or \
       re.match(r'^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}', s):
        return 'datetime'

    # IP & Network Endpoints
    if is_valid_ipv4(s):
        return 'ipv4'
    if is_valid_ipv6(s):
        return 'ipv6'
    if is_valid_cidr(s):
        return 'cidr'

    # Hardware MAC Address
    if RE_MAC.match(s):
        return 'mac'

    # UUID / GUID
    if re.match(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$', s):
        return 'uuid'

    # Numeric (Integer or Floating point / scientific notation)
    if re.match(r'^-?\d+$', s):
        return 'numeric'
    if re.match(r'^-?\d+\.\d+(?:[eE][+-]?\d+)?$', s):
        return 'numeric'

    # Threat Identifiers
    if RE_CVE.match(s) or RE_CWE.match(s) or RE_MITRE.match(s) or RE_CAPEC.match(s):
        return 'threat_id'

    # Cryptographic Hashes (must contain hex chars or length 64+, never pure numbers)
    clean_h = re.sub(r'^0x', '', s, flags=re.I)
    if len(clean_h) in (32, 40, 64, 128) and re.match(r'^[a-fA-F0-9]+$', clean_h):
        if any(c in 'abcdefABCDEF' for c in clean_h) or len(clean_h) >= 64:
            return 'hash'

    # Web URL
    if re.match(r'^(?:https?|ftp|sftp|smb)://[^\s]+$', s, re.I):
        return 'url'

    # Email Address
    if RE_EMAIL.match(s):
        return 'email'

    return 'text'


def profile_column_type(records, col_name, sample_size=150):
    """Profiles a dataset column to infer its dominant semantic type, icon, and alignment."""
    type_counts = {}
    non_null_count = 0
    distinct_values = set()
    sample_val = None

    for r in records[:sample_size]:
        val = r.get(col_name)
        if val is not None:
            s_val = str(val).strip()
            if s_val and s_val.lower() not in ('null', 'none', 'nan', 'n/a', '—', '-'):
                non_null_count += 1
                distinct_values.add(s_val)
                if sample_val is None:
                    sample_val = s_val
                stype = infer_value_semantic_type(val)
                type_counts[stype] = type_counts.get(stype, 0) + 1

    if not type_counts:
        return {
            'type': 'text', 'icon': '🔤', 'label': 'Text', 'anchor': 'w',
            'sample': '—', 'non_null': 0, 'unique_count': 0
        }

    dominant_type = max(type_counts, key=type_counts.get)

    # Contextual override based on column naming heuristics
    lower_col = col_name.lower()
    if dominant_type == 'text':
        if any(t in lower_col for t in ('timestamp', '_time', '@timestamp', 'datetime')):
            dominant_type = 'datetime'
        elif any(t in lower_col for t in ('time', 'hour', 'minute', 'second')):
            dominant_type = 'time'
        elif any(d in lower_col for d in ('date', 'day', 'month', 'year')):
            dominant_type = 'date'
        elif any(ip in lower_col for ip in ('src_ip', 'dest_ip', 'source.ip', 'destination.ip', 'client_ip', 'host_ip')):
            dominant_type = 'ipv4'

    type_meta = {
        'time': {'icon': '🕒', 'label': 'Time', 'anchor': 'center'},
        'date': {'icon': '📅', 'label': 'Date', 'anchor': 'center'},
        'datetime': {'icon': '🕒', 'label': 'Datetime', 'anchor': 'center'},
        'ipv4': {'icon': '🌐', 'label': 'IPv4', 'anchor': 'center'},
        'ipv6': {'icon': '🌐', 'label': 'IPv6', 'anchor': 'center'},
        'cidr': {'icon': '🌐', 'label': 'CIDR', 'anchor': 'center'},
        'mac': {'icon': '💻', 'label': 'MAC', 'anchor': 'center'},
        'numeric': {'icon': '#', 'label': 'Numeric', 'anchor': 'center'},
        'hash': {'icon': '🔑', 'label': 'Hash', 'anchor': 'w'},
        'uuid': {'icon': '🆔', 'label': 'UUID', 'anchor': 'center'},
        'url': {'icon': '🔗', 'label': 'URL', 'anchor': 'w'},
        'email': {'icon': '✉️', 'label': 'Email', 'anchor': 'w'},
        'threat_id': {'icon': '🛡️', 'label': 'Threat ID', 'anchor': 'center'},
        'boolean': {'icon': '⚖️', 'label': 'Boolean', 'anchor': 'center'},
        'text': {'icon': '🔤', 'label': 'Text', 'anchor': 'w'},
    }

    meta = type_meta.get(dominant_type, type_meta['text'])
    return {
        'type': dominant_type,
        'icon': meta['icon'],
        'label': meta['label'],
        'anchor': meta['anchor'],
        'sample': sample_val or '—',
        'non_null': non_null_count,
        'unique_count': len(distinct_values),
    }


def scan_entities(data, entities):
    """Recursively scan data for security entities with strict validation and semantic common sense."""
    if data is None:
        return
    if isinstance(data, (int, float, bool)):
        return
    if isinstance(data, list):
        for item in data:
            scan_entities(item, entities)
    elif isinstance(data, dict):
        for k, v in data.items():
            if k in UNSAFE_KEYS:
                continue
            lower_k = str(k).lower()
            if any(x in lower_k for x in ('event_id', 'eventid', 'eventcode')):
                if isinstance(v, (int, str)):
                    str_v = str(v).strip()
                    if str_v.isdigit() and len(str_v) in (3, 4, 5):
                        entities['cves'].add(f'Event ID: {str_v}')
            # Common sense skip: never scan pure temporal keys for security indicators
            if any(t in lower_k for t in ('timestamp', 'time', 'date', 'datetime', 'hour', 'minute', 'second')):
                continue
            scan_entities(v, entities)
    elif isinstance(data, str):
        val_str = data.strip()
        if not val_str:
            return

        # Common sense check: if value is pure time or pure date, it is NOT an indicator
        if RE_TIME_PATTERN.match(val_str) or re.match(r'^\d{4}[-/]\d{2}[-/]\d{2}$', val_str):
            return

        # Common sense check: if value is a pure number (integer, float, or scientific), it is NOT an indicator
        if re.match(r'^-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?$', val_str):
            return

        for m in RE_CVE.findall(val_str):
            entities['cves'].add(m.upper())
        for m in RE_CWE.findall(val_str):
            entities['cves'].add(m.upper())
        for m in RE_MITRE.findall(val_str):
            entities['cves'].add(m)
        for m in RE_CAPEC.findall(val_str):
            entities['cves'].add(m.upper())
        for m in RE_WIN_EVENT.findall(val_str):
            entities['cves'].add(f'Event ID: {m}')
        for m in RE_IPV4.findall(val_str):
            if is_valid_ipv4(m):
                entities['ips'].add(m)
        for m in RE_IPV6.findall(val_str):
            if is_valid_ipv6(m):
                entities['ips'].add(m)
        for m in RE_CIDR.findall(val_str):
            if is_valid_cidr(m):
                entities['ips'].add(m)
        for m in RE_HASH.findall(val_str):
            clean_h = re.sub(r'^0x', '', m, flags=re.I).lower()
            # If all digits 0-9, it's a number/serial/ID, NEVER an MD5 hash
            if clean_h.isdigit():
                continue
            if len(clean_h) in (32, 40, 64, 128):
                entities['hashes'].add(clean_h)
        for m in RE_MAC.findall(val_str):
            entities['hashes'].add(m.upper().replace('-', ':'))
        for m in RE_URL.findall(val_str):
            entities['urls'].add(m)
        for m in RE_DOMAIN.findall(val_str):
            lc = m.lower()
            # Avoid matching decimal numbers or version numbers like 1.2
            if len(lc) > 4 and not lc[0].isdigit() and not re.match(r'^\d', lc):
                entities['urls'].add(lc)
        for m in RE_EMAIL.findall(val_str):
            entities['urls'].add(m)


# ═══════════════════════════════════════════════════════════════════════
# CORRELATION ENGINE (Exact Matches + Shared Indicator Matching)
# ═══════════════════════════════════════════════════════════════════════

def get_row_tokens(row):
    """Extract high-fidelity security indicators with fast character pre-screening."""
    tokens = {}
    for k, v in row.items():
        if k in UNSAFE_KEYS or k.startswith('_'):
            continue
        if v is None:
            continue
        str_val = str(v).strip()
        if not str_val or len(str_val) < 2:
            continue
        lower_k = k.lower()

        # Skip temporal fields
        if any(x in lower_k for x in ('timestamp', 'time', 'date', 'datetime', 'hour', 'minute', 'second')) or lower_k in ('@timestamp', '_id'):
            continue

        # Fast identity checks
        user_fields = ('user', 'account', 'login', 'author', 'principal', 'actor', 'dstuser', 'srcuser')
        if any(f in lower_k for f in user_fields):
            if len(str_val) >= 3 and str_val.lower() not in ('unknown', 'system', 'null', 'none', 'n/a', 'anonymous'):
                tokens[f'User:{str_val.lower()}'] = f'User: {str_val}'

        host_fields = ('host', 'device', 'node', 'agent', 'endpoint', 'machine', 'server', 'workstation', 'fqdn')
        if any(f in lower_k for f in host_fields):
            if len(str_val) >= 3 and not str_val.isdigit() and str_val.lower() not in ('localhost', 'unknown', 'null', 'none'):
                tokens[f'Host:{str_val.lower()}'] = f'Host: {str_val}'

        # Fast character pre-screen: skips heavy regex on 95% of generic words and numbers
        has_dot = '.' in str_val
        has_colon = ':' in str_val
        has_slash = '/' in str_val or '\\' in str_val
        has_hyphen = '-' in str_val
        has_at = '@' in str_val

        if has_dot:
            for ip in RE_IPV4.findall(str_val):
                if is_valid_ipv4(ip) and ip not in ('127.0.0.1', '0.0.0.0', '255.255.255.255'):
                    tokens[f'IP:{ip}'] = f'IP: {ip}'
            for d in RE_DOMAIN.findall(str_val):
                lc = d.lower()
                if len(lc) > 4:
                    tokens[f'Domain:{lc}'] = f'Domain: {lc}'

        if has_colon:
            for ip in RE_IPV6.findall(str_val):
                if is_valid_ipv6(ip) and ip != '::1':
                    tokens[f'IP:{ip.lower()}'] = f'IP: {ip}'
            for m_match in RE_MAC.findall(str_val):
                tokens[f'MAC:{m_match.upper().replace("-", ":")}'] = f'MAC: {m_match}'

        if has_slash and has_dot:
            for c in RE_CIDR.findall(str_val):
                if is_valid_cidr(c):
                    tokens[f'CIDR:{c}'] = f'CIDR: {c}'
            for u in RE_URL.findall(str_val):
                tokens[f'URL:{u.lower()}'] = f'URL: {u}'

        if has_at and has_dot:
            for e in RE_EMAIL.findall(str_val):
                tokens[f'Email:{e.lower()}'] = f'Email: {e}'

        if has_hyphen:
            val_lc = str_val.lower()
            if 'cve-' in val_lc:
                for c in RE_CVE.findall(str_val):
                    tokens[f'CVE:{c.upper()}'] = f'CVE: {c.upper()}'
            if 'cwe-' in val_lc:
                for c in RE_CWE.findall(str_val):
                    tokens[f'CWE:{c.upper()}'] = f'CWE: {c.upper()}'

        if 't' in str_val or 'T' in str_val:
            for t in RE_MITRE.findall(str_val):
                tokens[f'MITRE:{t}'] = f'MITRE: {t}'

        if len(str_val) in (32, 40, 64, 128) or (len(str_val) in (34, 42, 66, 130) and str_val.startswith(('0x', '0X'))):
            for h in RE_HASH.findall(str_val):
                clean_h = re.sub(r'^0x', '', h, flags=re.I).lower()
                if not clean_h.isdigit():
                    tokens[f'Hash:{clean_h}'] = f'Hash: {clean_h}'

        if has_slash:
            if re.match(r'^[A-Z]:\\[^\s]+', str_val) or re.match(r'^/(?:etc|var|usr|opt|home)/[^\s]+', str_val):
                tokens[f'Path:{str_val.lower()}'] = f'Path: {str_val}'

    return tokens


def record_fingerprint(row):
    """Generates a canonical hashable signature for 100% exact full record duplicate matching."""
    items = []
    for k in sorted(row.keys()):
        if not k.startswith('_') and k not in UNSAFE_KEYS:
            v = row[k]
            if v is not None:
                if isinstance(v, float) and v.is_integer():
                    str_v = str(int(v))
                else:
                    str_v = str(v).strip()
                if str_v and str_v.lower() not in ('null', 'none', 'nan', '—', '-'):
                    items.append((k.strip().lower(), str_v.lower()))
    return tuple(items)


def run_correlation(data_a, data_b):
    """High-speed cross-correlation with single-pass tokenization, unified exact matches, and zero duplication."""
    rows_a = [flatten_object(r) if isinstance(r, dict) else r for r in data_a]
    rows_b = [flatten_object(r) if isinstance(r, dict) else r for r in data_b]

    # Pre-compute fingerprints and tokens in a single pass for both datasets
    fps_a = []
    tokens_a = []
    set_a_tokens = set()
    for r in rows_a:
        fp = record_fingerprint(r)
        toks = get_row_tokens(r)
        fps_a.append(fp)
        tokens_a.append(toks)
        set_a_tokens.update(toks.keys())

    fps_b = []
    tokens_b = []
    set_b_tokens = set()
    fps_b_map = collections.defaultdict(list)
    for idx_b, r in enumerate(rows_b):
        fp = record_fingerprint(r)
        toks = get_row_tokens(r)
        fps_b.append(fp)
        tokens_b.append(toks)
        set_b_tokens.update(toks.keys())
        if len(fp) > 0:
            fps_b_map[fp].append(idx_b)

    matches = []
    unique_a = []
    unique_b = []
    matched_b_exact_indices = set()

    for idx, r in enumerate(rows_a):
        fp = fps_a[idx]
        b_indices = fps_b_map.get(fp) if len(fp) > 0 else None
        if b_indices:
            idx_b = b_indices.pop()
            matched_b_exact_indices.add(idx_b)
            row_copy = dict(r)
            row_copy['_correlation_source'] = 'Both Files'
            row_copy['_match_type'] = 'FOUND SAME'
            row_copy['_matched_details'] = 'Identical record in both File A & File B'
            row_copy['_match_grade'] = 'EXACT'
            matches.append(row_copy)
        else:
            r_tokens = tokens_a[idx]
            matched_indicators = [v for tok, v in r_tokens.items() if tok in set_b_tokens]
            if matched_indicators:
                row_copy = dict(r)
                row_copy['_correlation_source'] = 'File A'
                row_copy['_match_type'] = 'CORRELATED'
                row_copy['_matched_details'] = ', '.join(sorted(set(matched_indicators)))
                row_copy['_match_grade'] = 'INDICATOR'
                matches.append(row_copy)
            else:
                unique_a.append(r)

    for idx, r in enumerate(rows_b):
        if idx in matched_b_exact_indices:
            continue

        r_tokens = tokens_b[idx]
        matched_indicators = [v for tok, v in r_tokens.items() if tok in set_a_tokens]
        if matched_indicators:
            row_copy = dict(r)
            row_copy['_correlation_source'] = 'File B'
            row_copy['_match_type'] = 'CORRELATED'
            row_copy['_matched_details'] = ', '.join(sorted(set(matched_indicators)))
            row_copy['_match_grade'] = 'INDICATOR'
            matches.append(row_copy)
        else:
            unique_b.append(r)

    return matches, unique_a, unique_b


# ═══════════════════════════════════════════════════════════════════════
# COLLECTION DISCOVERY
# ═══════════════════════════════════════════════════════════════════════

def discover_collections(data, source_name='Records'):
    """Discover and register collections from parsed data with pre-indexed search."""
    collections = OrderedDict()
    file_metadata = []
    entities = {'cves': set(), 'ips': set(), 'hashes': set(), 'urls': set()}

    scan_entities(data, entities)

    def register_collection(name, array_data):
        if not array_data or len(array_data) == 0:
            return
        clean_name = name.replace('data.', '', 1)
        clean_name = re.sub(r'([A-Z])', r' \1', clean_name)
        clean_name = clean_name.replace('_', ' ').replace('-', ' ').strip()

        col_set = set()
        normalized = []
        for raw_item in array_data:
            if not isinstance(raw_item, dict):
                rec = {'value': raw_item, '__raw__': raw_item, '_search_cache': str(raw_item).lower()}
                col_set.add('value')
                normalized.append(rec)
            else:
                flattened = flatten_object(raw_item, '', 1, 5)
                if isinstance(flattened, dict):
                    search_parts = []
                    for fk, fv in flattened.items():
                        if not fk.startswith('_sub_'):
                            col_set.add(fk)
                            if fv is not None:
                                search_parts.append(str(fv).lower())
                    flattened['__raw__'] = raw_item
                    flattened['_search_cache'] = ' '.join(search_parts)
                    normalized.append(flattened)
                else:
                    rec = {'value': flattened, '__raw__': raw_item, '_search_cache': str(flattened).lower()}
                    col_set.add('value')
                    normalized.append(rec)

        columns = sorted(col_set, key=lambda c: (
            PRIORITY_COLUMNS.index(c.lower()) if c.lower() in PRIORITY_COLUMNS else 999,
            c
        ))
        col_profiles = {c: profile_column_type(normalized, c) for c in columns}
        collections[clean_name] = {
            'name': clean_name,
            'columns': columns,
            'column_profiles': col_profiles,
            'records': normalized,
        }

    def discover_recursively(obj, current_path=''):
        if not obj or not isinstance(obj, dict):
            if isinstance(obj, list) and len(obj) > 0 and isinstance(obj[0], dict):
                register_collection(current_path or 'Records', obj)
            return

        entries = [(k, v) for k, v in obj.items() if k not in UNSAFE_KEYS]

        if len(entries) >= 2 and current_path:
            obj_vals = [(k, v) for k, v in entries if isinstance(v, dict)]
            if len(obj_vals) >= 2 and len(obj_vals) >= len(entries) * 0.7:
                map_array = []
                for mk, mv in entries:
                    if isinstance(mv, dict):
                        row = {'_id': mk}
                        row.update(mv)
                        map_array.append(row)
                    else:
                        map_array.append({'_id': mk, 'value': mv})
                register_collection(current_path, map_array)
                return

        for key, val in entries:
            next_path = f'{current_path}.{key}' if current_path else key
            if isinstance(val, list):
                if len(val) > 0 and isinstance(val[0], dict):
                    register_collection(next_path, val)
            elif isinstance(val, dict):
                discover_recursively(val, next_path)

    discover_recursively(data)

    if not collections:
        if isinstance(data, list):
            register_collection(source_name, data)
        elif isinstance(data, dict):
            register_collection('Root Document', [data])

    if isinstance(data, dict):
        for k, v in data.items():
            if k in UNSAFE_KEYS:
                continue
            if not isinstance(v, (dict, list)):
                file_metadata.append({'key': k, 'value': v})

    return collections, file_metadata, entities


# ═══════════════════════════════════════════════════════════════════════
# FILE PROCESSING
# ═══════════════════════════════════════════════════════════════════════

def process_file_content(content, filename):
    """Parse file content (JSON/JSONL/CSV/TSV) with common-sense format auto-detection."""
    trimmed = content.strip()
    if trimmed.startswith('\ufeff'):
        trimmed = trimmed[1:].strip()
    lower_fn = filename.lower()

    if lower_fn.endswith(('.csv', '.tsv', '.psv', '.tab', '.txt')) or \
       (not trimmed.startswith('{') and not trimmed.startswith('[') and any(d in trimmed for d in (',', ';', '\t', '|'))):
        try:
            records = parse_csv_records(trimmed)
            if records:
                return records
        except Exception:
            pass

    if lower_fn.endswith(('.jsonl', '.ndjson', '.log')) or \
       (not trimmed.startswith('[') and trimmed.count('\n') > 0 and '{' in trimmed and '}' in trimmed):
        try:
            lines = parse_json_lines(trimmed)
            if lines:
                return lines
        except Exception:
            pass

    try:
        return smart_json_parse(trimmed)
    except (ValueError, json.JSONDecodeError) as e:
        raise ValueError(f'Could not parse as JSON, JSONL, or CSV: {e}')


# ═══════════════════════════════════════════════════════════════════════
# SAMPLE DATA (Strictly Generic - Exactly 4 Examples)
# ═══════════════════════════════════════════════════════════════════════

SAMPLE_DATA = [
    {
        "timestamp": "2026-11-27T08:15:00.000Z",
        "event_id": 4624,
        "status": "SUCCESS",
        "username": "sec_analyst",
        "src_ip": "198.51.100.23",
        "dest_ip": "10.244.0.10",
        "port": 22,
        "hostname": "endpoint-prod-01",
        "description": "SSH session authenticated"
    },
    {
        "timestamp": "2026-11-27T08:20:10.000Z",
        "event_id": 4625,
        "status": "FAILURE",
        "username": "root",
        "src_ip": "198.51.100.24",
        "dest_ip": "10.244.0.11",
        "port": 445,
        "hostname": "endpoint-prod-02",
        "description": "Authentication failure"
    },
    {
        "timestamp": "2026-11-27T08:25:30.000Z",
        "cve_id": "CVE-2024-3094",
        "status": "AUDITED",
        "package": "xz-utils-liblzma",
        "src_ip": "10.0.0.12",
        "domain": "internal-repo.corp",
        "port": 53,
        "hostname": "endpoint-prod-03",
        "description": "Package version verified"
    },
    {
        "timestamp": "2026-11-27T08:30:45.000Z",
        "process_id": 4836,
        "status": "COMPLETED",
        "process_name": "whoami.exe",
        "user": "administrator",
        "src_ip": "10.0.4.15",
        "port": 8080,
        "hostname": "endpoint-prod-04",
        "description": "System audit probe completed"
    }
]


# ═══════════════════════════════════════════════════════════════════════
# GUI APPLICATION
# ═══════════════════════════════════════════════════════════════════════

class SecJSONApp:
    def __init__(self, root):
        self.root = root
        self.root.title('SecJSON - Passive Extraction Engine')
        self.root.geometry('1380x880')
        self.root.minsize(1020, 660)

        # Apply brand logo / icon
        self.full_logo, self.icon_image, self.header_logo_img = load_app_logo()
        if self.icon_image:
            try:
                self.root.iconphoto(True, self.icon_image)
            except Exception:
                pass

        # State
        self.collections = OrderedDict()
        self.active_collection_key = None
        self.file_metadata = []
        self.entities = {'cves': set(), 'ips': set(), 'hashes': set(), 'urls': set()}
        self.current_page = 1
        self.top_page_jump_var = tk.StringVar(value='1')
        self.bottom_page_jump_var = tk.StringVar(value='1')
        self.filter_query = ''
        self.sort_column = None
        self.sort_direction = 'asc'
        self.comp_data_a = None
        self.comp_data_b = None
        self.comp_results = None
        self.active_comp_tab = 'matches'
        self.current_source_label = None
        self.is_sample_active = False
        self._current_table_cols = None
        self._search_timer = None
        self.current_filtered_records = []
        self.comp_current_page = 1
        self.comp_search_var = tk.StringVar()
        self.comp_top_page_jump_var = tk.StringVar(value='1')
        self.comp_bottom_page_jump_var = tk.StringVar(value='1')
        self.comp_filtered_records = []

        # Colors
        self.bg = '#f8fafc'
        self.card_bg = '#ffffff'
        self.border_color = '#e2e8f0'
        self.text_primary = '#0f172a'
        self.text_secondary = '#64748b'
        self.accent = '#0f172a'

        self.root.configure(bg=self.bg)

        # Style
        self.style = ttk.Style()
        self.style.theme_use('clam')
        self.style.configure('.', background=self.bg, foreground=self.text_primary)
        self.style.configure('TFrame', background=self.bg)
        self.style.configure('Card.TFrame', background=self.card_bg)
        self.style.configure('TLabel', background=self.bg, foreground=self.text_primary)
        self.style.configure('Card.TLabel', background=self.card_bg)
        self.style.configure('Title.TLabel', font=('Segoe UI', 12, 'bold'), background=self.card_bg)
        self.style.configure('Metric.TLabel', font=('Segoe UI', 16, 'bold'), background=self.card_bg)
        self.style.configure('MetricLabel.TLabel', font=('Segoe UI', 8), foreground=self.text_secondary, background=self.card_bg)
        self.style.configure('TButton', font=('Segoe UI', 9))
        self.style.configure('Active.TButton', background=self.accent, foreground='white')
        
        # Roomy row height (28px) with clean borders
        self.style.configure('Treeview', font=('Segoe UI', 9), rowheight=28, background=self.card_bg,
                             fieldbackground=self.card_bg, borderwidth=1, relief='solid')
        self.style.configure('Treeview.Heading', font=('Segoe UI', 9, 'bold'), padding=(8, 6))
        self.style.configure('TNotebook', background=self.bg)
        self.style.configure('TNotebook.Tab', font=('Segoe UI', 9), padding=[12, 5])

        # Ensure tag_configure background/foreground colors render on Windows Treeviews
        # The clam theme on Windows overrides tag colours with the selection/state map.
        # Clearing those state entries lets tag colours show through unconditionally.
        def fixed_map(style_name, option):
            return [elm for elm in self.style.map(style_name, query_opt=option)
                    if elm[:2] != ('!disabled', '!selected')]
        self.style.map('Treeview',
                       foreground=fixed_map('Treeview', 'foreground'),
                       background=fixed_map('Treeview', 'background'))
        # CompTree.Treeview inherits from Treeview; apply the same fix so highlights work
        self.style.map('CompTree.Treeview',
                       foreground=fixed_map('Treeview', 'foreground'),
                       background=fixed_map('Treeview', 'background'))

        self._build_ui()

    def _bind_smooth_scroll(self, widget, horizontal=True):
        """Hardware-accelerated vertical and horizontal mousewheel scrolling with precision-touchpad accumulator."""
        state = {'v': 0, 'h': 0}

        def _on_vwheel(event):
            if hasattr(event, 'delta') and event.delta != 0:
                state['v'] += event.delta
                threshold = 40
                if abs(state['v']) >= threshold:
                    units = int(-state['v'] / threshold)
                    state['v'] += units * threshold
                    try:
                        widget.yview_scroll(units, 'units')
                    except Exception:
                        pass
                return 'break'

        def _on_hwheel(event):
            if not horizontal:
                return
            if hasattr(event, 'delta') and event.delta != 0:
                state['h'] += event.delta
                threshold = 40
                if abs(state['h']) >= threshold:
                    units = int(-state['h'] / threshold)
                    state['h'] += units * threshold
                    try:
                        widget.xview_scroll(units, 'units')
                    except Exception:
                        pass
                return 'break'

        widget.bind('<MouseWheel>', _on_vwheel, add='+')
        if horizontal:
            widget.bind('<Shift-MouseWheel>', _on_hwheel, add='+')

        # Linux X11 systems
        for btn_seq in ('<Button-4>', '<Button-5>'):
            try:
                widget.bind(btn_seq, lambda e, s=(-2 if '4' in btn_seq else 2): widget.yview_scroll(s, 'units'), add='+')
            except tk.TclError:
                pass
        if horizontal:
            for btn_seq in ('<Shift-Button-4>', '<Shift-Button-5>', '<Button-6>', '<Button-7>'):
                try:
                    widget.bind(btn_seq, lambda e, s=(-3 if any(k in btn_seq for k in ('4', '6')) else 3): widget.xview_scroll(s, 'units'), add='+')
                except tk.TclError:
                    pass

    def _bind_canvas_scroll(self, canvas, inner_widget=None):
        """Recursively binds mousewheel to canvas and all its children for seamless touchpad scrolling."""
        state = {'v': 0}

        def _on_vwheel(event):
            if hasattr(event, 'delta') and event.delta != 0:
                state['v'] += event.delta
                threshold = 40
                if abs(state['v']) >= threshold:
                    units = int(-state['v'] / threshold)
                    state['v'] += units * threshold
                    try:
                        canvas.yview_scroll(units, 'units')
                    except Exception:
                        pass
                return 'break'

        def _apply_bind(w):
            try:
                w.bind('<MouseWheel>', _on_vwheel, add='+')
                for btn_seq in ('<Button-4>', '<Button-5>'):
                    try:
                        w.bind(btn_seq, lambda e, s=(-2 if '4' in btn_seq else 2): canvas.yview_scroll(s, 'units'), add='+')
                    except tk.TclError:
                        pass
                for child in w.winfo_children():
                    _apply_bind(child)
            except Exception:
                pass

        _apply_bind(canvas)
        if inner_widget:
            _apply_bind(inner_widget)

    def _build_ui(self):
        # 1. Header Toolbar
        header = tk.Frame(self.root, bg=self.card_bg, height=52, bd=0, highlightthickness=0)
        header.pack(fill='x', side='top')
        header.pack_propagate(False)

        brand_frame = tk.Frame(header, bg=self.card_bg)
        brand_frame.pack(side='left', padx=16)

        if hasattr(self, 'header_logo_img') and self.header_logo_img:
            tk.Label(brand_frame, image=self.header_logo_img, bg=self.card_bg).pack(side='left', padx=(0, 8))

        tk.Label(brand_frame, text='SecJSON', font=('Segoe UI', 14, 'bold'),
                 bg=self.card_bg, fg=self.text_primary).pack(side='left')

        # Status badge for active file / sample
        self.file_status_frame = tk.Frame(header, bg=self.card_bg)
        self.file_status_frame.pack(side='left', padx=12)

        self.file_status_label = tk.Label(self.file_status_frame, text='', font=('Segoe UI', 9),
                                          bg=self.card_bg, fg=self.text_secondary)
        self.file_status_label.pack(side='left', padx=(0, 6))

        self.btn_unload = tk.Button(self.file_status_frame, text='✕ Clear File', font=('Segoe UI', 8),
                                    bg='#fee2e2', fg='#991b1b', bd=0, padx=8, pady=2, cursor='hand2',
                                    command=self._clear_loaded_data)

        # Toolbar action buttons
        btn_frame = tk.Frame(header, bg=self.card_bg)
        btn_frame.pack(side='right', padx=12)

        self.btn_open = ttk.Button(btn_frame, text='Open File (JSON / JSONL / CSV)', command=self._open_file)
        self.btn_open.pack(side='left', padx=3)

        self.btn_compare = ttk.Button(btn_frame, text='Compare 2 Files', command=self._show_compare_tab)
        self.btn_compare.pack(side='left', padx=3)

        self.btn_paste = ttk.Button(btn_frame, text='Paste Text', command=self._paste_text)
        self.btn_paste.pack(side='left', padx=3)

        self.btn_sample = ttk.Button(btn_frame, text='Load Sample File', command=self._load_sample)
        self.btn_sample.pack(side='left', padx=3)

        sep = tk.Frame(self.root, bg=self.border_color, height=1)
        sep.pack(fill='x')

        # 2. Main Container
        self.main_frame = tk.Frame(self.root, bg=self.bg)
        self.main_frame.pack(fill='both', expand=True, padx=0, pady=0)

        # Top Summary Metrics Grid
        metrics_frame = tk.Frame(self.main_frame, bg=self.bg)
        metrics_frame.pack(fill='x', padx=14, pady=(10, 6))

        self.metric_labels = {}
        metric_defs = [
            ('collections', 'Detected Collections', '0'),
            ('records', 'Total Extracted Records', '0'),
            ('cves', 'Identified CVEs & Threat IDs', '0'),
            ('iocs', 'Extracted Network & Hash Indicators', '0'),
        ]
        for col_idx, (key, label, default) in enumerate(metric_defs):
            card = tk.Frame(metrics_frame, bg=self.card_bg, bd=1, relief='solid',
                            highlightbackground=self.border_color, highlightthickness=1)
            card.grid(row=0, column=col_idx, sticky='nsew', padx=4, pady=2)
            metrics_frame.columnconfigure(col_idx, weight=1)

            tk.Label(card, text=label, font=('Segoe UI', 8, 'bold'), fg=self.text_secondary,
                     bg=self.card_bg, anchor='w').pack(fill='x', padx=12, pady=(8, 0))
            lbl = tk.Label(card, text=default, font=('Segoe UI', 16, 'bold'),
                           fg=self.text_primary, bg=self.card_bg, anchor='w')
            lbl.pack(fill='x', padx=12, pady=(0, 8))
            self.metric_labels[key] = lbl

        # 3. Main Workspace Notebook
        self.notebook = ttk.Notebook(self.main_frame)
        self.notebook.pack(fill='both', expand=True, padx=14, pady=(4, 10))

        # Tab 1: Collections & Records (Full Height Table)
        self.tab_collections = tk.Frame(self.notebook, bg=self.bg)
        self.notebook.add(self.tab_collections, text='Collections & Records')
        self._build_collections_tab()

        # Tab 2: Entities (2x2 Balanced Grid - No Empty Space)
        self.tab_entities = tk.Frame(self.notebook, bg=self.bg)
        self.notebook.add(self.tab_entities, text='Entities (CVEs / IPs / Hashes / URLs)')
        self._build_entities_tab()

        # Tab 3: Dataset Schema & Metadata
        self.tab_metadata = tk.Frame(self.notebook, bg=self.bg)
        self.notebook.add(self.tab_metadata, text='Dataset Schema & Metadata')
        self._build_metadata_tab()

        # Tab 4: Compare 2 Files
        self.tab_compare = tk.Frame(self.notebook, bg=self.bg)
        self.notebook.add(self.tab_compare, text='Cross-Host Correlation')
        self._build_compare_tab()

        # Initial Empty Workspace State
        self._render_empty_state()

    def _build_collections_tab(self):
        # 1. Top Bar: Collections pills + search + hint
        pills_frame = tk.Frame(self.tab_collections, bg=self.bg)
        pills_frame.pack(fill='x', padx=4, pady=(6, 4))

        self.collection_count_label = tk.Label(pills_frame, text='No dataset active', font=('Segoe UI', 8),
                                                fg=self.text_secondary, bg=self.bg)
        self.collection_count_label.pack(side='left', padx=4)

        self.pills_container = tk.Frame(pills_frame, bg=self.bg)
        self.pills_container.pack(side='left', fill='x', padx=4)

        # Search bar
        self.search_var = tk.StringVar()
        self.search_var.trace_add('write', lambda *a: self._on_search_input())
        search_entry = ttk.Entry(pills_frame, textvariable=self.search_var, width=22)
        search_entry.pack(side='right', padx=(2, 6))
        tk.Label(pills_frame, text='Search:', font=('Segoe UI', 8, 'bold'),
                 fg=self.text_secondary, bg=self.bg).pack(side='right', padx=(4, 2))

        # Direct Page Jump at Top with Prev / Next navigation
        top_jump_f = tk.Frame(pills_frame, bg=self.bg)
        top_jump_f.pack(side='right', padx=6)

        self.top_btn_prev = ttk.Button(top_jump_f, text='◀ Prev', command=self._prev_page)
        self.top_btn_prev.pack(side='left', padx=2)

        tk.Label(top_jump_f, text='Page:', font=('Segoe UI', 8, 'bold'), fg=self.text_secondary, bg=self.bg).pack(side='left', padx=(6, 2))
        top_entry = ttk.Entry(top_jump_f, textvariable=self.top_page_jump_var, width=5, justify='center')
        top_entry.pack(side='left', padx=2)
        top_entry.bind('<Return>', lambda e: self._jump_to_page(self.top_page_jump_var.get()))

        self.top_total_pages_lbl = tk.Label(top_jump_f, text='/ 1', font=('Segoe UI', 8), fg=self.text_secondary, bg=self.bg)
        self.top_total_pages_lbl.pack(side='left', padx=2)

        ttk.Button(top_jump_f, text='Go', width=3, command=lambda: self._jump_to_page(self.top_page_jump_var.get())).pack(side='left', padx=2)

        self.top_btn_next = ttk.Button(top_jump_f, text='Next ▶', command=self._next_page)
        self.top_btn_next.pack(side='left', padx=(4, 2))

        # 2. Bottom pagination & instruction toolbar (Pinned to bottom)
        pag_frame = tk.Frame(self.tab_collections, bg=self.bg)
        pag_frame.pack(side='bottom', fill='x', padx=4, pady=(4, 2))

        self.pag_info = tk.Label(pag_frame, text='0 records', font=('Segoe UI', 8),
                                  fg=self.text_secondary, bg=self.bg)
        self.pag_info.pack(side='left', padx=4)

        self.hint_label = tk.Label(pag_frame, text='💡 Double-click any row to view complete unclipped record details',
                                   font=('Segoe UI', 8, 'italic'), fg=self.text_secondary, bg=self.bg)
        self.hint_label.pack(side='left', padx=16)

        bot_jump_f = tk.Frame(pag_frame, bg=self.bg)
        bot_jump_f.pack(side='right', padx=2)

        self.btn_prev = ttk.Button(bot_jump_f, text='◀ Prev', command=self._prev_page)
        self.btn_prev.pack(side='left', padx=2)

        tk.Label(bot_jump_f, text='Page:', font=('Segoe UI', 8, 'bold'), fg=self.text_secondary, bg=self.bg).pack(side='left', padx=(6, 2))
        bottom_entry = ttk.Entry(bot_jump_f, textvariable=self.bottom_page_jump_var, width=5, justify='center')
        bottom_entry.pack(side='left', padx=2)
        bottom_entry.bind('<Return>', lambda e: self._jump_to_page(self.bottom_page_jump_var.get()))

        self.bottom_total_pages_lbl = tk.Label(bot_jump_f, text='/ 1', font=('Segoe UI', 8), fg=self.text_secondary, bg=self.bg)
        self.bottom_total_pages_lbl.pack(side='left', padx=2)

        ttk.Button(bot_jump_f, text='Go', width=3, command=lambda: self._jump_to_page(self.bottom_page_jump_var.get())).pack(side='left', padx=2)

        self.btn_next = ttk.Button(bot_jump_f, text='Next ▶', command=self._next_page)
        self.btn_next.pack(side='left', padx=(4, 2))

        # 3. Full-Height Table Container (Fills the remaining area cleanly)
        self.table_frame = tk.Frame(self.tab_collections, bg=self.card_bg)
        self.table_frame.pack(side='top', fill='both', expand=True, padx=4, pady=2)

        self.tree = ttk.Treeview(self.table_frame, show='headings', selectmode='browse')
        vsb = ttk.Scrollbar(self.table_frame, orient='vertical', command=self.tree.yview)
        hsb = ttk.Scrollbar(self.table_frame, orient='horizontal', command=self.tree.xview)

        self.tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)

        self.tree.grid(row=0, column=0, sticky='nsew')
        vsb.grid(row=0, column=1, sticky='ns')
        hsb.grid(row=1, column=0, sticky='ew')
        self.table_frame.rowconfigure(0, weight=1)
        self.table_frame.columnconfigure(0, weight=1)

        # Alternating row colors for distinct rows with clear visual contrast
        self.tree.tag_configure('row_odd', background='#ffffff')
        self.tree.tag_configure('row_even', background='#f1f5f9')

        self._bind_smooth_scroll(self.tree, horizontal=True)
        self.tree.bind('<Double-1>', self._on_row_double_click)
        self.tree.bind('<Return>', self._on_row_double_click)

    def _build_entities_tab(self):
        """Build 2x2 balanced grid occupying 100% of the screen (Zero wasted white space)."""
        self.tab_entities.rowconfigure(0, weight=1)
        self.tab_entities.rowconfigure(1, weight=1)
        self.tab_entities.columnconfigure(0, weight=1)
        self.tab_entities.columnconfigure(1, weight=1)

        self.entity_widgets = {}
        cards_config = [
            ('cves', 'THREAT IDENTIFIERS (CVE, CWE, MITRE ATT&CK, CAPEC)', 0, 0),
            ('ips', 'NETWORK ENDPOINTS (IPv4, IPv6, CIDR)', 0, 1),
            ('hashes', 'CRYPTOGRAPHIC HASHES & MAC ADDRESSES', 1, 0),
            ('urls', 'WEB ENDPOINTS, DOMAINS & ACCOUNTS', 1, 1),
        ]

        for key, title, r, c in cards_config:
            card = tk.Frame(self.tab_entities, bg=self.card_bg, bd=1, relief='solid',
                            highlightbackground=self.border_color, highlightthickness=1)
            card.grid(row=r, column=c, sticky='nsew', padx=6, pady=6)

            cheader = tk.Frame(card, bg='#f8fafc', height=34)
            cheader.pack(fill='x', side='top')
            cheader.pack_propagate(False)

            tk.Label(cheader, text=title, font=('Segoe UI', 8, 'bold'),
                     bg='#f8fafc', fg=self.text_primary).pack(side='left', padx=10)

            count_badge = tk.Label(cheader, text='(0)', font=('Segoe UI', 8, 'bold'),
                                   bg='#f8fafc', fg='#0284c7')
            count_badge.pack(side='left', padx=2)

            btn_copy = ttk.Button(cheader, text='Copy All', command=lambda k=key: self._copy_entity_category(k))
            btn_copy.pack(side='right', padx=6)

            body_frame = tk.Frame(card, bg=self.card_bg)
            body_frame.pack(fill='both', expand=True, padx=4, pady=4)

            txt = tk.Text(body_frame, wrap='word', font=('Consolas', 9), bg=self.card_bg,
                          fg=self.text_primary, bd=0, padx=8, pady=6)
            vsb = ttk.Scrollbar(body_frame, command=txt.yview)
            txt.configure(yscrollcommand=vsb.set)
            vsb.pack(side='right', fill='y')
            txt.pack(side='left', fill='both', expand=True)

            self._bind_smooth_scroll(txt, horizontal=False)

            txt.tag_configure('item', font=('Consolas', 9), foreground=self.text_primary)
            txt.tag_configure('empty', font=('Segoe UI', 9, 'italic'), foreground=self.text_secondary)
            txt.insert('end', 'No indicators detected in this category', 'empty')
            txt.config(state='disabled')

            self.entity_widgets[key] = {
                'badge': count_badge,
                'text': txt
            }

    def _build_metadata_tab(self):
        canvas = tk.Canvas(self.tab_metadata, bg=self.bg, highlightthickness=0)
        self.metadata_canvas = canvas
        scrollbar = ttk.Scrollbar(self.tab_metadata, orient='vertical', command=canvas.yview)
        self.metadata_inner = tk.Frame(canvas, bg=self.bg)

        self.metadata_inner.bind('<Configure>', lambda e: canvas.configure(scrollregion=canvas.bbox('all')))
        self.meta_win_id = canvas.create_window((0, 0), window=self.metadata_inner, anchor='nw')
        canvas.configure(yscrollcommand=scrollbar.set)
        canvas.bind('<Configure>', lambda e: canvas.itemconfig(self.meta_win_id, width=e.width))

        self._bind_canvas_scroll(canvas, self.metadata_inner)

        canvas.pack(side='left', fill='both', expand=True)
        scrollbar.pack(side='right', fill='y')

    def _build_compare_tab(self):
        input_frame = tk.Frame(self.tab_compare, bg=self.card_bg, bd=1, relief='solid',
                               highlightbackground=self.border_color, highlightthickness=1)
        input_frame.pack(fill='x', padx=4, pady=4)

        tk.Label(input_frame, text='LOG CORRELATION & MATCHING ENGINE', font=('Segoe UI', 9, 'bold'),
                 bg=self.card_bg, fg=self.text_primary).pack(anchor='w', padx=12, pady=(8, 0))
        tk.Label(input_frame, text='Cross-reference two datasets. Identical records and shared security indicators are highlighted automatically.',
                 font=('Segoe UI', 8), bg=self.card_bg, fg=self.text_secondary).pack(anchor='w', padx=12, pady=(0, 8))

        files_row = tk.Frame(input_frame, bg=self.card_bg)
        files_row.pack(fill='x', padx=12, pady=4)

        fa_frame = tk.Frame(files_row, bg='#f8fafc', bd=1, relief='solid',
                            highlightbackground=self.border_color, highlightthickness=1)
        fa_frame.pack(side='left', fill='x', expand=True, padx=(0, 4))

        tk.Label(fa_frame, text='FILE A', font=('Segoe UI', 8, 'bold'),
                 bg='#f8fafc', fg=self.text_primary).pack(anchor='w', padx=8, pady=(6, 0))
        self.file_a_label = tk.Label(fa_frame, text='No file selected', font=('Segoe UI', 8),
                                      bg='#f8fafc', fg=self.text_secondary)
        self.file_a_label.pack(anchor='w', padx=8, pady=(0, 2))
        ttk.Button(fa_frame, text='Choose File A', command=lambda: self._choose_comp_file('a')).pack(anchor='w', padx=8, pady=(0, 8))

        fb_frame = tk.Frame(files_row, bg='#f8fafc', bd=1, relief='solid',
                            highlightbackground=self.border_color, highlightthickness=1)
        fb_frame.pack(side='left', fill='x', expand=True, padx=(4, 0))

        tk.Label(fb_frame, text='FILE B', font=('Segoe UI', 8, 'bold'),
                 bg='#f8fafc', fg=self.text_primary).pack(anchor='w', padx=8, pady=(6, 0))
        self.file_b_label = tk.Label(fb_frame, text='No file selected', font=('Segoe UI', 8),
                                      bg='#f8fafc', fg=self.text_secondary)
        self.file_b_label.pack(anchor='w', padx=8, pady=(0, 2))
        ttk.Button(fb_frame, text='Choose File B', command=lambda: self._choose_comp_file('b')).pack(anchor='w', padx=8, pady=(0, 8))

        action_frame = tk.Frame(input_frame, bg=self.card_bg)
        action_frame.pack(fill='x', padx=12, pady=(4, 8))

        # Clean legend for correlation matches
        legend_frame = tk.Frame(action_frame, bg=self.card_bg)
        legend_frame.pack(side='left')

        tk.Label(legend_frame, text='Match Types: ', font=('Segoe UI', 8, 'bold'), bg=self.card_bg, fg=self.text_secondary).pack(side='left')
        tk.Label(legend_frame, text=' [FOUND SAME] Identical Record ', font=('Segoe UI', 8, 'bold'), bg='#dcfce7', fg='#14532d', bd=1, relief='solid').pack(side='left', padx=4)
        tk.Label(legend_frame, text=' [CORRELATED] Shared Indicators ', font=('Segoe UI', 8, 'bold'), bg='#dbeafe', fg='#1e3a5f', bd=1, relief='solid').pack(side='left', padx=4)

        self.btn_clear_comp = tk.Button(action_frame, text='✕ Clear Comparison', font=('Segoe UI', 8, 'bold'),
                                        bg='#fee2e2', fg='#991b1b', activebackground='#fecaca', activeforeground='#7f1d1d',
                                        bd=0, padx=10, pady=3, cursor='hand2', command=self._clear_comparison)

        ttk.Button(action_frame, text='Run Correlation Analysis', command=self._run_correlation).pack(side='right')

        self.comp_results_frame = tk.Frame(self.tab_compare, bg=self.bg)

    def _render_empty_state(self):
        """Displays clear guidance in the table when no file is active."""
        if hasattr(self, 'schema_banner'):
            self.schema_banner.pack_forget()
        if not hasattr(self, 'tree'):
            return
        self.tree.delete(*self.tree.get_children())
        self.tree['columns'] = ['message']
        self.tree.column('message', width=800, anchor='center')
        self.tree.heading('message', text='Status')
        self.tree.insert('', 'end', values=('   No dataset active. Open a file (JSON, JSONL, CSV) or use "Load Sample File" to get started.   ',))
        if hasattr(self, 'pag_info'):
            self.pag_info.config(text='0 records')
        if hasattr(self, 'page_label'):
            self.page_label.config(text='1 / 1')
        if hasattr(self, 'top_page_label'):
            self.top_page_label.config(text='1 / 1')
        if hasattr(self, 'top_page_jump_var'):
            self.top_page_jump_var.set('1')
        if hasattr(self, 'bottom_page_jump_var'):
            self.bottom_page_jump_var.set('1')
        if hasattr(self, 'top_total_pages_lbl'):
            self.top_total_pages_lbl.config(text='/ 1')
        if hasattr(self, 'bottom_total_pages_lbl'):
            self.bottom_total_pages_lbl.config(text='/ 1')

    def _update_metrics(self):
        self.metric_labels['collections'].config(text=str(len(self.collections)))
        total = sum(len(c['records']) for c in self.collections.values())
        self.metric_labels['records'].config(text=f'{total:,}')
        self.metric_labels['cves'].config(text=str(len(self.entities['cves'])))
        ioc_count = len(self.entities['ips']) + len(self.entities['hashes']) + len(self.entities['urls'])
        self.metric_labels['iocs'].config(text=str(ioc_count))

    def _render_collection_pills(self):
        for w in self.pills_container.winfo_children():
            w.destroy()

        keys = list(self.collections.keys())
        self.collection_count_label.config(
            text=f"{len(keys)} collection{'s' if len(keys) != 1 else ''}:"
        )

        for key in keys:
            col = self.collections[key]
            is_active = (key == self.active_collection_key)
            btn = tk.Button(
                self.pills_container,
                text=f'{col["name"]} ({len(col["records"])})',
                font=('Segoe UI', 8, 'bold' if is_active else 'normal'),
                bg=self.accent if is_active else '#f1f5f9',
                fg='white' if is_active else self.text_primary,
                bd=0, padx=10, pady=3, cursor='hand2',
                activebackground='#1e293b' if is_active else '#e2e8f0',
                command=lambda k=key: self._switch_collection(k)
            )
            btn.pack(side='left', padx=2)

    def _switch_collection(self, key):
        self.active_collection_key = key
        self.current_page = 1
        self.filter_query = ''
        self.search_var.set('')
        self.sort_column = None
        self._current_table_cols = None
        self._render_collection_pills()
        self._render_table()

    def _render_table(self):
        if not self.active_collection_key or self.active_collection_key not in self.collections:
            self._render_empty_state()
            return

        col = self.collections[self.active_collection_key]
        display_cols = [c for c in col['columns'] if not c.startswith('_sub_') and c != '__raw__' and c != '_search_cache']
        profiles = col.get('column_profiles', {})

        # Hide schema banner to maximize viewable data rows
        if hasattr(self, 'schema_banner'):
            self.schema_banner.pack_forget()

        # Update columns only when collection schema changes
        if self._current_table_cols != display_cols:
            self._current_table_cols = list(display_cols)
            self.tree['columns'] = ['#'] + display_cols
            self.tree.column('#', width=55, minwidth=45, stretch=False, anchor='center')
            self.tree.heading('#', text='#')

            for c in display_cols:
                sample_lens = [len(str(r.get(c, ''))) for r in col['records'][:100] if r.get(c) is not None]
                max_len = max([len(c)] + sample_lens) if sample_lens else len(c)
                calc_width = min(850, max(130, max_len * 9 + 40))

                c_prof = profiles.get(c, {})
                c_anchor = c_prof.get('anchor', 'center' if c.lower() in ANCHOR_CENTER_FIELDS else 'w')
                self.tree.column(c, width=calc_width, minwidth=70, stretch=False, anchor=c_anchor)

                arrow = ''
                if self.sort_column == c:
                    arrow = ' ↑' if self.sort_direction == 'asc' else ' ↓'
                heading_title = c
                self.tree.heading(c, text=f"  {heading_title}{arrow}  ", command=lambda col_name=c: self._sort_by(col_name))
        else:
            for c in display_cols:
                arrow = ''
                if self.sort_column == c:
                    arrow = ' ↑' if self.sort_direction == 'asc' else ' ↓'
                heading_title = c
                self.tree.heading(c, text=f"  {heading_title}{arrow}  ")

        self.tree.delete(*self.tree.get_children())

        # Fast search using pre-indexed _search_cache
        records = col['records']
        if self.filter_query:
            q = self.filter_query.lower()
            records = [r for r in records if q in r.get('_search_cache', '')]

        # Sort
        if self.sort_column and self.sort_column in display_cols:
            def sort_key(r):
                v = r.get(self.sort_column)
                if v is None:
                    return (1, '')
                try:
                    return (0, float(v))
                except (ValueError, TypeError):
                    return (0, str(v).lower())
            records = sorted(records, key=sort_key, reverse=(self.sort_direction == 'desc'))

        # Store the EXACT active sorted/filtered records for 100% accurate row selection
        self.current_filtered_records = list(records)

        # Pagination
        total = len(records)
        total_pages = max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE)
        if self.current_page > total_pages:
            self.current_page = total_pages
        if self.current_page < 1:
            self.current_page = 1

        start = (self.current_page - 1) * PAGE_SIZE
        page_records = records[start:start + PAGE_SIZE]

        self.pag_info.config(
            text=f'Showing {start + 1 if total > 0 else 0}-{min(start + PAGE_SIZE, total)} of {total:,} records'
        )
        if hasattr(self, 'page_label'):
            self.page_label.config(text=f'{self.current_page} / {total_pages}')
        if hasattr(self, 'top_page_label'):
            self.top_page_label.config(text=f'{self.current_page} / {total_pages}')
        if hasattr(self, 'btn_prev'):
            self.btn_prev.config(state='normal' if self.current_page > 1 else 'disabled')
        if hasattr(self, 'top_btn_prev'):
            self.top_btn_prev.config(state='normal' if self.current_page > 1 else 'disabled')
        if hasattr(self, 'btn_next'):
            self.btn_next.config(state='normal' if self.current_page < total_pages else 'disabled')
        if hasattr(self, 'top_btn_next'):
            self.top_btn_next.config(state='normal' if self.current_page < total_pages else 'disabled')
        if hasattr(self, 'top_page_jump_var'):
            self.top_page_jump_var.set(str(self.current_page))
        if hasattr(self, 'bottom_page_jump_var'):
            self.bottom_page_jump_var.set(str(self.current_page))
        if hasattr(self, 'top_total_pages_lbl'):
            self.top_total_pages_lbl.config(text=f'/ {total_pages}')
        if hasattr(self, 'bottom_total_pages_lbl'):
            self.bottom_total_pages_lbl.config(text=f'/ {total_pages}')

        # Insert page rows with 0.5cm (5-space) margin padding and alternating colors
        pad = "     "
        for idx, row in enumerate(page_records):
            values = [f"{start + idx + 1}"]
            for c in display_cols:
                v = row.get(c)
                if v is None:
                    values.append(f"{pad}—{pad}")
                elif isinstance(v, str) and v.startswith('[') and v.endswith(' items]'):
                    values.append(f"{pad}{v}{pad}")
                else:
                    s = str(v)
                    truncated_val = s[:320] if len(s) > 320 else s
                    values.append(f"{pad}{truncated_val}{pad}")

            tag_row = 'row_even' if idx % 2 == 0 else 'row_odd'
            # Tag 0 stores exact index in self.current_filtered_records
            self.tree.insert('', 'end', values=values, tags=(str(start + idx), tag_row))

    def _sort_by(self, col_name):
        if self.sort_column == col_name:
            self.sort_direction = 'desc' if self.sort_direction == 'asc' else 'asc'
        else:
            self.sort_column = col_name
            self.sort_direction = 'asc'
        self._render_table()

    def _on_search_input(self):
        if self._search_timer:
            self.root.after_cancel(self._search_timer)
        self._search_timer = self.root.after(180, self._apply_search)

    def _apply_search(self):
        self.filter_query = self.search_var.get().strip()
        self.current_page = 1
        self._render_table()

    def _jump_to_page(self, page_input=None):
        records = self.current_filtered_records
        total = len(records)
        total_pages = max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE)
        if page_input is None or str(page_input).strip() == '':
            page_input = self.top_page_jump_var.get().strip() if hasattr(self, 'top_page_jump_var') else '1'
        try:
            target = int(str(page_input).strip())
        except (ValueError, TypeError):
            self._toast(f'Enter valid page number (1-{total_pages})')
            return
        target = max(1, min(target, total_pages))
        self.current_page = target
        self._render_table()

    def _prev_page(self):
        if self.current_page > 1:
            self.current_page -= 1
            self._render_table()

    def _next_page(self):
        records = self.current_filtered_records
        total = len(records)
        total_pages = max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE)
        if self.current_page < total_pages:
            self.current_page += 1
            self._render_table()

    def _on_row_double_click(self, event):
        """100% accurate record lookup matching sorted/filtered displayed order."""
        sel = self.tree.selection()
        if not sel:
            return
        item = self.tree.item(sel[0])
        tags = item.get('tags', [])
        if not tags:
            return

        try:
            record_idx = int(tags[0])
        except (ValueError, IndexError):
            return

        if record_idx < len(self.current_filtered_records):
            record = self.current_filtered_records[record_idx]
            raw = record.get('__raw__', record)
            self._show_detail(raw, record_index=record_idx + 1)

    def _show_detail(self, record, record_index=1):
        """Pop-out modal showing complete structured attributes and inert raw JSON with zero execution."""
        win = tk.Toplevel(self.root)
        win.title(f'Record Detail #{record_index}')
        win.geometry('820x600')
        win.configure(bg=self.card_bg)
        try:
            win.iconphoto(False, self.icon_image)
        except Exception:
            pass

        btn_frame = tk.Frame(win, bg=self.card_bg)
        btn_frame.pack(fill='x', padx=12, pady=8)

        def copy_json():
            win.clipboard_clear()
            win.clipboard_append(json.dumps(record, indent=2, default=str))
            ttk.Label(btn_frame, text='Copied JSON to Clipboard!', font=('Segoe UI', 8, 'bold')).pack(side='right', padx=6)

        ttk.Button(btn_frame, text='Copy Record JSON', command=copy_json).pack(side='right')
        ttk.Button(btn_frame, text='Close', command=win.destroy).pack(side='left')

        text_frame = tk.Frame(win, bg=self.card_bg)
        text_frame.pack(fill='both', expand=True, padx=12, pady=4)

        text = tk.Text(text_frame, wrap='word', font=('Consolas', 10), bg=self.card_bg,
                       fg=self.text_primary, bd=0, padx=14, pady=10)
        scrollbar = ttk.Scrollbar(text_frame, command=text.yview)
        text.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side='right', fill='y')
        text.pack(side='left', fill='both', expand=True)

        self._bind_smooth_scroll(text, horizontal=False)

        # 100% Read-Only rendering of all attributes
        if isinstance(record, dict):
            flat = flatten_object(record, '', 1, 5)
            if isinstance(flat, dict):
                text.insert('end', f'── Structured Attributes (Row #{record_index}) ──\n\n', 'header')
                for k, v in flat.items():
                    if k.startswith('_') and k != '_id':
                        continue
                    text.insert('end', f'{k}\n', 'key')
                    val_str = str(v) if v is not None else '—'
                    text.insert('end', f'  {val_str}\n\n', 'val')
                text.insert('end', '\n')

        text.insert('end', '── Raw JSON (Inert Text Data) ──\n\n', 'header')
        text.insert('end', json.dumps(record, indent=2, default=str))

        text.tag_configure('header', font=('Segoe UI', 10, 'bold'), foreground='#0284c7')
        text.tag_configure('key', font=('Segoe UI', 9, 'bold'), foreground='#334155')
        text.tag_configure('val', font=('Consolas', 9), foreground=self.text_primary)
        text.config(state='disabled')

    def _render_entities(self):
        """Populates the 2x2 balanced grid with detected indicators."""
        sections = [
            ('cves', self.entities['cves']),
            ('ips', self.entities['ips']),
            ('hashes', self.entities['hashes']),
            ('urls', self.entities['urls']),
        ]

        for key, items in sections:
            widgets = self.entity_widgets.get(key)
            if not widgets:
                continue

            widgets['badge'].config(text=f'({len(items)})')
            txt = widgets['text']
            txt.config(state='normal')
            txt.delete('1.0', 'end')

            if not items:
                txt.insert('end', 'No indicators identified in this dataset\n', 'empty')
            else:
                for item in sorted(items):
                    txt.insert('end', f"  {item}\n", 'item')

            txt.config(state='disabled')

    def _copy_entity_category(self, key):
        items = self.entities.get(key, set())
        if not items:
            self._toast('No items to copy')
            return
        self.root.clipboard_clear()
        self.root.clipboard_append('\n'.join(sorted(items)))
        self._toast(f'Copied {len(items)} indicators')

    def _render_metadata(self):
        for w in self.metadata_inner.winfo_children():
            w.destroy()

        if not self.collections and not self.file_metadata:
            tk.Label(self.metadata_inner, text='No dataset active. Load a file to inspect its auto-detected schema and metadata.',
                     font=('Segoe UI', 9, 'italic'), fg=self.text_secondary, bg=self.bg).pack(padx=12, pady=24)
            return

        # 1. Dataset Profile Card
        profile_frame = tk.Frame(self.metadata_inner, bg=self.card_bg, bd=1, relief='solid',
                                 highlightbackground=self.border_color, highlightthickness=1)
        profile_frame.pack(fill='x', padx=8, pady=(4, 8))

        pheader = tk.Frame(profile_frame, bg='#f8fafc', height=30)
        pheader.pack(fill='x', side='top')
        pheader.pack_propagate(False)
        tk.Label(pheader, text='DATASET PROFILE & RECOGNITION SUMMARY', font=('Segoe UI', 8, 'bold'),
                 bg='#f8fafc', fg=self.text_primary).pack(side='left', padx=10)

        pbody = tk.Frame(profile_frame, bg=self.card_bg)
        pbody.pack(fill='x', padx=12, pady=8)

        total_records = sum(len(c['records']) for c in self.collections.values()) if self.collections else 0
        total_collections = len(self.collections)
        active_col = self.collections.get(self.active_collection_key) if self.active_collection_key else None
        active_col_cols = len(active_col['columns']) if active_col else 0

        summary_items = [
            ('ACTIVE SOURCE', self.current_source_label or 'Unknown'),
            ('TOTAL RECORDS', f"{total_records:,}"),
            ('COLLECTIONS', str(total_collections)),
            ('ACTIVE SCHEMA', f"{active_col['name']} ({active_col_cols} columns)" if active_col else '—'),
        ]
        for idx, (label, val) in enumerate(summary_items):
            cell = tk.Frame(pbody, bg=self.card_bg)
            cell.pack(side='left', fill='x', expand=True, padx=4)
            tk.Label(cell, text=label, font=('Segoe UI', 8, 'bold'), fg=self.text_secondary, bg=self.card_bg).pack(anchor='w')
            tk.Label(cell, text=val, font=('Segoe UI', 10, 'bold'), fg=self.text_primary, bg=self.card_bg).pack(anchor='w')

        # 2. Schema Intelligence: Column-by-Column Semantic Type Breakdown
        if active_col and 'column_profiles' in active_col:
            schema_frame = tk.Frame(self.metadata_inner, bg=self.card_bg, bd=1, relief='solid',
                                    highlightbackground=self.border_color, highlightthickness=1)
            schema_frame.pack(fill='x', padx=8, pady=4)

            sheader = tk.Frame(schema_frame, bg='#f8fafc', height=30)
            sheader.pack(fill='x', side='top')
            sheader.pack_propagate(False)
            tk.Label(sheader, text=f"SCHEMA INTELLIGENCE — '{active_col['name'].upper()}' ({active_col_cols} COLUMNS)",
                     font=('Segoe UI', 8, 'bold'), bg='#f8fafc', fg=self.text_primary).pack(side='left', padx=10)

            col_list_frame = tk.Frame(schema_frame, bg=self.card_bg)
            col_list_frame.pack(fill='x', padx=8, pady=4)
            col_list_frame.columnconfigure(0, weight=3)
            col_list_frame.columnconfigure(1, weight=2)
            col_list_frame.columnconfigure(2, weight=6)
            col_list_frame.columnconfigure(3, weight=3)

            hdr_bg = '#f1f5f9'
            tk.Label(col_list_frame, text='COLUMN NAME', font=('Segoe UI', 8, 'bold'), bg=hdr_bg, fg=self.text_secondary, anchor='w', padx=8, pady=4).grid(row=0, column=0, sticky='nsew', pady=(0, 2))
            tk.Label(col_list_frame, text='RECOGNIZED TYPE', font=('Segoe UI', 8, 'bold'), bg=hdr_bg, fg=self.text_secondary, anchor='w', padx=8, pady=4).grid(row=0, column=1, sticky='nsew', pady=(0, 2))
            tk.Label(col_list_frame, text='SAMPLE VALUE', font=('Segoe UI', 8, 'bold'), bg=hdr_bg, fg=self.text_secondary, anchor='w', padx=8, pady=4).grid(row=0, column=2, sticky='nsew', pady=(0, 2))
            tk.Label(col_list_frame, text='DISTINCT / POPULATED', font=('Segoe UI', 8, 'bold'), bg=hdr_bg, fg=self.text_secondary, anchor='w', padx=8, pady=4).grid(row=0, column=3, sticky='nsew', pady=(0, 2))

            profiles = active_col['column_profiles']
            row_idx = 1
            for c_name in active_col['columns']:
                if c_name.startswith('_sub_') or c_name in ('__raw__', '_search_cache'):
                    continue
                prof = profiles.get(c_name, {})
                c_icon = prof.get('icon', '🔤')
                c_label = prof.get('label', 'Text')
                c_sample = str(prof.get('sample', '—'))
                if len(c_sample) > 90:
                    c_sample = c_sample[:87] + '...'
                unique_c = prof.get('unique_count', 0)
                non_null_c = prof.get('non_null', 0)
                r_bg = '#ffffff' if row_idx % 2 == 1 else '#f8fafc'

                tk.Label(col_list_frame, text=c_name, font=('Segoe UI', 9, 'bold'), bg=r_bg, fg=self.text_primary, anchor='w', padx=8, pady=4).grid(row=row_idx, column=0, sticky='nsew')
                badge_f = tk.Frame(col_list_frame, bg=r_bg)
                badge_f.grid(row=row_idx, column=1, sticky='nsew')
                tk.Label(badge_f, text=f" {c_icon} {c_label} ", font=('Segoe UI', 8, 'bold'), bg='#e0f2fe', fg='#0369a1', bd=1, relief='solid', anchor='w').pack(side='left', padx=6, pady=2)
                tk.Label(col_list_frame, text=c_sample, font=('Consolas', 9), bg=r_bg, fg=self.text_secondary, anchor='w', padx=8, pady=4).grid(row=row_idx, column=2, sticky='nsew')
                tk.Label(col_list_frame, text=f"{unique_c} unique / {non_null_c} values", font=('Segoe UI', 8), bg=r_bg, fg=self.text_secondary, anchor='w', padx=8, pady=4).grid(row=row_idx, column=3, sticky='nsew')
                row_idx += 1

        # 3. Document Root Properties (if present in JSON datasets)
        if self.file_metadata:
            meta_box = tk.Frame(self.metadata_inner, bg=self.card_bg, bd=1, relief='solid',
                                highlightbackground=self.border_color, highlightthickness=1)
            meta_box.pack(fill='x', padx=8, pady=(8, 4))

            mheader = tk.Frame(meta_box, bg='#f8fafc', height=30)
            mheader.pack(fill='x', side='top')
            mheader.pack_propagate(False)
            tk.Label(mheader, text='ROOT DOCUMENT PROPERTIES', font=('Segoe UI', 8, 'bold'),
                     bg='#f8fafc', fg=self.text_primary).pack(side='left', padx=10)

            for m in self.file_metadata:
                frame = tk.Frame(meta_box, bg=self.card_bg)
                frame.pack(fill='x', padx=8, pady=3)
                tk.Label(frame, text=str(m['key']).upper(), font=('Segoe UI', 8, 'bold'),
                         fg=self.text_secondary, bg=self.card_bg, width=22, anchor='w').pack(side='left', padx=10)
                tk.Label(frame, text=str(m['value']), font=('Segoe UI', 9),
                         fg=self.text_primary, bg=self.card_bg, anchor='w').pack(side='left', fill='x', expand=True, padx=10)

    def _open_file(self):
        filepath = filedialog.askopenfilename(
            title='Open Data File (JSON, JSONL, CSV, TSV)',
            filetypes=[
                ('Supported Security Logs (*.json, *.jsonl, *.csv, *.tsv)', '*.json;*.jsonl;*.ndjson;*.csv;*.tsv'),
                ('JSON Files (*.json)', '*.json'),
                ('JSON Lines (*.jsonl, *.ndjson)', '*.jsonl;*.ndjson'),
                ('CSV / Delimited Files (*.csv, *.tsv)', '*.csv;*.tsv'),
            ]
        )
        if not filepath:
            return
        self._load_file(filepath)

    def _load_file(self, filepath):
        ext = os.path.splitext(filepath)[1].lower()
        if ext not in ALLOWED_EXTENSIONS:
            messagebox.showerror('Invalid File Type',
                                 f'Selected file "{os.path.basename(filepath)}" is not supported.\n'
                                 f'Only JSON, JSONL, NDJSON, and CSV files can be uploaded.')
            return

        size = os.path.getsize(filepath)
        if size > MAX_FILE_SIZE:
            messagebox.showerror('Limit Reached',
                                 'File size limit reached. Please select a file below 25 MB.')
            return

        filename = os.path.basename(filepath)
        self._toast(f"Extracting {filename}...")

        def _worker():
            try:
                with open(filepath, 'r', encoding='utf-8-sig', errors='replace') as f:
                    content = f.read()
                data = process_file_content(content, filename)
                source = filename.rsplit('.', 1)[0] if '.' in filename else filename
                collections, file_metadata, entities = discover_collections(data, source)
                self.root.after(0, lambda c=collections, fm=file_metadata, ent=entities, fn=filename:
                                self._on_file_loaded(c, fm, ent, fn, is_sample=False))
            except Exception as exc:
                err_msg = str(exc)
                self.root.after(0, lambda msg=err_msg: messagebox.showerror('Parsing Failure', msg))

        threading.Thread(target=_worker, daemon=True).start()

    def _load_sample(self):
        collections, file_metadata, entities = discover_collections(
            SAMPLE_DATA, 'Audit_Security_Events'
        )
        self._on_file_loaded(collections, file_metadata, entities, 'Sample Security Events (Synthetic)', is_sample=True)

    def _on_file_loaded(self, collections, file_metadata, entities, source_name, is_sample=False):
        self.collections = collections
        self.file_metadata = file_metadata
        self.entities = entities
        self.current_source_label = source_name
        self.is_sample_active = is_sample

        # Update status header with active file and exit button
        if is_sample:
            self.file_status_label.config(text=f'Sample Dataset Active: {source_name}')
            self.btn_unload.config(text='✕ Exit Sample')
        else:
            self.file_status_label.config(text=f'File Active: {source_name}')
            self.btn_unload.config(text='✕ Unload File')
        self.btn_unload.pack(side='left')

        if self.collections:
            self.active_collection_key = max(
                self.collections.keys(),
                key=lambda k: len(self.collections[k]['records'])
            )
        self.current_page = 1
        self.filter_query = ''
        self.search_var.set('')
        self.sort_column = None
        self._current_table_cols = None

        self._update_metrics()
        self._render_collection_pills()
        self._render_table()
        self._render_entities()
        self._render_metadata()
        self.notebook.select(self.tab_collections)
        self._toast(f'Successfully extracted {len(self.collections)} collections')

    def _clear_loaded_data(self):
        """Unloads active dataset and restores clean empty workspace."""
        self.collections = OrderedDict()
        self.active_collection_key = None
        self.file_metadata = []
        self.entities = {'cves': set(), 'ips': set(), 'hashes': set(), 'urls': set()}
        self.current_source_label = None
        self.is_sample_active = False
        self.current_filtered_records = []
        self._current_table_cols = None

        self.file_status_label.config(text='')
        self.btn_unload.pack_forget()

        self._update_metrics()
        self._render_collection_pills()
        self._render_empty_state()
        self._render_entities()
        self._render_metadata()

        self._toast('Workspace reset to empty')

    def _paste_text(self):
        win = tk.Toplevel(self.root)
        win.title('Paste Dataset')
        win.geometry('650x450')
        win.configure(bg=self.card_bg)
        try:
            win.iconphoto(False, self.icon_image)
        except Exception:
            pass

        tk.Label(win, text='Paste JSON, JSONL, or CSV data below:',
                 font=('Segoe UI', 10, 'bold'), bg=self.card_bg).pack(padx=12, pady=(12, 4), anchor='w')

        text_widget = tk.Text(win, font=('Consolas', 10), wrap='word', bg='#f8fafc')
        text_widget.pack(fill='both', expand=True, padx=12, pady=4)
        self._bind_smooth_scroll(text_widget, horizontal=False)

        btn_frame = tk.Frame(win, bg=self.card_bg)
        btn_frame.pack(fill='x', padx=12, pady=(6, 12))

        def submit():
            content = text_widget.get('1.0', 'end').strip()
            if not content:
                return
            if len(content.encode('utf-8', errors='replace')) > MAX_FILE_SIZE:
                messagebox.showerror('Limit Reached', 'File size limit reached. Please select a file below 25 MB.')
                return
            win.destroy()
            try:
                data = process_file_content(content, 'Pasted_Data.json')
            except ValueError as e:
                messagebox.showerror('Parse Error', str(e))
                return
            collections, file_metadata, entities = discover_collections(data, 'Pasted_Data')
            self._on_file_loaded(collections, file_metadata, entities, 'Pasted Text Data', is_sample=False)

        ttk.Button(btn_frame, text='Cancel', command=win.destroy).pack(side='left')
        ttk.Button(btn_frame, text='Extract Dataset', command=submit).pack(side='right')

    def _show_compare_tab(self):
        self.notebook.select(self.tab_compare)

    def _choose_comp_file(self, which):
        filepath = filedialog.askopenfilename(
            title=f'Select File {"A" if which == "a" else "B"}',
            filetypes=[
                ('Supported Security Logs (*.json, *.jsonl, *.csv, *.tsv)', '*.json;*.jsonl;*.ndjson;*.csv;*.tsv'),
                ('JSON Files (*.json)', '*.json'),
                ('JSON Lines (*.jsonl, *.ndjson)', '*.jsonl;*.ndjson'),
                ('CSV / Delimited Files (*.csv, *.tsv)', '*.csv;*.tsv'),
            ]
        )
        if not filepath:
            return

        ext = os.path.splitext(filepath)[1].lower()
        if ext not in ALLOWED_EXTENSIONS:
            messagebox.showerror('Invalid File Type',
                                 f'Selected file "{os.path.basename(filepath)}" is not supported.\n'
                                 f'Only JSON, JSONL, NDJSON, and CSV files can be uploaded.')
            return

        size = os.path.getsize(filepath)
        if size > MAX_FILE_SIZE:
            messagebox.showerror('Limit Reached',
                                 'File size limit reached. Please select a file below 25 MB.')
            return

        try:
            with open(filepath, 'r', encoding='utf-8-sig', errors='replace') as f:
                content = f.read()
        except Exception as e:
            messagebox.showerror('Read Error', str(e))
            return

        filename = os.path.basename(filepath)
        try:
            data = process_file_content(content, filename)
            if not isinstance(data, list):
                data = [data]
        except ValueError as e:
            messagebox.showerror('Parse Error', str(e))
            return

        if which == 'a':
            self.comp_data_a = data
            self.file_a_label.config(text=f'{filename} ({size // 1024} KB)')
        else:
            self.comp_data_b = data
            self.file_b_label.config(text=f'{filename} ({size // 1024} KB)')

        if hasattr(self, 'btn_clear_comp'):
            self.btn_clear_comp.pack(side='right', padx=(4, 0))


    def _clear_comparison(self):
        """Clears loaded comparison files, hides results table, and restores initial clean state."""
        self.comp_data_a = None
        self.comp_data_b = None
        self.comp_results = None
        self.comp_filtered_records = []
        self.comp_current_page = 1
        self.comp_search_var.set('')
        self.file_a_label.config(text='No file selected')
        self.file_b_label.config(text='No file selected')
        if hasattr(self, 'comp_results_frame'):
            self.comp_results_frame.pack_forget()
        if hasattr(self, 'btn_clear_comp'):
            self.btn_clear_comp.pack_forget()
        self._toast('Comparison cleared')

    def _run_correlation(self):
        if not self.comp_data_a or not self.comp_data_b:
            self._toast('Select both File A and File B first')
            return

        if hasattr(self, 'btn_clear_comp'):
            self.btn_clear_comp.pack(side='right', padx=(4, 0))

        self._toast('Correlating datasets in background... Please wait')

        def _worker():
            try:
                matches, unique_a, unique_b = run_correlation(self.comp_data_a, self.comp_data_b)
                self.root.after(0, lambda m=matches, ua=unique_a, ub=unique_b: self._on_correlation_finished(m, ua, ub))
            except Exception as exc:
                err_msg = str(exc)
                self.root.after(0, lambda msg=err_msg: messagebox.showerror('Correlation Error', f'Correlation failed: {msg}'))

        threading.Thread(target=_worker, daemon=True).start()

    def _on_correlation_finished(self, matches, unique_a, unique_b):
        self.comp_results = {'matches': matches, 'uniqueA': unique_a, 'uniqueB': unique_b}
        self.comp_current_page = 1
        self.comp_search_var.set('')

        if hasattr(self, 'comp_results_frame'):
            self.comp_results_frame.pack_forget()
        self.comp_results_frame = tk.Frame(self.tab_compare, bg=self.bg)
        self.comp_results_frame.pack(fill='both', expand=True, padx=4, pady=4)

        # 1. Top Statistics Bar
        stats_frame = tk.Frame(self.comp_results_frame, bg=self.bg)
        stats_frame.pack(fill='x', pady=(0, 4))

        exact_count = sum(1 for m in matches if m.get('_match_grade') == 'EXACT')
        indicator_count = sum(1 for m in matches if m.get('_match_grade') == 'INDICATOR')

        for col_idx, (label, count, color) in enumerate([
            ('Correlated Matches', f'{len(matches):,} ({exact_count:,} Found Same, {indicator_count:,} Correlated)', '#0284c7'),
            ('Unique to File A', f'{len(unique_a):,} records', '#475569'),
            ('Unique to File B', f'{len(unique_b):,} records', '#475569'),
        ]):
            card = tk.Frame(stats_frame, bg=self.card_bg, bd=1, relief='solid',
                            highlightbackground=self.border_color, highlightthickness=1)
            card.grid(row=0, column=col_idx, sticky='nsew', padx=3)
            stats_frame.columnconfigure(col_idx, weight=1)

            tk.Label(card, text=label, font=('Segoe UI', 8, 'bold'), fg=color,
                     bg=self.card_bg).pack(anchor='w', padx=10, pady=(6, 0))
            tk.Label(card, text=count, font=('Segoe UI', 12, 'bold'), fg=self.text_primary,
                     bg=self.card_bg).pack(anchor='w', padx=10, pady=(0, 6))

        # 2. Category Tabs & Search/Jump Toolbar
        tab_btn_frame = tk.Frame(self.comp_results_frame, bg=self.bg)
        tab_btn_frame.pack(fill='x', pady=4)

        self.comp_tab_buttons = {}
        for key, label in [('matches', 'Correlated Matches'), ('uniqueA', 'Unique to File A'), ('uniqueB', 'Unique to File B')]:
            btn = tk.Button(tab_btn_frame, text=label, font=('Segoe UI', 9),
                            bd=0, padx=12, pady=4, cursor='hand2',
                            command=lambda k=key: self._switch_comp_tab(k))
            btn.pack(side='left', padx=2)
            self.comp_tab_buttons[key] = btn

        # Close Results button on far right
        tk.Button(tab_btn_frame, text='✕ Close Results', font=('Segoe UI', 8, 'bold'),
                  bg='#fee2e2', fg='#991b1b', activebackground='#fecaca', activeforeground='#7f1d1d',
                  bd=0, padx=10, pady=3, cursor='hand2',
                  command=self._clear_comparison).pack(side='right', padx=4)

        # Search Bar on right
        comp_search_entry = ttk.Entry(tab_btn_frame, textvariable=self.comp_search_var, width=20)
        comp_search_entry.pack(side='right', padx=(2, 8))
        tk.Label(tab_btn_frame, text='Search:', font=('Segoe UI', 8, 'bold'),
                 fg=self.text_secondary, bg=self.bg).pack(side='right', padx=(6, 2))
        comp_search_entry.bind('<KeyRelease>', lambda e: self._on_comp_search_input())
        comp_search_entry.bind('<Return>', lambda e: self._apply_comp_search())

        # Top Pagination Controls (Prev, Page Label, Next, Jump)
        comp_top_jump_f = tk.Frame(tab_btn_frame, bg=self.bg)
        comp_top_jump_f.pack(side='right', padx=4)

        self.comp_top_btn_prev = ttk.Button(comp_top_jump_f, text='◀ Prev', command=self._comp_prev_page)
        self.comp_top_btn_prev.pack(side='left', padx=2)

        tk.Label(comp_top_jump_f, text='Page:', font=('Segoe UI', 8, 'bold'),
                 fg=self.text_secondary, bg=self.bg).pack(side='left', padx=(6, 2))
        top_page_entry = ttk.Entry(comp_top_jump_f, textvariable=self.comp_top_page_jump_var, width=5, justify='center')
        top_page_entry.pack(side='left', padx=2)
        top_page_entry.bind('<Return>', lambda e: self._jump_to_comp_page(self.comp_top_page_jump_var.get()))

        self.comp_top_total_pages_lbl = tk.Label(comp_top_jump_f, text='/ 1', font=('Segoe UI', 8),
                                                 fg=self.text_secondary, bg=self.bg)
        self.comp_top_total_pages_lbl.pack(side='left', padx=2)

        top_jump_btn = ttk.Button(comp_top_jump_f, text='Go', width=3,
                                  command=lambda: self._jump_to_comp_page(self.comp_top_page_jump_var.get()))
        top_jump_btn.pack(side='left', padx=2)

        self.comp_top_btn_next = ttk.Button(comp_top_jump_f, text='Next ▶', command=self._comp_next_page)
        self.comp_top_btn_next.pack(side='left', padx=(4, 2))

        # 3. Bottom Pagination Toolbar (Packed FIRST with side='bottom' to always stay visible on screen)
        comp_pag_frame = tk.Frame(self.comp_results_frame, bg=self.bg)
        comp_pag_frame.pack(side='bottom', fill='x', padx=4, pady=(4, 2))

        self.comp_pag_info = tk.Label(comp_pag_frame, text='0 records', font=('Segoe UI', 8),
                                      fg=self.text_secondary, bg=self.bg)
        self.comp_pag_info.pack(side='left', padx=4)

        tk.Label(comp_pag_frame, text='💡 Double-click any row to view complete unclipped record details',
                 font=('Segoe UI', 8, 'italic'), fg=self.text_secondary, bg=self.bg).pack(side='left', padx=16)

        comp_bot_jump_f = tk.Frame(comp_pag_frame, bg=self.bg)
        comp_bot_jump_f.pack(side='right', padx=2)

        self.comp_btn_prev = ttk.Button(comp_bot_jump_f, text='◀ Prev', command=self._comp_prev_page)
        self.comp_btn_prev.pack(side='left', padx=2)

        tk.Label(comp_bot_jump_f, text='Page:', font=('Segoe UI', 8, 'bold'),
                 fg=self.text_secondary, bg=self.bg).pack(side='left', padx=(6, 2))
        bot_page_entry = ttk.Entry(comp_bot_jump_f, textvariable=self.comp_bottom_page_jump_var, width=5, justify='center')
        bot_page_entry.pack(side='left', padx=2)
        bot_page_entry.bind('<Return>', lambda e: self._jump_to_comp_page(self.comp_bottom_page_jump_var.get()))

        self.comp_bottom_total_pages_lbl = tk.Label(comp_bot_jump_f, text='/ 1', font=('Segoe UI', 8),
                                                    fg=self.text_secondary, bg=self.bg)
        self.comp_bottom_total_pages_lbl.pack(side='left', padx=2)

        bot_jump_btn = ttk.Button(comp_bot_jump_f, text='Go', width=3,
                                  command=lambda: self._jump_to_comp_page(self.comp_bottom_page_jump_var.get()))
        bot_jump_btn.pack(side='left', padx=2)

        self.comp_btn_next = ttk.Button(comp_bot_jump_f, text='Next ▶', command=self._comp_next_page)
        self.comp_btn_next.pack(side='left', padx=(4, 2))

        # 4. Table Container (Fills the remaining area cleanly in the middle)
        tree_frame = tk.Frame(self.comp_results_frame, bg=self.card_bg)
        tree_frame.pack(side='top', fill='both', expand=True)

        comp_style = 'CompTree.Treeview'
        self.style.configure(comp_style, font=('Segoe UI', 9), rowheight=28,
                             background=self.card_bg, fieldbackground=self.card_bg,
                             borderwidth=1, relief='solid')
        self.style.configure(f'{comp_style}.Heading', font=('Segoe UI', 9, 'bold'), padding=(8, 6))

        def _fmap(option):
            return [elm for elm in self.style.map('Treeview', query_opt=option)
                    if elm[:2] != ('!disabled', '!selected')]
        self.style.map(comp_style,
                       background=[('selected', '#c7d2fe')] + _fmap('background'),
                       foreground=[('selected', '#1e1b4b')] + _fmap('foreground'))

        self.comp_tree = ttk.Treeview(tree_frame, style=comp_style, show='headings', selectmode='browse')
        vsb = ttk.Scrollbar(tree_frame, orient='vertical', command=self.comp_tree.yview)
        hsb = ttk.Scrollbar(tree_frame, orient='horizontal', command=self.comp_tree.xview)

        self.comp_tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)

        self.comp_tree.grid(row=0, column=0, sticky='nsew')
        vsb.grid(row=0, column=1, sticky='ns')
        hsb.grid(row=1, column=0, sticky='ew')
        tree_frame.rowconfigure(0, weight=1)
        tree_frame.columnconfigure(0, weight=1)

        # Row tags
        self.comp_tree.tag_configure('grade_exact',     background='#dcfce7', foreground='#14532d')
        self.comp_tree.tag_configure('grade_indicator', background='#dbeafe', foreground='#1e3a5f')
        self.comp_tree.tag_configure('row_odd',         background='#ffffff', foreground=self.text_primary)
        self.comp_tree.tag_configure('row_even',        background='#f1f5f9', foreground=self.text_primary)

        self._bind_smooth_scroll(self.comp_tree, horizontal=True)
        self.comp_tree.bind('<Double-1>', self._on_comp_row_double_click)
        self.comp_tree.bind('<Return>', self._on_comp_row_double_click)

        self._switch_comp_tab('matches')
        self._toast(f'Correlation complete: {len(matches):,} matches identified')

    def _switch_comp_tab(self, tab):
        self.active_comp_tab = tab
        self.comp_current_page = 1
        for key, btn in self.comp_tab_buttons.items():
            if key == tab:
                btn.config(bg=self.accent, fg='white', activebackground='#1e293b')
            else:
                btn.config(bg='#f1f5f9', fg=self.text_primary, activebackground='#e2e8f0')
        self._render_comp_table()

    def _on_comp_search_input(self):
        if hasattr(self, '_comp_search_timer') and self._comp_search_timer:
            self.root.after_cancel(self._comp_search_timer)
        self._comp_search_timer = self.root.after(180, self._apply_comp_search)

    def _apply_comp_search(self):
        self.comp_current_page = 1
        self._render_comp_table()

    def _jump_to_comp_page(self, page_input=None):
        records = self.comp_filtered_records
        total = len(records)
        total_pages = max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE)
        if page_input is None or str(page_input).strip() == '':
            page_input = self.comp_top_page_jump_var.get().strip() if hasattr(self, 'comp_top_page_jump_var') else '1'
        try:
            target = int(str(page_input).strip())
        except (ValueError, TypeError):
            self._toast(f'Enter valid page number (1-{total_pages})')
            return
        target = max(1, min(target, total_pages))
        self.comp_current_page = target
        self._render_comp_table()

    def _comp_prev_page(self):
        if self.comp_current_page > 1:
            self.comp_current_page -= 1
            self._render_comp_table()

    def _comp_next_page(self):
        records = self.comp_filtered_records
        total = len(records)
        total_pages = max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE)
        if self.comp_current_page < total_pages:
            self.comp_current_page += 1
            self._render_comp_table()

    def _on_comp_row_double_click(self, event):
        sel = self.comp_tree.selection()
        if not sel:
            return
        item = self.comp_tree.item(sel[0])
        tags = item.get('tags', [])
        if not tags:
            return
        try:
            record_idx = int(tags[0])
        except (ValueError, IndexError):
            return
        if record_idx < len(self.comp_filtered_records):
            record = self.comp_filtered_records[record_idx]
            raw = record.get('__raw__', record)
            self._show_detail(raw, record_index=record_idx + 1)

    def _render_comp_table(self, records=None):
        if not hasattr(self, 'comp_tree') or self.comp_results is None:
            return

        self.comp_tree.delete(*self.comp_tree.get_children())

        raw_records = self.comp_results.get(self.active_comp_tab, [])
        search_q = self.comp_search_var.get().strip().lower()

        if search_q:
            filtered = []
            for r in raw_records:
                match = False
                for k, v in r.items():
                    if k == '__raw__':
                        continue
                    if search_q in str(v).lower() or search_q in str(k).lower():
                        match = True
                        break
                if match:
                    filtered.append(r)
            self.comp_filtered_records = filtered
        else:
            self.comp_filtered_records = raw_records

        total = len(self.comp_filtered_records)
        total_pages = max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE)
        self.comp_current_page = max(1, min(self.comp_current_page, total_pages))

        # Synchronize page inputs
        self.comp_top_page_jump_var.set(str(self.comp_current_page))
        self.comp_bottom_page_jump_var.set(str(self.comp_current_page))
        if hasattr(self, 'comp_page_label'):
            self.comp_page_label.config(text=f'{self.comp_current_page} / {total_pages}')
        if hasattr(self, 'comp_top_page_label'):
            self.comp_top_page_label.config(text=f'{self.comp_current_page} / {total_pages}')
        if hasattr(self, 'comp_top_total_pages_lbl'):
            self.comp_top_total_pages_lbl.config(text=f'/ {total_pages}')
        if hasattr(self, 'comp_bottom_total_pages_lbl'):
            self.comp_bottom_total_pages_lbl.config(text=f'/ {total_pages}')

        start = (self.comp_current_page - 1) * PAGE_SIZE
        end = min(start + PAGE_SIZE, total)
        page_records = self.comp_filtered_records[start:end]

        if hasattr(self, 'comp_pag_info'):
            if total == 0:
                self.comp_pag_info.config(text='0 records')
            else:
                self.comp_pag_info.config(text=f'Showing {start + 1}-{end} of {total:,} records')

        if hasattr(self, 'comp_btn_prev'):
            self.comp_btn_prev.config(state='normal' if self.comp_current_page > 1 else 'disabled')
        if hasattr(self, 'comp_top_btn_prev'):
            self.comp_top_btn_prev.config(state='normal' if self.comp_current_page > 1 else 'disabled')
        if hasattr(self, 'comp_btn_next'):
            self.comp_btn_next.config(state='normal' if self.comp_current_page < total_pages else 'disabled')
        if hasattr(self, 'comp_top_btn_next'):
            self.comp_top_btn_next.config(state='normal' if self.comp_current_page < total_pages else 'disabled')

        if not self.comp_filtered_records:
            self.comp_tree['columns'] = ['message']
            self.comp_tree.column('message', width=600, anchor='center')
            self.comp_tree.heading('message', text='')
            msg = '   No matching records found for search filter   ' if search_q else '   No records in this category   '
            self.comp_tree.insert('', 'end', values=(msg,))
            return

        # Determine stable columns from all records in this category
        col_set = set()
        for r in raw_records[:300]:
            for k in r:
                if k != '__raw__' and not k.startswith('_'):
                    col_set.add(k)

        priority = ['_match_type', '_correlation_source', '_matched_details']
        other_cols = sorted(c for c in col_set if c not in priority)
        cols = [c for c in priority if any(c in r for r in raw_records)] + other_cols

        self.comp_tree['columns'] = cols
        for c in cols:
            display = c
            width = 160
            anchor = 'center' if c.lower() in ANCHOR_CENTER_FIELDS else 'w'
            if c == '_match_type':
                display = 'Match Grade'
                width = 160
                anchor = 'center'
            elif c == '_correlation_source':
                display = 'Source'
                width = 100
                anchor = 'center'
            elif c == '_matched_details':
                display = 'Matched Identifiers & Attributes'
                width = 380

            self.comp_tree.column(c, width=width, minwidth=80, stretch=False, anchor=anchor)
            self.comp_tree.heading(c, text=f"  {display}  ")

        pad = "     "
        for idx, r in enumerate(page_records):
            values = []
            grade = r.get('_match_grade')
            for c in cols:
                v = r.get(c)
                if c == '_match_type':
                    if grade == 'EXACT':
                        display_val = 'FOUND SAME'
                    elif grade == 'INDICATOR':
                        display_val = 'CORRELATED'
                    else:
                        display_val = str(v) if v else '—'
                    values.append(f"{pad}{display_val}{pad}")
                elif v is None:
                    values.append(f"{pad}—{pad}")
                else:
                    s = str(v)
                    values.append(f"{pad}{s[:300] if len(s) > 300 else s}{pad}")

            if grade == 'EXACT':
                row_tag = 'grade_exact'
            elif grade == 'INDICATOR':
                row_tag = 'grade_indicator'
            else:
                row_tag = 'row_even' if idx % 2 == 0 else 'row_odd'

            self.comp_tree.insert('', 'end', values=values, tags=(str(start + idx), row_tag))

    def _toast(self, message):
        toast = tk.Label(self.root, text=f'  {message}  ', font=('Segoe UI', 9),
                         bg='#0f172a', fg='white', padx=12, pady=6)
        toast.place(relx=0.5, rely=0.96, anchor='center')
        self.root.after(3000, toast.destroy)


# ═══════════════════════════════════════════════════════════════════════
# ENTRY POINT
# ═══════════════════════════════════════════════════════════════════════

def main():
    root = tk.Tk()
    app = SecJSONApp(root)
    root.mainloop()

if __name__ == '__main__':
    main()
