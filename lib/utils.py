#!/usr/bin/env python3
"""
AD-Check Utilities Module
Logging setup, SID/timestamp conversion, and helper functions.
"""

import os
import sys
import json
import struct
import logging
import socket
from datetime import datetime, timedelta, timezone

from .constants import (
    UAC_FLAGS, ENC_TYPE_FLAGS, FILETIME_EPOCH_DIFF,
    GROUP_TYPE_MAP, AD_RIGHTS, ACE_TYPE_MAP,
)


# ============================================================================
# ANSI Color Codes
# ============================================================================
class Colors:
    RESET    = '\033[0m'
    BOLD     = '\033[1m'
    RED      = '\033[91m'
    GREEN    = '\033[92m'
    YELLOW   = '\033[93m'
    BLUE     = '\033[94m'
    MAGENTA  = '\033[95m'
    CYAN     = '\033[96m'
    WHITE    = '\033[97m'
    GRAY     = '\033[90m'
    BG_RED   = '\033[41m'
    BG_GREEN = '\033[42m'


# ============================================================================
# Custom Colored Formatter
# ============================================================================
class ColoredFormatter(logging.Formatter):
    LEVEL_COLORS = {
        logging.DEBUG:    Colors.GRAY,
        logging.INFO:     Colors.CYAN,
        logging.WARNING:  Colors.YELLOW,
        logging.ERROR:    Colors.RED,
        logging.CRITICAL: Colors.BG_RED + Colors.WHITE,
    }

    def format(self, record):
        color = self.LEVEL_COLORS.get(record.levelno, Colors.RESET)
        timestamp = self.formatTime(record, self.datefmt)
        level = record.levelname.ljust(8)
        msg = record.getMessage()
        return f"{Colors.GRAY}{timestamp}{Colors.RESET} {color}{level}{Colors.RESET} {msg}"


def setup_logging(output_dir, log_level=logging.DEBUG):
    """Configure dual logging: colored console + file."""
    os.makedirs(output_dir, exist_ok=True)
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    log_file = os.path.join(output_dir, f'adcheck_{timestamp}.log')

    logger = logging.getLogger('adcheck')
    logger.setLevel(log_level)
    logger.handlers.clear()

    # File handler — full detail
    fh = logging.FileHandler(log_file, encoding='utf-8')
    fh.setLevel(logging.DEBUG)
    fh.setFormatter(logging.Formatter(
        '%(asctime)s [%(levelname)-8s] %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    ))
    logger.addHandler(fh)

    # Console handler — colored
    ch = logging.StreamHandler(sys.stdout)
    ch.setLevel(logging.INFO)
    ch.setFormatter(ColoredFormatter(datefmt='%H:%M:%S'))
    logger.addHandler(ch)

    logger.info(f"Log file: {log_file}")
    return logger


# ============================================================================
# SID Conversion (binary -> string)
# ============================================================================
def sid_to_str(binary_sid):
    """Convert a binary SID to its string representation (S-1-5-21-...)."""
    if not binary_sid:
        return ''
    try:
        if isinstance(binary_sid, str):
            return binary_sid
        revision = binary_sid[0]
        sub_authority_count = binary_sid[1]
        authority = int.from_bytes(binary_sid[2:8], byteorder='big')
        subs = []
        for i in range(sub_authority_count):
            offset = 8 + i * 4
            sub = struct.unpack('<I', binary_sid[offset:offset + 4])[0]
            subs.append(str(sub))
        return f'S-{revision}-{authority}-' + '-'.join(subs)
    except Exception:
        return str(binary_sid)


def sid_history_to_str(sid_history):
    """Convert a list of binary SIDHistory entries to string list."""
    if not sid_history:
        return ''
    if isinstance(sid_history, list):
        return '; '.join(sid_to_str(s) for s in sid_history)
    return sid_to_str(sid_history)


# ============================================================================
# Timestamp Conversion
# ============================================================================
def filetime_to_datetime(filetime):
    """Convert Windows FILETIME (100-nanosec since 1601) to datetime."""
    if filetime is None:
        return None
    # ldap3 may return datetime objects directly
    if isinstance(filetime, datetime):
        if filetime.tzinfo is None:
            return filetime.replace(tzinfo=timezone.utc)
        return filetime
    try:
        ft = int(filetime)
    except (ValueError, TypeError, OverflowError):
        return None
    if ft <= 0 or ft == 0x7FFFFFFFFFFFFFFF:
        return None
    try:
        timestamp = (ft - FILETIME_EPOCH_DIFF) / 10000000
        return datetime.fromtimestamp(timestamp, tz=timezone.utc)
    except (OSError, ValueError, OverflowError):
        return None


def generalized_time_to_datetime(gt_str):
    """Convert AD Generalized Time (YYYYMMDDHHmmss.0Z) to datetime."""
    if not gt_str:
        return None
    try:
        if isinstance(gt_str, datetime):
            return gt_str
        s = str(gt_str).replace('.0Z', 'Z').replace('+00:00', 'Z')
        for fmt in ('%Y%m%d%H%M%S%z', '%Y%m%d%H%M%SZ', '%Y-%m-%d %H:%M:%S%z',
                    '%Y-%m-%d %H:%M:%S.%f%z'):
            try:
                return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
            except ValueError:
                continue
        return datetime.fromisoformat(str(gt_str))
    except Exception:
        return None


def days_since(dt):
    """Calculate days since a datetime, returns None if input is None."""
    if dt is None:
        return None
    try:
        now = datetime.now(tz=timezone.utc)
        delta = now - dt
        return max(0, delta.days)
    except Exception:
        return None


def format_dt(dt):
    """Format datetime to string or return 'Never'."""
    if dt is None:
        return 'Never'
    return dt.strftime('%Y-%m-%d %H:%M:%S UTC')


# ============================================================================
# UAC & Encryption Parsing
# ============================================================================
def parse_uac(uac_value):
    """Parse UserAccountControl into a dict of boolean flags."""
    if not uac_value:
        return {}
    try:
        uac = int(uac_value)
    except (ValueError, TypeError):
        return {}
    flags = {}
    for bit, name in UAC_FLAGS.items():
        flags[name] = bool(uac & bit)
    return flags


def parse_encryption_types(enc_value):
    """Parse msDS-SupportedEncryptionTypes into individual booleans."""
    result = {name: False for name in ENC_TYPE_FLAGS.values()}
    if not enc_value:
        return result
    try:
        val = int(enc_value)
    except (ValueError, TypeError):
        return result
    for bit, name in ENC_TYPE_FLAGS.items():
        result[name] = bool(val & bit)
    return result


def get_delegation_type(uac_flags, allowed_to_delegate):
    """Determine delegation type from UAC flags and attributes."""
    if uac_flags.get('TRUSTED_FOR_DELEGATION'):
        return 'Unconstrained'
    if uac_flags.get('TRUSTED_TO_AUTH_FOR_DELEGATION'):
        return 'Constrained (Protocol Transition)'
    if allowed_to_delegate:
        return 'Constrained'
    return 'None'


def get_delegation_protocol(uac_flags):
    """Determine delegation protocol."""
    if uac_flags.get('TRUSTED_FOR_DELEGATION'):
        return 'Any'
    if uac_flags.get('TRUSTED_TO_AUTH_FOR_DELEGATION'):
        return 'Any (Protocol Transition)'
    return 'Kerberos Only'


# ============================================================================
# Group Type Parsing
# ============================================================================
def parse_group_type(gt_value):
    """Return (scope, category) tuple from groupType value."""
    if not gt_value:
        return ('Unknown', 'Unknown')
    try:
        gt = int(gt_value)
    except (ValueError, TypeError):
        return ('Unknown', 'Unknown')
    return GROUP_TYPE_MAP.get(gt, ('Unknown', 'Unknown'))


# ============================================================================
# Account Expiry
# ============================================================================
def parse_account_expires(value):
    """Parse accountExpires to datetime, None if never/unset."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    try:
        v = int(value)
        if v == 0 or v == 0x7FFFFFFFFFFFFFFF or v == 9223372036854775807:
            return None
        return filetime_to_datetime(v)
    except (ValueError, TypeError):
        return None


# ============================================================================
# Network Utilities
# ============================================================================
def resolve_ipv4(hostname):
    """Resolve hostname to IPv4 address."""
    if not hostname:
        return ''
    try:
        return socket.gethostbyname(hostname)
    except (socket.gaierror, socket.herror, OSError):
        return ''


# ============================================================================
# Safe Attribute Extraction
# ============================================================================
def safe_attr(entry, attr, default=''):
    """Safely extract an attribute from an LDAP entry."""
    try:
        val = entry.get(attr)
        if val is None:
            val = entry.get(attr.lower())
        if val is None:
            return default
        if isinstance(val, list):
            if len(val) == 0:
                return default
            if len(val) == 1:
                return val[0]
            return val
        return val
    except Exception:
        return default


def safe_int(value, default=0):
    """Safely convert value to int."""
    if value is None or value == '' or value == []:
        return default
    if isinstance(value, (datetime, timedelta)):
        return default
    try:
        return int(value)
    except (ValueError, TypeError):
        return default


# ============================================================================
# OU Depth Calculation
# ============================================================================
def calc_ou_depth(dn, base_dn):
    """Calculate the OU nesting depth from the base DN."""
    if not dn or not base_dn:
        return 0
    dn_lower = dn.lower()
    base_lower = base_dn.lower()
    if not dn_lower.endswith(base_lower):
        return 0
    relative = dn_lower[:-len(base_lower)].rstrip(',')
    if not relative:
        return 0
    parts = [p.strip() for p in relative.split(',') if p.strip().startswith('ou=')]
    return len(parts)


# ============================================================================
# Password Policy Conversion (AD intervals -> human-readable)
# ============================================================================
def ad_interval_to_minutes(value):
    """Convert AD interval (100-nanosecond, negative) to minutes."""
    if not value:
        return 0
    # ldap3 may return timedelta objects directly
    if isinstance(value, timedelta):
        return abs(value.total_seconds()) / 60
    try:
        v = abs(int(value))
        return v / 10000000 / 60
    except (ValueError, TypeError):
        return 0


def ad_interval_to_days(value):
    """Convert AD interval to days."""
    minutes = ad_interval_to_minutes(value)
    return round(minutes / 1440, 2)


# ============================================================================
# Data Serialization Helpers
# ============================================================================
def save_phase_data(output_dir, phase_name, data):
    """Save phase data to JSON for crash resilience."""
    path = os.path.join(output_dir, f'phase_{phase_name}.json')
    try:
        with open(path, 'w', encoding='utf-8') as f:
            json.dump(data, f, ensure_ascii=False, indent=2, default=str)
    except Exception as e:
        logging.getLogger('adcheck').warning(f"Could not save phase data: {e}")


def load_phase_data(output_dir, phase_name):
    """Load previously saved phase data."""
    path = os.path.join(output_dir, f'phase_{phase_name}.json')
    try:
        with open(path, 'r', encoding='utf-8') as f:
            return json.load(f)
    except Exception:
        return None


# ============================================================================
# Progress Display
# ============================================================================
def print_phase_banner(phase_num, phase_name, total=13):
    """Print a phase banner to console."""
    logger = logging.getLogger('adcheck')
    bar = '━' * 60
    logger.info(f"\n{Colors.BOLD}{Colors.CYAN}{bar}{Colors.RESET}")
    logger.info(f"{Colors.BOLD}  Phase {phase_num}/{total}: {phase_name}{Colors.RESET}")
    logger.info(f"{Colors.BOLD}{Colors.CYAN}{bar}{Colors.RESET}")


def print_summary_table(title, rows, col_widths=None):
    """Print a formatted summary table to the logger."""
    logger = logging.getLogger('adcheck')
    logger.info(f"\n  {Colors.BOLD}{title}{Colors.RESET}")
    for label, value in rows:
        logger.info(f"    {Colors.YELLOW}{'•':>2}{Colors.RESET} {label:<45} {Colors.GREEN}{value}{Colors.RESET}")
