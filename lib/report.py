#!/usr/bin/env python3
"""
AD-Check Markdown Report Generator
Phase 12: Multi-section Markdown report with all audit data.
by 0xpRc
"""

import logging
from datetime import datetime

from .utils import print_phase_banner, Colors

log = logging.getLogger('adcheck')


def _md_table(headers, rows, max_rows=None):
    """Generate a Markdown table string."""
    if not rows:
        return '*No data collected.*\n'
    
    display_rows = rows[:max_rows] if max_rows else rows
    
    lines = []
    lines.append('| ' + ' | '.join(str(h) for h in headers) + ' |')
    lines.append('| ' + ' | '.join('---' for _ in headers) + ' |')
    for row in display_rows:
        cells = []
        for val in row:
            s = str(val) if val is not None else ''
            # Escape pipe characters in cell values
            s = s.replace('|', '\\|').replace('\n', ' ')
            if len(s) > 80:
                s = s[:77] + '...'
            cells.append(s)
        lines.append('| ' + ' | '.join(cells) + ' |')
    
    if max_rows and len(rows) > max_rows:
        lines.append(f'\n> *Showing {max_rows} of {len(rows)} records. Full data in phase JSON files.*')
    
    return '\n'.join(lines) + '\n'


def _bool_icon(val):
    """Convert boolean to icon."""
    return '⚠️ Yes' if val else '✅ No'


def _severity_icon(count, threshold=0):
    """Return severity icon based on count."""
    if count > threshold:
        return f'🔴 {count}'
    return f'🟢 {count}'


# ============================================================================
# Section Generators
# ============================================================================
def _section_header(all_data):
    """Report header and metadata."""
    ts = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    return f"""# 🛡️ AD-Check — Active Directory Security Audit Report
### by 0xpRc

| Field | Value |
| --- | --- |
| **Generated** | {ts} |
| **Tool** | AD-Check v2.0 — Enterprise-Grade Kali Edition |

---

"""


def _section_summary(all_data):
    """Executive summary with risk counts."""
    ua = all_data.get('user_alerts', {})
    ca = all_data.get('computer_alerts', {})
    
    return f"""## 📊 Executive Summary

### User Accounts

| Metric | Count | Risk |
| --- | --- | --- |
| Total Users | {ua.get('total', 0)} | ℹ️ |
| Enabled | {ua.get('enabled', 0)} | ℹ️ |
| Disabled | {ua.get('disabled', 0)} | ℹ️ |
| Password Never Expires | {_severity_icon(ua.get('pwd_never_expires', 0))} | HIGH |
| Reversible Encryption | {_severity_icon(ua.get('reversible_enc', 0))} | CRITICAL |
| DES Only Kerberos | {_severity_icon(ua.get('des_only', 0))} | CRITICAL |
| RC4 Kerberos | {_severity_icon(ua.get('rc4', 0))} | HIGH |
| No Pre-Authentication | {_severity_icon(ua.get('no_preauth', 0))} | CRITICAL |
| Password Age > 42 days | {_severity_icon(ua.get('pwd_age_gt42', 0))} | MEDIUM |
| Locked Accounts | {_severity_icon(ua.get('locked', 0))} | MEDIUM |
| Never Logged In | {_severity_icon(ua.get('never_logged_in', 0))} | LOW |
| Inactive > 90 days | {_severity_icon(ua.get('inactive_90d', 0))} | MEDIUM |
| Password Not Required | {_severity_icon(ua.get('pwd_not_required', 0))} | CRITICAL |
| Unconstrained Delegation | {_severity_icon(ua.get('unconstrained_delegation', 0))} | CRITICAL |
| SID History Present | {_severity_icon(ua.get('sid_history', 0))} | HIGH |

### Computer Accounts

| Metric | Count | Risk |
| --- | --- | --- |
| Total Computers | {ca.get('total', 0)} | ℹ️ |
| Unconstrained Delegation | {_severity_icon(ca.get('unconstrained', 0))} | CRITICAL |
| Constrained Delegation | {_severity_icon(ca.get('constrained', 0))} | MEDIUM |
| SID History Present | {_severity_icon(ca.get('sid_history', 0))} | HIGH |
| Inactive > 90 days | {_severity_icon(ca.get('inactive_90d', 0))} | MEDIUM |
| Password Age > 30 days | {_severity_icon(ca.get('pwd_age_30d', 0))} | HIGH |
| Unsupported OS | {_severity_icon(ca.get('unsupported_os', 0))} | CRITICAL |

---

"""


def _section_user_alerts(all_data):
    """Flagged user accounts."""
    users = all_data.get('users', [])
    if not users:
        return ''
    
    checks = [
        ('pwdNeverExpires', '🔴 Pwd Never Expires'),
        ('reversibleEncryption', '🔴 Reversible Encryption'),
        ('desOnly', '🔴 DES Only Kerberos'),
        ('noPreauth', '🔴 No Pre-Auth'),
        ('pwdNotRequired', '🔴 Pwd Not Required'),
        ('pwdAge42d', '🟡 Pwd Age > 42d'),
        ('inactive90d', '🟡 Inactive > 90d'),
        ('locked', '🟡 Locked'),
    ]
    
    rows = []
    for user in users:
        for key, issue in checks:
            if user.get(key):
                detail = ''
                if 'Age' in issue:
                    detail = f"{user.get('pwdAgeDays', '')} days"
                elif 'Inactive' in issue:
                    detail = f"{user.get('logonAgeDays', '')} days"
                rows.append((user['sAMAccountName'], issue, detail))
    
    if not rows:
        return ''
    
    md = '## ⚠️ User Account Alerts\n\n'
    md += _md_table(['Username', 'Issue', 'Detail'], rows, max_rows=200)
    md += '\n---\n\n'
    return md


def _section_privileged_groups(all_data):
    """Privileged groups and their members."""
    groups = all_data.get('privileged_groups', [])
    if not groups:
        return ''
    
    md = '## 👑 Privileged Groups\n\n'
    
    for grp in groups:
        count = grp.get('memberCount', 0)
        icon = '🔴' if count > 5 else ('🟡' if count > 0 else '🟢')
        md += f"### {icon} {grp['groupName']} ({grp['groupNameES']}) — {count} members\n\n"
        
        if grp.get('members'):
            rows = [(m.get('sAMAccountName', ''), m.get('displayName', ''),
                     m.get('accountType', '')) for m in grp['members']]
            md += _md_table(['Username', 'Display Name', 'Type'], rows)
        else:
            md += '*No members or group not found.*\n'
        md += '\n'
    
    md += '---\n\n'
    return md


def _section_password_policy(all_data):
    """Default domain password policy."""
    policy = all_data.get('password_policy', {})
    if not policy:
        return ''
    
    return f"""## 🔐 Default Domain Password Policy

| Setting | Value |
| --- | --- |
| Minimum Password Length | {policy.get('minPwdLength', 'N/A')} |
| Maximum Password Age (days) | {policy.get('maxPwdAgeDays', 'N/A')} |
| Minimum Password Age (days) | {policy.get('minPwdAgeDays', 'N/A')} |
| Password History Length | {policy.get('pwdHistoryLength', 'N/A')} |
| Lockout Threshold | {policy.get('lockoutThreshold', 'N/A')} |
| Lockout Duration (min) | {policy.get('lockoutDurationMinutes', 'N/A')} |
| Lockout Observation (min) | {policy.get('lockoutObservationMinutes', 'N/A')} |
| Complexity Required | {'✅ Yes' if policy.get('complexityEnabled') else '⚠️ No'} |
| Reversible Encryption | {_bool_icon(policy.get('reversibleEncryption'))} |

---

"""


def _section_domain_controllers(all_data):
    """Domain Controllers."""
    dcs = all_data.get('domain_controllers', [])
    if not dcs:
        return ''
    
    md = '## 🖥️ Domain Controllers\n\n'
    rows = []
    for dc in dcs:
        roles = []
        if dc.get('pdc'): roles.append('PDC')
        if dc.get('rid'): roles.append('RID')
        if dc.get('schema'): roles.append('Schema')
        if dc.get('naming'): roles.append('Naming')
        if dc.get('infrastructure'): roles.append('Infra')
        role_str = ', '.join(roles) if roles else '-'
        
        smb_vers = []
        if dc.get('smb1'): smb_vers.append('SMBv1 ⚠️')
        if dc.get('smb2'): smb_vers.append('SMBv2')
        if dc.get('smb3'): smb_vers.append('SMBv3')
        
        rows.append((
            dc.get('name', ''),
            dc.get('ipv4', ''),
            dc.get('operatingSystem', ''),
            dc.get('site', ''),
            role_str,
            ' / '.join(smb_vers),
            dc.get('smbSigning', ''),
        ))
    
    md += _md_table(
        ['Name', 'IPv4', 'OS', 'Site', 'FSMO Roles', 'SMB', 'Signing'],
        rows
    )
    md += '\n---\n\n'
    return md


def _section_unsupported_os(all_data):
    """Unsupported OS computers."""
    computers = all_data.get('computers', [])
    unsupported = [c for c in computers if c.get('unsupportedOS')]
    if not unsupported:
        return ''
    
    md = f'## 🚨 Unsupported Operating Systems ({len(unsupported)} found)\n\n'
    rows = [(c['name'], c.get('dnsHostName', ''), c.get('ipv4', ''),
             c.get('operatingSystem', ''), c.get('lastLogon', ''))
            for c in unsupported]
    md += _md_table(['Name', 'Hostname', 'IPv4', 'OS', 'Last Logon'], rows)
    md += '\n---\n\n'
    return md


def _section_users(all_data):
    """Full user listing (top 500)."""
    users = all_data.get('users', [])
    if not users:
        return ''
    
    md = f'## 👤 User Accounts ({len(users)} total)\n\n'
    rows = [(u['sAMAccountName'], u.get('displayName', ''),
             '✅' if u.get('enabled') else '❌',
             _bool_icon(u.get('pwdNeverExpires')),
             u.get('pwdAgeDays', ''),
             u.get('logonAgeDays', ''),
             u.get('delegationType', ''),
             u.get('lastLogon', ''))
            for u in users]
    md += _md_table(
        ['Username', 'Display Name', 'Enabled', 'Pwd Never Expires',
         'Pwd Age (d)', 'Logon Age (d)', 'Delegation', 'Last Logon'],
        rows, max_rows=500
    )
    md += '\n---\n\n'
    return md


def _section_computers(all_data):
    """Computer accounts."""
    computers = all_data.get('computers', [])
    if not computers:
        return ''
    
    md = f'## 💻 Computer Accounts ({len(computers)} total)\n\n'
    rows = [(c['name'], c.get('dnsHostName', ''),
             '✅' if c.get('enabled') else '❌',
             c.get('operatingSystem', ''),
             c.get('ipv4', ''),
             c.get('pwdAgeDays', ''),
             c.get('delegationType', ''))
            for c in computers]
    md += _md_table(
        ['Name', 'Hostname', 'Enabled', 'OS', 'IPv4', 'Pwd Age (d)', 'Delegation'],
        rows, max_rows=500
    )
    md += '\n---\n\n'
    return md


def _section_groups(all_data):
    """Groups."""
    groups = all_data.get('groups', [])
    if not groups:
        return ''
    
    md = f'## 👥 Groups ({len(groups)} total)\n\n'
    rows = [(g['name'], g.get('groupScope', ''), g.get('groupCategory', ''),
             g.get('adminCount', ''), g.get('managedBy', ''),
             g.get('description', ''))
            for g in groups]
    md += _md_table(
        ['Name', 'Scope', 'Category', 'AdminCount', 'Managed By', 'Description'],
        rows, max_rows=200
    )
    md += '\n---\n\n'
    return md


def _section_group_members(all_data):
    """Group memberships."""
    members = all_data.get('group_members', [])
    if not members:
        return ''
    
    md = f'## 🔗 Group Memberships ({len(members)} total)\n\n'
    rows = [(m['groupName'], m.get('memberName', ''),
             m.get('sAMAccountName', ''), m.get('accountType', ''))
            for m in members]
    md += _md_table(
        ['Group', 'Member', 'Username', 'Type'],
        rows, max_rows=500
    )
    md += '\n---\n\n'
    return md


def _section_ous(all_data):
    """Organizational Units."""
    ous = all_data.get('ous', [])
    if not ous:
        return ''
    
    md = f'## 🏢 Organizational Units ({len(ous)} total)\n\n'
    rows = [(o['name'], o.get('depth', ''), o.get('description', ''),
             o.get('gPLink', ''), o.get('distinguishedName', ''))
            for o in ous]
    md += _md_table(['Name', 'Depth', 'Description', 'GPO Links', 'DN'], rows)
    md += '\n---\n\n'
    return md


def _section_gpos(all_data):
    """GPOs."""
    gpos = all_data.get('gpos', [])
    if not gpos:
        return ''
    
    md = f'## 📋 Group Policy Objects ({len(gpos)} total)\n\n'
    rows = [(g.get('displayName', ''), g.get('name', ''),
             g.get('whenCreated', ''), g.get('whenChanged', ''),
             g.get('filePath', ''))
            for g in gpos]
    md += _md_table(['Display Name', 'GUID', 'Created', 'Modified', 'File Path'], rows)
    md += '\n---\n\n'
    return md


def _section_acls(all_data):
    """ACLs summary."""
    acls = all_data.get('acls', [])
    if not acls:
        return ''
    
    md = f'## 🔒 ACL Enumeration ({len(acls)} ACEs)\n\n'
    # Show only non-inherited, non-standard ACEs for brevity
    interesting = [a for a in acls if a.get('inheritedObjectType') == 'Explicit']
    
    if interesting:
        md += f'### Explicit (Non-Inherited) ACEs ({len(interesting)})\n\n'
        rows = [(a.get('name', ''), a.get('accessControl', ''),
                 a.get('adRights', ''), a.get('identityReference', ''),
                 a.get('distinguishedName', ''))
                for a in interesting]
        md += _md_table(
            ['Object', 'Access', 'Rights', 'Identity', 'DN'],
            rows, max_rows=200
        )
    else:
        md += '*No explicit ACEs found.*\n'
    
    md += '\n---\n\n'
    return md


def _section_dns(all_data):
    """DNS Records."""
    records = all_data.get('dns_records', [])
    if not records:
        return ''
    
    md = f'## 🌐 DNS Records ({len(records)} total)\n\n'
    rows = [(r.get('zoneName', ''), r.get('name', ''),
             r.get('recordType', ''), r.get('data', ''),
             r.get('ttl', ''))
            for r in records]
    md += _md_table(
        ['Zone', 'Name', 'Type', 'Data', 'TTL'],
        rows, max_rows=500
    )
    md += '\n---\n\n'
    return md


# ============================================================================
# Main Report Generator
# ============================================================================
def generate_markdown_report(all_data, output_path):
    """Generate the full Markdown report from all phase data."""
    print_phase_banner(12, 'Markdown Report Generation')
    log.info(f"Generating Markdown report: {output_path}")

    sections = [
        _section_header(all_data),
        _section_summary(all_data),
        _section_user_alerts(all_data),
        _section_privileged_groups(all_data),
        _section_password_policy(all_data),
        _section_domain_controllers(all_data),
        _section_unsupported_os(all_data),
        _section_users(all_data),
        _section_computers(all_data),
        _section_groups(all_data),
        _section_group_members(all_data),
        _section_ous(all_data),
        _section_gpos(all_data),
        _section_acls(all_data),
        _section_dns(all_data),
    ]

    report = ''.join(s for s in sections if s)
    report += f'\n---\n*Report generated by AD-Check v2.0 — by 0xpRc*\n'

    with open(output_path, 'w', encoding='utf-8') as f:
        f.write(report)

    log.info(f"{Colors.GREEN}✓ Markdown report saved: {output_path}{Colors.RESET}")
    return output_path
