#!/usr/bin/env python3
"""
AD-Check Excel Report Generator
Phase 12: Multi-sheet Excel report with all audit data.
"""

import logging
from datetime import datetime
from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
from openpyxl.utils import get_column_letter

from .utils import print_phase_banner, Colors

log = logging.getLogger('adcheck')

# ============================================================================
# Style Definitions
# ============================================================================
HEADER_FONT = Font(name='Calibri', bold=True, color='FFFFFF', size=11)
HEADER_FILL = PatternFill('solid', fgColor='1F4E79')
ALERT_FILL = PatternFill('solid', fgColor='FFC7CE')
GOOD_FILL = PatternFill('solid', fgColor='C6EFCE')
WARN_FILL = PatternFill('solid', fgColor='FFEB9C')
BORDER = Border(
    left=Side(style='thin', color='D9D9D9'),
    right=Side(style='thin', color='D9D9D9'),
    top=Side(style='thin', color='D9D9D9'),
    bottom=Side(style='thin', color='D9D9D9'),
)
HEADER_ALIGNMENT = Alignment(horizontal='center', vertical='center', wrap_text=True)
CELL_ALIGNMENT = Alignment(vertical='top', wrap_text=False)


def _add_header(ws, headers):
    """Add styled header row to worksheet."""
    for col, header in enumerate(headers, 1):
        cell = ws.cell(row=1, column=col, value=header)
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL
        cell.alignment = HEADER_ALIGNMENT
        cell.border = BORDER
    ws.freeze_panes = 'A2'
    ws.auto_filter.ref = f'A1:{get_column_letter(len(headers))}1'


def _auto_width(ws, max_width=50):
    """Auto-adjust column widths."""
    for col in ws.columns:
        max_len = 0
        col_letter = get_column_letter(col[0].column)
        for cell in col[:100]:
            try:
                val = str(cell.value) if cell.value else ''
                max_len = max(max_len, len(val))
            except Exception:
                pass
        ws.column_dimensions[col_letter].width = min(max(max_len + 2, 10), max_width)


def _write_rows(ws, data, keys, start_row=2):
    """Write data rows from list of dicts."""
    for r, item in enumerate(data, start_row):
        for c, key in enumerate(keys, 1):
            val = item.get(key, '')
            if isinstance(val, bool):
                val = 'Yes' if val else 'No'
            elif isinstance(val, list):
                val = '; '.join(str(v) for v in val)
            cell = ws.cell(row=r, column=c, value=val)
            cell.border = BORDER
            cell.alignment = CELL_ALIGNMENT


# ============================================================================
# Sheet Generators
# ============================================================================
def _sheet_summary(wb, all_data):
    """Audit summary sheet."""
    ws = wb.create_sheet('Resumen Auditoría', 0)
    ws.sheet_properties.tabColor = '1F4E79'

    ws.cell(row=1, column=1, value='AD-Check Audit Report').font = Font(bold=True, size=16, color='1F4E79')
    ws.cell(row=2, column=1, value=f'Generated: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}')
    ws.cell(row=3, column=1, value='').font = Font(size=8)

    headers = ['Category', 'Metric', 'Count', 'Severity']
    for c, h in enumerate(headers, 1):
        cell = ws.cell(row=5, column=c, value=h)
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL
        cell.border = BORDER

    row = 6
    user_alerts = all_data.get('user_alerts', {})
    comp_alerts = all_data.get('computer_alerts', {})

    metrics = [
        ('Users', 'Total Users', user_alerts.get('total', 0), 'INFO'),
        ('Users', 'Enabled', user_alerts.get('enabled', 0), 'INFO'),
        ('Users', 'Disabled', user_alerts.get('disabled', 0), 'INFO'),
        ('Users', 'Password Never Expires', user_alerts.get('pwd_never_expires', 0), 'HIGH'),
        ('Users', 'Reversible Encryption', user_alerts.get('reversible_enc', 0), 'CRITICAL'),
        ('Users', 'DES Only Kerberos', user_alerts.get('des_only', 0), 'CRITICAL'),
        ('Users', 'RC4 Kerberos', user_alerts.get('rc4', 0), 'HIGH'),
        ('Users', 'No Pre-Auth', user_alerts.get('no_preauth', 0), 'CRITICAL'),
        ('Users', 'Password Age > 42d', user_alerts.get('pwd_age_gt42', 0), 'MEDIUM'),
        ('Users', 'Locked', user_alerts.get('locked', 0), 'MEDIUM'),
        ('Users', 'Never Logged In', user_alerts.get('never_logged_in', 0), 'LOW'),
        ('Users', 'Inactive > 90d', user_alerts.get('inactive_90d', 0), 'MEDIUM'),
        ('Users', 'Password Not Required', user_alerts.get('pwd_not_required', 0), 'CRITICAL'),
        ('Users', 'Unconstrained Delegation', user_alerts.get('unconstrained_delegation', 0), 'CRITICAL'),
        ('Users', 'SID History', user_alerts.get('sid_history', 0), 'HIGH'),
        ('Computers', 'Total', comp_alerts.get('total', 0), 'INFO'),
        ('Computers', 'Unconstrained Delegation', comp_alerts.get('unconstrained', 0), 'CRITICAL'),
        ('Computers', 'Constrained Delegation', comp_alerts.get('constrained', 0), 'MEDIUM'),
        ('Computers', 'SID History', comp_alerts.get('sid_history', 0), 'HIGH'),
        ('Computers', 'Inactive > 90d', comp_alerts.get('inactive_90d', 0), 'MEDIUM'),
        ('Computers', 'Password Age > 30d', comp_alerts.get('pwd_age_30d', 0), 'HIGH'),
        ('Computers', 'Unsupported OS', comp_alerts.get('unsupported_os', 0), 'CRITICAL'),
    ]

    severity_fills = {'CRITICAL': ALERT_FILL, 'HIGH': WARN_FILL, 'MEDIUM': WARN_FILL,
                      'LOW': GOOD_FILL, 'INFO': PatternFill()}
    for cat, metric, count, sev in metrics:
        ws.cell(row=row, column=1, value=cat).border = BORDER
        ws.cell(row=row, column=2, value=metric).border = BORDER
        c = ws.cell(row=row, column=3, value=count)
        c.border = BORDER
        if count > 0 and sev in ('CRITICAL', 'HIGH'):
            c.fill = severity_fills[sev]
        s = ws.cell(row=row, column=4, value=sev)
        s.border = BORDER
        s.fill = severity_fills.get(sev, PatternFill())
        row += 1

    _auto_width(ws)


def _sheet_users(wb, users):
    """Users detail sheet."""
    ws = wb.create_sheet('Usuarios')
    ws.sheet_properties.tabColor = '2E75B6'
    headers = ['Username', 'Display Name', 'Enabled', 'Pwd Change Required',
               'Cannot Change Pwd', 'Pwd Never Expires', 'Reversible Encryption',
               'Smartcard Required', 'Delegation Allowed', 'DES Only', 'RC4',
               'AES-128', 'AES-256', 'No Pre-Auth', 'Never Logged In',
               'Logon Age (days)', 'Password Age (days)', 'Inactive > 90d',
               'Pwd Age > 42d', 'Locked', 'Pwd Expired', 'Pwd Not Required',
               'Delegation Type', 'Delegation Protocol', 'Delegation Services',
               'Logon Workstations', 'AdminCount', 'Primary GroupID', 'SID',
               'SID History', 'Description', 'Last Logon', 'Pwd Last Set',
               'Account Expires', 'Account Expires (days)', 'Email',
               'HomeDirectory', 'ProfilePath', 'ScriptPath',
               'whenCreated', 'whenChanged', 'DistinguishedName', 'CanonicalName']
    keys = ['sAMAccountName', 'displayName', 'enabled', 'pwdChangeRequired',
            'cannotChangePwd', 'pwdNeverExpires', 'reversibleEncryption',
            'smartcardRequired', 'delegationAllowed', 'desOnly', 'rc4',
            'aes128', 'aes256', 'noPreauth', 'neverLoggedIn',
            'logonAgeDays', 'pwdAgeDays', 'inactive90d',
            'pwdAge42d', 'locked', 'pwdExpired', 'pwdNotRequired',
            'delegationType', 'delegationProtocol', 'delegationServices',
            'logonWorkstations', 'adminCount', 'primaryGroupID', 'SID',
            'SIDHistory', 'description', 'lastLogon', 'pwdLastSet',
            'accountExpires', 'accountExpiresDays', 'mail',
            'homeDirectory', 'profilePath', 'scriptPath',
            'whenCreated', 'whenChanged', 'distinguishedName', 'canonicalName']
    _add_header(ws, headers)
    _write_rows(ws, users, keys)
    _auto_width(ws)


def _sheet_group_members(wb, members):
    """Group membership sheet."""
    ws = wb.create_sheet('Miembros de Grupo')
    ws.sheet_properties.tabColor = '548235'
    headers = ['Group Name', 'Member Name', 'Username', 'Account Type']
    keys = ['groupName', 'memberName', 'sAMAccountName', 'accountType']
    _add_header(ws, headers)
    _write_rows(ws, members, keys)
    _auto_width(ws)


def _sheet_groups(wb, groups):
    """Groups detail sheet."""
    ws = wb.create_sheet('Grupos')
    ws.sheet_properties.tabColor = '7030A0'
    headers = ['Name', 'AdminCount', 'Category', 'Scope', 'Managed By',
               'SID', 'SID History', 'Description', 'whenCreated',
               'whenChanged', 'DistinguishedName', 'CanonicalName']
    keys = ['name', 'adminCount', 'groupCategory', 'groupScope', 'managedBy',
            'SID', 'SIDHistory', 'description', 'whenCreated',
            'whenChanged', 'distinguishedName', 'canonicalName']
    _add_header(ws, headers)
    _write_rows(ws, groups, keys)
    _auto_width(ws)


def _sheet_ous(wb, ous):
    """OUs sheet."""
    ws = wb.create_sheet('OUs')
    ws.sheet_properties.tabColor = 'BF8F00'
    headers = ['Name', 'Depth', 'Description', 'whenCreated', 'whenChanged',
               'DistinguishedName', 'gPLink', 'gPOptions']
    keys = ['name', 'depth', 'description', 'whenCreated', 'whenChanged',
            'distinguishedName', 'gPLink', 'gPOptions']
    _add_header(ws, headers)
    _write_rows(ws, ous, keys)
    _auto_width(ws)


def _sheet_acls(wb, acls):
    """ACLs sheet."""
    ws = wb.create_sheet('ACLs')
    ws.sheet_properties.tabColor = 'C00000'
    headers = ['Name', 'Type', 'Object Type Name', 'Inherited Object Type',
               'AD Rights', 'Access Control', 'Identity Reference',
               'Owner Name', 'DistinguishedName']
    keys = ['name', 'type', 'objectTypeName', 'inheritedObjectType',
            'adRights', 'accessControl', 'identityReference',
            'ownerName', 'distinguishedName']
    _add_header(ws, headers)
    _write_rows(ws, acls, keys)
    _auto_width(ws)


def _sheet_computers(wb, computers):
    """Computers sheet."""
    ws = wb.create_sheet('Computadoras')
    ws.sheet_properties.tabColor = '00B050'
    headers = ['Name', 'DNS Hostname', 'Enabled', 'IPv4', 'Operating System',
               'Logon Age (days)', 'Password Age (days)', 'Inactive > 90d',
               'Pwd Age > 30d', 'Delegation Type', 'Delegation Protocol',
               'Delegation Services', 'Username', 'Primary GroupID', 'SID',
               'SID History', 'Description', 'Last Logon', 'Pwd Last Set',
               'whenCreated', 'whenChanged', 'DistinguishedName']
    keys = ['name', 'dnsHostName', 'enabled', 'ipv4', 'operatingSystem',
            'logonAgeDays', 'pwdAgeDays', 'inactive90d',
            'pwdAge30d', 'delegationType', 'delegationProtocol',
            'delegationServices', 'sAMAccountName', 'primaryGroupID', 'SID',
            'SIDHistory', 'description', 'lastLogon', 'pwdLastSet',
            'whenCreated', 'whenChanged', 'distinguishedName']
    _add_header(ws, headers)
    _write_rows(ws, computers, keys)
    _auto_width(ws)


def _sheet_password_policy(wb, policy):
    """Default password policy sheet."""
    ws = wb.create_sheet('Política Contraseñas')
    ws.sheet_properties.tabColor = 'FF6600'
    headers = ['Setting', 'Value']
    _add_header(ws, headers)
    rows = [
        ('Minimum Password Length', policy.get('minPwdLength', '')),
        ('Maximum Password Age (days)', policy.get('maxPwdAgeDays', '')),
        ('Minimum Password Age (days)', policy.get('minPwdAgeDays', '')),
        ('Password History Length', policy.get('pwdHistoryLength', '')),
        ('Lockout Threshold', policy.get('lockoutThreshold', '')),
        ('Lockout Duration (minutes)', policy.get('lockoutDurationMinutes', '')),
        ('Lockout Observation Window (minutes)', policy.get('lockoutObservationMinutes', '')),
        ('Complexity Required', 'Yes' if policy.get('complexityEnabled') else 'No'),
        ('Reversible Encryption', 'Yes' if policy.get('reversibleEncryption') else 'No'),
    ]
    for r, (setting, value) in enumerate(rows, 2):
        ws.cell(row=r, column=1, value=setting).border = BORDER
        ws.cell(row=r, column=2, value=value).border = BORDER
    _auto_width(ws)


def _sheet_gpos(wb, gpos):
    """GPOs sheet."""
    ws = wb.create_sheet('GPOs')
    ws.sheet_properties.tabColor = '4472C4'
    headers = ['Display Name', 'Name', 'whenCreated', 'whenChanged',
               'DistinguishedName', 'FilePath']
    keys = ['displayName', 'name', 'whenCreated', 'whenChanged',
            'distinguishedName', 'filePath']
    _add_header(ws, headers)
    _write_rows(ws, gpos, keys)
    _auto_width(ws)


def _sheet_dcs(wb, dcs):
    """Domain Controllers sheet."""
    ws = wb.create_sheet('Controladores Dominio')
    ws.sheet_properties.tabColor = '4B0082'
    headers = ['Domain', 'Site', 'Name', 'IPv4', 'Operating System', 'Hostname',
               'Infrastructure', 'Naming', 'Schema', 'RID', 'PDC',
               'SMB Port Open', 'SMB1 (NT LM 0.12)', 'SMB2', 'SMB3', 'SMB Signing']
    keys = ['domain', 'site', 'name', 'ipv4', 'operatingSystem', 'hostname',
            'infrastructure', 'naming', 'schema', 'rid', 'pdc',
            'smbPortOpen', 'smb1', 'smb2', 'smb3', 'smbSigning']
    _add_header(ws, headers)
    _write_rows(ws, dcs, keys)
    _auto_width(ws)


def _sheet_dns(wb, records):
    """DNS records sheet."""
    ws = wb.create_sheet('Registros DNS')
    ws.sheet_properties.tabColor = '00B0F0'
    headers = ['Zone Name', 'Name', 'Record Type', 'Data', 'TTL', 'Age',
               'Timestamp', 'Serial', 'whenCreated', 'whenChanged',
               'Advanced View Only', 'DistinguishedName']
    keys = ['zoneName', 'name', 'recordType', 'data', 'ttl', 'age',
            'timestamp', 'serial', 'whenCreated', 'whenChanged',
            'showInAdvancedViewOnly', 'distinguishedName']
    _add_header(ws, headers)
    _write_rows(ws, records, keys)
    _auto_width(ws)


def _sheet_privileged_groups(wb, priv_groups):
    """Privileged groups summary sheet."""
    ws = wb.create_sheet('Grupos Privilegiados')
    ws.sheet_properties.tabColor = 'FF0000'
    headers = ['Group Name (EN)', 'Group Name (ES)', 'Member Count',
               'Member', 'Username', 'Account Type']
    _add_header(ws, headers)
    row = 2
    for grp in priv_groups:
        if grp['members']:
            for m in grp['members']:
                ws.cell(row=row, column=1, value=grp['groupName']).border = BORDER
                ws.cell(row=row, column=2, value=grp['groupNameES']).border = BORDER
                ws.cell(row=row, column=3, value=grp['memberCount']).border = BORDER
                ws.cell(row=row, column=4, value=m.get('displayName', '')).border = BORDER
                ws.cell(row=row, column=5, value=m.get('sAMAccountName', '')).border = BORDER
                ws.cell(row=row, column=6, value=m.get('accountType', '')).border = BORDER
                row += 1
        else:
            ws.cell(row=row, column=1, value=grp['groupName']).border = BORDER
            ws.cell(row=row, column=2, value=grp['groupNameES']).border = BORDER
            ws.cell(row=row, column=3, value=0).border = BORDER
            ws.cell(row=row, column=4, value='(No members)').border = BORDER
            row += 1
    _auto_width(ws)


def _sheet_unsupported_os(wb, computers):
    """Unsupported OS sheet."""
    ws = wb.create_sheet('SO Sin Soporte')
    ws.sheet_properties.tabColor = 'FF4444'
    headers = ['Name', 'DNS Hostname', 'IPv4', 'Operating System',
               'Last Logon', 'DistinguishedName']
    _add_header(ws, headers)
    row = 2
    for comp in computers:
        if comp.get('unsupportedOS'):
            ws.cell(row=row, column=1, value=comp['name']).border = BORDER
            ws.cell(row=row, column=2, value=comp['dnsHostName']).border = BORDER
            ws.cell(row=row, column=3, value=comp['ipv4']).border = BORDER
            c = ws.cell(row=row, column=4, value=comp['operatingSystem'])
            c.border = BORDER
            c.fill = ALERT_FILL
            ws.cell(row=row, column=5, value=comp['lastLogon']).border = BORDER
            ws.cell(row=row, column=6, value=comp['distinguishedName']).border = BORDER
            row += 1
    _auto_width(ws)


def _sheet_user_alerts(wb, users):
    """User alerts sheet — flagged accounts only."""
    ws = wb.create_sheet('Alertas Usuarios')
    ws.sheet_properties.tabColor = 'FF8800'
    headers = ['Username', 'Issue', 'Detail', 'DistinguishedName']
    _add_header(ws, headers)
    row = 2
    checks = [
        ('pwdNeverExpires', 'Password Never Expires'),
        ('reversibleEncryption', 'Reversible Encryption'),
        ('desOnly', 'DES Only Kerberos'),
        ('noPreauth', 'No Pre-Authentication'),
        ('pwdNotRequired', 'Password Not Required'),
        ('pwdAge42d', 'Password Age > 42 days'),
        ('inactive90d', 'Inactive > 90 days'),
        ('locked', 'Account Locked'),
    ]
    for user in users:
        for key, issue in checks:
            if user.get(key):
                ws.cell(row=row, column=1, value=user['sAMAccountName']).border = BORDER
                c = ws.cell(row=row, column=2, value=issue)
                c.border = BORDER
                c.fill = ALERT_FILL
                detail = ''
                if 'Age' in issue:
                    detail = f"{user.get('pwdAgeDays', '')} days"
                elif 'Inactive' in issue:
                    detail = f"{user.get('logonAgeDays', '')} days since last logon"
                ws.cell(row=row, column=3, value=detail).border = BORDER
                ws.cell(row=row, column=4, value=user['distinguishedName']).border = BORDER
                row += 1
    _auto_width(ws)


# ============================================================================
# Main Report Generator
# ============================================================================
def generate_excel_report(all_data, output_path):
    """Generate the full Excel report from all phase data."""
    print_phase_banner(12, 'Excel Report Generation')
    log.info(f"Generating Excel report: {output_path}")

    wb = Workbook()
    # Remove default sheet
    if 'Sheet' in wb.sheetnames:
        del wb['Sheet']

    # Build all sheets
    _sheet_summary(wb, all_data)

    if 'users' in all_data:
        _sheet_users(wb, all_data['users'])
        _sheet_user_alerts(wb, all_data['users'])

    if 'group_members' in all_data:
        _sheet_group_members(wb, all_data['group_members'])

    if 'groups' in all_data:
        _sheet_groups(wb, all_data['groups'])

    if 'ous' in all_data:
        _sheet_ous(wb, all_data['ous'])

    if 'acls' in all_data:
        _sheet_acls(wb, all_data['acls'])

    if 'computers' in all_data:
        _sheet_computers(wb, all_data['computers'])
        _sheet_unsupported_os(wb, all_data['computers'])

    if 'password_policy' in all_data:
        _sheet_password_policy(wb, all_data['password_policy'])

    if 'gpos' in all_data:
        _sheet_gpos(wb, all_data['gpos'])

    if 'domain_controllers' in all_data:
        _sheet_dcs(wb, all_data['domain_controllers'])

    if 'dns_records' in all_data:
        _sheet_dns(wb, all_data['dns_records'])

    if 'privileged_groups' in all_data:
        _sheet_privileged_groups(wb, all_data['privileged_groups'])

    wb.save(output_path)
    log.info(f"{Colors.GREEN}✓ Excel report saved: {output_path}{Colors.RESET}")
    log.info(f"  Sheets: {', '.join(wb.sheetnames)}")
    return output_path
