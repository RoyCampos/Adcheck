#!/usr/bin/env python3
"""
AD-Check Phases: Identity Auditing
Phase 1: User accounts | Phase 2: Computer accounts | Phase 11: Password policy
"""

import logging
from datetime import datetime, timezone

from .constants import (
    USER_ATTRIBUTES, COMPUTER_ATTRIBUTES, UNSUPPORTED_OS_PATTERNS,
)
from .utils import (
    sid_to_str, sid_history_to_str, filetime_to_datetime,
    generalized_time_to_datetime, days_since, format_dt,
    parse_uac, parse_encryption_types, parse_account_expires,
    get_delegation_type, get_delegation_protocol,
    safe_attr, safe_int, resolve_ipv4,
    save_phase_data, print_phase_banner, print_summary_table, Colors,
    ad_interval_to_days, ad_interval_to_minutes,
)

log = logging.getLogger('adcheck')


# ============================================================================
# Phase 1: User Accounts Audit
# ============================================================================
def phase_1_users(conn, base_dn, output_dir):
    """Enumerate and audit all user accounts."""
    print_phase_banner(1, 'User Accounts Audit')
    users = []
    alerts = {'pwd_change_required': 0, 'cannot_change_pwd': 0,
              'pwd_never_expires': 0, 'reversible_enc': 0,
              'smartcard_required': 0, 'delegation_allowed': 0,
              'des_only': 0, 'rc4': 0, 'no_preauth': 0,
              'pwd_age_gt42': 0, 'locked': 0, 'never_logged_in': 0,
              'inactive_90d': 0, 'pwd_not_required': 0,
              'unconstrained_delegation': 0, 'sid_history': 0,
              'total': 0, 'enabled': 0, 'disabled': 0}

    log.info("Querying all user accounts...")
    search_filter = '(&(objectCategory=person)(objectClass=user))'

    conn.search(
        search_base=base_dn,
        search_filter=search_filter,
        attributes=USER_ATTRIBUTES,
        paged_size=1000,
    )
    entries = list(conn.entries)

    # Handle paged results
    try:
        cookie = conn.result['controls']['1.2.840.113556.1.4.319']['value']['cookie']
    except (KeyError, TypeError, IndexError):
        cookie = None
    while cookie:
        conn.search(
            search_base=base_dn,
            search_filter=search_filter,
            attributes=USER_ATTRIBUTES,
            paged_size=1000,
            paged_cookie=cookie,
        )
        entries.extend(conn.entries)
        try:
            cookie = conn.result['controls']['1.2.840.113556.1.4.319']['value']['cookie']
        except (KeyError, TypeError, IndexError):
            cookie = None

    log.info(f"Found {len(entries)} user accounts")
    now = datetime.now(tz=timezone.utc)

    for entry in entries:
        try:
            attrs = entry.entry_attributes_as_dict
            uac_val = safe_int(safe_attr(attrs, 'userAccountControl'))
            uac = parse_uac(uac_val)
            enc_types = parse_encryption_types(safe_attr(attrs, 'msDS-SupportedEncryptionTypes'))

            # Timestamps
            pwd_last_set_dt = filetime_to_datetime(safe_attr(attrs, 'pwdLastSet'))
            last_logon_dt = filetime_to_datetime(safe_attr(attrs, 'lastLogonTimestamp'))
            when_created = generalized_time_to_datetime(safe_attr(attrs, 'whenCreated'))
            when_changed = generalized_time_to_datetime(safe_attr(attrs, 'whenChanged'))
            account_expires_dt = parse_account_expires(safe_attr(attrs, 'accountExpires'))

            pwd_age_days = days_since(pwd_last_set_dt)
            logon_age_days = days_since(last_logon_dt)
            acct_expire_days = days_since(account_expires_dt) if account_expires_dt else None

            enabled = not uac.get('ACCOUNTDISABLE', False)
            # lockoutTime: ldap3 may return as datetime (non-None = locked)
            lockout_raw = safe_attr(attrs, 'lockoutTime')
            if isinstance(lockout_raw, datetime):
                locked = True
            else:
                locked = safe_int(lockout_raw) != 0

            # Delegation
            allowed_delegate = safe_attr(attrs, 'msDS-AllowedToDelegateTo')
            delegation_type = get_delegation_type(uac, allowed_delegate)
            delegation_protocol = get_delegation_protocol(uac) if delegation_type != 'None' else ''
            delegation_services = ''
            if isinstance(allowed_delegate, list):
                delegation_services = '; '.join(str(s) for s in allowed_delegate)
            elif allowed_delegate:
                delegation_services = str(allowed_delegate)

            # SID
            sid_raw = safe_attr(attrs, 'objectSid')
            sid_str = sid_to_str(sid_raw) if sid_raw else ''
            sid_history = sid_history_to_str(safe_attr(attrs, 'sIDHistory'))

            # Build user record  
            user = {
                'sAMAccountName': str(safe_attr(attrs, 'sAMAccountName')),
                'displayName': str(safe_attr(attrs, 'displayName')),
                'enabled': enabled,
                'pwdChangeRequired': uac.get('PASSWORD_EXPIRED', False),
                'cannotChangePwd': uac.get('PASSWD_CANT_CHANGE', False),
                'pwdNeverExpires': uac.get('DONT_EXPIRE_PASSWORD', False),
                'reversibleEncryption': uac.get('ENCRYPTED_TEXT_PWD_ALLOWED', False),
                'smartcardRequired': uac.get('SMARTCARD_REQUIRED', False),
                'delegationAllowed': not uac.get('NOT_DELEGATED', False),
                'desOnly': uac.get('USE_DES_KEY_ONLY', False),
                'rc4': enc_types.get('RC4_HMAC', False),
                'aes128': enc_types.get('AES128_CTS_HMAC_SHA1', False),
                'aes256': enc_types.get('AES256_CTS_HMAC_SHA1', False),
                'noPreauth': uac.get('DONT_REQ_PREAUTH', False),
                'neverLoggedIn': last_logon_dt is None,
                'logonAgeDays': logon_age_days,
                'pwdAgeDays': pwd_age_days,
                'inactive90d': (logon_age_days or 0) > 90 if logon_age_days is not None else False,
                'pwdAge42d': (pwd_age_days or 0) > 42 if pwd_age_days is not None else False,
                'locked': locked,
                'pwdExpired': uac.get('PASSWORD_EXPIRED', False),
                'pwdNotRequired': uac.get('PASSWD_NOTREQD', False),
                'delegationType': delegation_type,
                'delegationProtocol': delegation_protocol,
                'delegationServices': delegation_services,
                'logonWorkstations': str(safe_attr(attrs, 'logonWorkstation')),
                'adminCount': safe_int(safe_attr(attrs, 'adminCount')),
                'primaryGroupID': safe_int(safe_attr(attrs, 'primaryGroupID')),
                'SID': sid_str,
                'SIDHistory': sid_history,
                'description': str(safe_attr(attrs, 'description')),
                'lastLogon': format_dt(last_logon_dt),
                'pwdLastSet': format_dt(pwd_last_set_dt),
                'accountExpires': format_dt(account_expires_dt),
                'accountExpiresDays': acct_expire_days,
                'mail': str(safe_attr(attrs, 'mail')),
                'homeDirectory': str(safe_attr(attrs, 'homeDirectory')),
                'profilePath': str(safe_attr(attrs, 'profilePath')),
                'scriptPath': str(safe_attr(attrs, 'scriptPath')),
                'whenCreated': format_dt(when_created),
                'whenChanged': format_dt(when_changed),
                'distinguishedName': str(safe_attr(attrs, 'distinguishedName')),
                'canonicalName': str(entry.entry_dn).replace(',', '/') if hasattr(entry, 'entry_dn') else '',
            }
            users.append(user)

            # Tallies
            alerts['total'] += 1
            if enabled:
                alerts['enabled'] += 1
            else:
                alerts['disabled'] += 1
            if user['pwdChangeRequired']:   alerts['pwd_change_required'] += 1
            if user['cannotChangePwd']:     alerts['cannot_change_pwd'] += 1
            if user['pwdNeverExpires']:      alerts['pwd_never_expires'] += 1
            if user['reversibleEncryption']:alerts['reversible_enc'] += 1
            if user['smartcardRequired']:   alerts['smartcard_required'] += 1
            if user['delegationAllowed']:   alerts['delegation_allowed'] += 1
            if user['desOnly']:             alerts['des_only'] += 1
            if user['rc4']:                 alerts['rc4'] += 1
            if user['noPreauth']:           alerts['no_preauth'] += 1
            if user['pwdAge42d']:           alerts['pwd_age_gt42'] += 1
            if user['locked']:              alerts['locked'] += 1
            if user['neverLoggedIn']:       alerts['never_logged_in'] += 1
            if user['inactive90d']:         alerts['inactive_90d'] += 1
            if user['pwdNotRequired']:      alerts['pwd_not_required'] += 1
            if delegation_type == 'Unconstrained':
                alerts['unconstrained_delegation'] += 1
            if sid_history:                 alerts['sid_history'] += 1
        except Exception as e:
            log.warning(f"Error processing user entry: {e}")
            continue

    # Summary
    print_summary_table('User Accounts Summary', [
        ('Total Users', alerts['total']),
        ('Enabled', alerts['enabled']),
        ('Disabled', alerts['disabled']),
        ('Password Change Required', alerts['pwd_change_required']),
        ('Cannot Change Password', alerts['cannot_change_pwd']),
        ('Password Never Expires', alerts['pwd_never_expires']),
        ('Reversible Encryption', alerts['reversible_enc']),
        ('Smartcard Required', alerts['smartcard_required']),
        ('DES Only Kerberos', alerts['des_only']),
        ('RC4 Kerberos', alerts['rc4']),
        ('No Pre-Authentication', alerts['no_preauth']),
        ('Password Age > 42 days', alerts['pwd_age_gt42']),
        ('Locked Accounts', alerts['locked']),
        ('Never Logged In', alerts['never_logged_in']),
        ('Inactive > 90 days', alerts['inactive_90d']),
        ('Password Not Required', alerts['pwd_not_required']),
        ('Unconstrained Delegation', alerts['unconstrained_delegation']),
        ('SID History Present', alerts['sid_history']),
    ])

    save_phase_data(output_dir, 'users', {'users': users, 'alerts': alerts})
    log.info(f"Phase 1 complete: {len(users)} users audited")
    return {'users': users, 'alerts': alerts}


# ============================================================================
# Phase 2: Computer Accounts Audit
# ============================================================================
def phase_2_computers(conn, base_dn, output_dir):
    """Enumerate and audit all computer accounts."""
    print_phase_banner(2, 'Computer Accounts Audit')
    computers = []
    alerts = {'total': 0, 'unconstrained': 0, 'constrained': 0,
              'sid_history': 0, 'inactive_90d': 0, 'pwd_age_30d': 0,
              'unsupported_os': 0}

    log.info("Querying all computer accounts...")
    search_filter = '(objectClass=computer)'

    conn.search(
        search_base=base_dn,
        search_filter=search_filter,
        attributes=COMPUTER_ATTRIBUTES,
        paged_size=1000,
    )
    entries = list(conn.entries)

    try:
        cookie = conn.result['controls']['1.2.840.113556.1.4.319']['value']['cookie']
    except (KeyError, TypeError, IndexError):
        cookie = None
    while cookie:
        conn.search(
            search_base=base_dn,
            search_filter=search_filter,
            attributes=COMPUTER_ATTRIBUTES,
            paged_size=1000,
            paged_cookie=cookie,
        )
        entries.extend(conn.entries)
        try:
            cookie = conn.result['controls']['1.2.840.113556.1.4.319']['value']['cookie']
        except (KeyError, TypeError, IndexError):
            cookie = None

    log.info(f"Found {len(entries)} computer accounts")

    for entry in entries:
        try:
            attrs = entry.entry_attributes_as_dict
            uac_val = safe_int(safe_attr(attrs, 'userAccountControl'))
            uac = parse_uac(uac_val)

            last_logon_dt = filetime_to_datetime(safe_attr(attrs, 'lastLogonTimestamp'))
            pwd_last_set_dt = filetime_to_datetime(safe_attr(attrs, 'pwdLastSet'))
            when_created = generalized_time_to_datetime(safe_attr(attrs, 'whenCreated'))
            when_changed = generalized_time_to_datetime(safe_attr(attrs, 'whenChanged'))

            logon_age_days = days_since(last_logon_dt)
            pwd_age_days = days_since(pwd_last_set_dt)

            allowed_delegate = safe_attr(attrs, 'msDS-AllowedToDelegateTo')
            delegation_type = get_delegation_type(uac, allowed_delegate)
            delegation_protocol = get_delegation_protocol(uac) if delegation_type != 'None' else ''
            delegation_services = ''
            if isinstance(allowed_delegate, list):
                delegation_services = '; '.join(str(s) for s in allowed_delegate)
            elif allowed_delegate:
                delegation_services = str(allowed_delegate)

            os_name = str(safe_attr(attrs, 'operatingSystem'))
            dns_hostname = str(safe_attr(attrs, 'dNSHostName'))
            ipv4 = resolve_ipv4(dns_hostname)

            sid_raw = safe_attr(attrs, 'objectSid')
            sid_str = sid_to_str(sid_raw) if sid_raw else ''
            sid_history = sid_history_to_str(safe_attr(attrs, 'sIDHistory'))

            enabled = not uac.get('ACCOUNTDISABLE', False)
            is_unsupported = any(p.lower() in os_name.lower() for p in UNSUPPORTED_OS_PATTERNS) if os_name else False

            comp = {
                'name': str(safe_attr(attrs, 'name')),
                'dnsHostName': dns_hostname,
                'enabled': enabled,
                'ipv4': ipv4,
                'operatingSystem': os_name,
                'logonAgeDays': logon_age_days,
                'pwdAgeDays': pwd_age_days,
                'inactive90d': (logon_age_days or 0) > 90 if logon_age_days is not None else False,
                'pwdAge30d': (pwd_age_days or 0) > 30 if pwd_age_days is not None else False,
                'delegationType': delegation_type,
                'delegationProtocol': delegation_protocol,
                'delegationServices': delegation_services,
                'sAMAccountName': str(safe_attr(attrs, 'sAMAccountName')),
                'primaryGroupID': safe_int(safe_attr(attrs, 'primaryGroupID')),
                'SID': sid_str,
                'SIDHistory': sid_history,
                'description': str(safe_attr(attrs, 'description')),
                'lastLogon': format_dt(last_logon_dt),
                'pwdLastSet': format_dt(pwd_last_set_dt),
                'whenCreated': format_dt(when_created),
                'whenChanged': format_dt(when_changed),
                'distinguishedName': str(safe_attr(attrs, 'distinguishedName')),
                'unsupportedOS': is_unsupported,
            }
            computers.append(comp)
            alerts['total'] += 1
            if delegation_type == 'Unconstrained': alerts['unconstrained'] += 1
            if delegation_type.startswith('Constrained'): alerts['constrained'] += 1
            if sid_history: alerts['sid_history'] += 1
            if comp['inactive90d']: alerts['inactive_90d'] += 1
            if comp['pwdAge30d']: alerts['pwd_age_30d'] += 1
            if is_unsupported: alerts['unsupported_os'] += 1
        except Exception as e:
            log.warning(f"Error processing computer entry: {e}")

    print_summary_table('Computer Accounts Summary', [
        ('Total Computers', alerts['total']),
        ('Unconstrained Delegation', alerts['unconstrained']),
        ('Constrained Delegation', alerts['constrained']),
        ('SID History Present', alerts['sid_history']),
        ('Inactive > 90 days', alerts['inactive_90d']),
        ('Password Age > 30 days', alerts['pwd_age_30d']),
        ('Unsupported OS', alerts['unsupported_os']),
    ])

    save_phase_data(output_dir, 'computers', {'computers': computers, 'alerts': alerts})
    log.info(f"Phase 2 complete: {len(computers)} computers audited")
    return {'computers': computers, 'alerts': alerts}


# ============================================================================
# Phase 11: Default Password Policy
# ============================================================================
def phase_11_password_policy(conn, base_dn, output_dir):
    """Extract default domain password policy."""
    print_phase_banner(11, 'Default Password Policy')

    policy_attrs = [
        'minPwdLength', 'maxPwdAge', 'minPwdAge', 'pwdHistoryLength',
        'lockoutThreshold', 'lockoutDuration', 'lockOutObservationWindow',
        'pwdProperties',
    ]

    conn.search(
        search_base=base_dn,
        search_filter='(objectClass=domain)',
        attributes=policy_attrs,
        search_scope='BASE',
    )

    if not conn.entries:
        log.warning("Could not retrieve password policy")
        return {}

    entry = conn.entries[0]
    attrs = entry.entry_attributes_as_dict

    pwd_properties = safe_int(safe_attr(attrs, 'pwdProperties'))
    complexity_enabled = bool(pwd_properties & 1)
    reversible_enc = bool(pwd_properties & 16)

    policy = {
        'minPwdLength': safe_int(safe_attr(attrs, 'minPwdLength')),
        'maxPwdAgeDays': ad_interval_to_days(safe_attr(attrs, 'maxPwdAge')),
        'minPwdAgeDays': ad_interval_to_days(safe_attr(attrs, 'minPwdAge')),
        'pwdHistoryLength': safe_int(safe_attr(attrs, 'pwdHistoryLength')),
        'lockoutThreshold': safe_int(safe_attr(attrs, 'lockoutThreshold')),
        'lockoutDurationMinutes': ad_interval_to_minutes(safe_attr(attrs, 'lockoutDuration')),
        'lockoutObservationMinutes': ad_interval_to_minutes(safe_attr(attrs, 'lockOutObservationWindow')),
        'complexityEnabled': complexity_enabled,
        'reversibleEncryption': reversible_enc,
    }

    print_summary_table('Default Domain Password Policy', [
        ('Min Password Length', policy['minPwdLength']),
        ('Max Password Age (days)', policy['maxPwdAgeDays']),
        ('Min Password Age (days)', policy['minPwdAgeDays']),
        ('Password History Length', policy['pwdHistoryLength']),
        ('Lockout Threshold', policy['lockoutThreshold']),
        ('Lockout Duration (min)', policy['lockoutDurationMinutes']),
        ('Lockout Observation Window (min)', policy['lockoutObservationMinutes']),
        ('Complexity Required', complexity_enabled),
        ('Reversible Encryption', reversible_enc),
    ])

    save_phase_data(output_dir, 'password_policy', policy)
    log.info("Phase 11 complete: Password policy retrieved")
    return policy
