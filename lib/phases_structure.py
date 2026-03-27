#!/usr/bin/env python3
"""
AD-Check Phases: Structure Auditing
Phase 3: Privileged groups | Phase 4: Group members | Phase 5: Groups
Phase 6: OUs | Phase 7: ACLs | Phase 8: GPOs
"""

import logging
import struct
from .constants import (
    PRIVILEGED_GROUPS, GROUP_ATTRIBUTES, OU_ATTRIBUTES, GPO_ATTRIBUTES,
    ACE_TYPE_MAP, AD_RIGHTS,
)
from .utils import (
    sid_to_str, sid_history_to_str, generalized_time_to_datetime,
    format_dt, parse_group_type, safe_attr, safe_int, calc_ou_depth,
    save_phase_data, print_phase_banner, print_summary_table, Colors,
)

log = logging.getLogger('adcheck')


# ============================================================================
# Phase 3: Privileged Groups Identification
# ============================================================================
def phase_3_privileged_groups(conn, base_dn, domain_sid, output_dir):
    """Identify members of privileged AD groups."""
    print_phase_banner(3, 'Privileged Groups Identification')
    results = []

    for grp in PRIVILEGED_GROUPS:
        members = []
        try:
            if grp['rid']:
                if grp.get('builtin'):
                    search_filter = f'(objectSid=S-1-5-32-{grp["rid"]})'
                else:
                    search_filter = f'(objectSid={domain_sid}-{grp["rid"]})'
            else:
                search_filter = f'(sAMAccountName={grp["name_en"]})'

            conn.search(
                search_base=base_dn,
                search_filter=search_filter,
                attributes=['member', 'distinguishedName', 'cn'],
            )

            if conn.entries:
                entry = conn.entries[0]
                attrs = entry.entry_attributes_as_dict
                member_dns = safe_attr(attrs, 'member')
                if isinstance(member_dns, str):
                    member_dns = [member_dns] if member_dns else []

                for mdn in member_dns:
                    if not mdn:
                        continue
                    conn.search(
                        search_base=str(mdn),
                        search_filter='(objectClass=*)',
                        attributes=['sAMAccountName', 'objectClass', 'displayName'],
                        search_scope='BASE',
                    )
                    if conn.entries:
                        m_attrs = conn.entries[0].entry_attributes_as_dict
                        obj_classes = safe_attr(m_attrs, 'objectClass')
                        if isinstance(obj_classes, list):
                            if 'computer' in obj_classes:
                                acct_type = 'Computer'
                            elif 'group' in obj_classes:
                                acct_type = 'Group'
                            else:
                                acct_type = 'User'
                        else:
                            acct_type = 'User'
                        members.append({
                            'memberDN': str(mdn),
                            'sAMAccountName': str(safe_attr(m_attrs, 'sAMAccountName')),
                            'displayName': str(safe_attr(m_attrs, 'displayName')),
                            'accountType': acct_type,
                        })

                log.info(f"  {Colors.YELLOW}►{Colors.RESET} {grp['name_en']:<45} "
                         f"{Colors.GREEN}{len(members)} members{Colors.RESET}")
            else:
                log.info(f"  {Colors.GRAY}►{Colors.RESET} {grp['name_en']:<45} "
                         f"{Colors.GRAY}Not found{Colors.RESET}")
        except Exception as e:
            log.warning(f"  Error querying group {grp['name_en']}: {e}")

        results.append({
            'groupName': grp['name_en'],
            'groupNameES': grp['name_es'],
            'rid': grp['rid'],
            'memberCount': len(members),
            'members': members,
        })

    save_phase_data(output_dir, 'privileged_groups', results)
    log.info(f"Phase 3 complete: {len(results)} privileged groups checked")
    return results


# ============================================================================
# Phase 4: Group Membership Enumeration
# ============================================================================
def phase_4_group_members(conn, base_dn, output_dir):
    """Enumerate all group memberships."""
    print_phase_banner(4, 'Group Membership Enumeration')
    memberships = []

    log.info("Querying all groups with members...")
    conn.search(
        search_base=base_dn,
        search_filter='(&(objectClass=group)(member=*))',
        attributes=['cn', 'member', 'sAMAccountName'],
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
            search_filter='(&(objectClass=group)(member=*))',
            attributes=['cn', 'member', 'sAMAccountName'],
            paged_size=1000,
            paged_cookie=cookie,
        )
        entries.extend(conn.entries)
        try:
            cookie = conn.result['controls']['1.2.840.113556.1.4.319']['value']['cookie']
        except (KeyError, TypeError, IndexError):
            cookie = None

    log.info(f"Found {len(entries)} groups with members")

    for entry in entries:
        try:
            attrs = entry.entry_attributes_as_dict
            group_name = str(safe_attr(attrs, 'cn'))
            member_dns = safe_attr(attrs, 'member')
            if isinstance(member_dns, str):
                member_dns = [member_dns] if member_dns else []

            for mdn in member_dns:
                if not mdn:
                    continue
                try:
                    conn.search(
                        search_base=str(mdn),
                        search_filter='(objectClass=*)',
                        attributes=['sAMAccountName', 'objectClass', 'cn'],
                        search_scope='BASE',
                    )
                    if conn.entries:
                        m_attrs = conn.entries[0].entry_attributes_as_dict
                        sam = str(safe_attr(m_attrs, 'sAMAccountName'))
                        member_cn = str(safe_attr(m_attrs, 'cn'))
                        obj_classes = safe_attr(m_attrs, 'objectClass')
                        if isinstance(obj_classes, list):
                            if 'computer' in obj_classes:
                                acct_type = 'Computer'
                            elif 'group' in obj_classes:
                                acct_type = 'Group'
                            else:
                                acct_type = 'User'
                        else:
                            acct_type = 'User'
                        memberships.append({
                            'groupName': group_name,
                            'memberName': member_cn,
                            'sAMAccountName': sam,
                            'accountType': acct_type,
                        })
                except Exception:
                    memberships.append({
                        'groupName': group_name,
                        'memberName': str(mdn),
                        'sAMAccountName': '',
                        'accountType': 'Unknown',
                    })
        except Exception as e:
            log.warning(f"Error processing group membership: {e}")

    save_phase_data(output_dir, 'group_members', memberships)
    log.info(f"Phase 4 complete: {len(memberships)} memberships enumerated")
    return memberships


# ============================================================================
# Phase 5: Groups Enumeration
# ============================================================================
def phase_5_groups(conn, base_dn, output_dir):
    """Enumerate all groups with full attributes."""
    print_phase_banner(5, 'Groups Enumeration')
    groups = []

    conn.search(
        search_base=base_dn,
        search_filter='(objectClass=group)',
        attributes=GROUP_ATTRIBUTES,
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
            search_filter='(objectClass=group)',
            attributes=GROUP_ATTRIBUTES,
            paged_size=1000,
            paged_cookie=cookie,
        )
        entries.extend(conn.entries)
        try:
            cookie = conn.result['controls']['1.2.840.113556.1.4.319']['value']['cookie']
        except (KeyError, TypeError, IndexError):
            cookie = None

    log.info(f"Found {len(entries)} groups")

    for entry in entries:
        try:
            attrs = entry.entry_attributes_as_dict
            gt = safe_int(safe_attr(attrs, 'groupType'))
            scope, category = parse_group_type(gt)
            sid_raw = safe_attr(attrs, 'objectSid')

            groups.append({
                'name': str(safe_attr(attrs, 'name')),
                'adminCount': safe_int(safe_attr(attrs, 'adminCount')),
                'groupCategory': category,
                'groupScope': scope,
                'managedBy': str(safe_attr(attrs, 'managedBy')),
                'SID': sid_to_str(sid_raw) if sid_raw else '',
                'SIDHistory': sid_history_to_str(safe_attr(attrs, 'sIDHistory')),
                'description': str(safe_attr(attrs, 'description')),
                'whenCreated': format_dt(generalized_time_to_datetime(safe_attr(attrs, 'whenCreated'))),
                'whenChanged': format_dt(generalized_time_to_datetime(safe_attr(attrs, 'whenChanged'))),
                'distinguishedName': str(safe_attr(attrs, 'distinguishedName')),
                'canonicalName': str(entry.entry_dn).replace(',', '/') if hasattr(entry, 'entry_dn') else '',
            })
        except Exception as e:
            log.warning(f"Error processing group: {e}")

    save_phase_data(output_dir, 'groups', groups)
    log.info(f"Phase 5 complete: {len(groups)} groups enumerated")
    return groups


# ============================================================================
# Phase 6: OU Enumeration
# ============================================================================
def phase_6_ous(conn, base_dn, output_dir):
    """Enumerate all Organizational Units."""
    print_phase_banner(6, 'OU Enumeration')
    ous = []

    conn.search(
        search_base=base_dn,
        search_filter='(objectClass=organizationalUnit)',
        attributes=OU_ATTRIBUTES,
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
            search_filter='(objectClass=organizationalUnit)',
            attributes=OU_ATTRIBUTES,
            paged_size=1000,
            paged_cookie=cookie,
        )
        entries.extend(conn.entries)
        try:
            cookie = conn.result['controls']['1.2.840.113556.1.4.319']['value']['cookie']
        except (KeyError, TypeError, IndexError):
            cookie = None

    log.info(f"Found {len(entries)} OUs")

    for entry in entries:
        try:
            attrs = entry.entry_attributes_as_dict
            dn = str(safe_attr(attrs, 'distinguishedName'))
            ous.append({
                'name': str(safe_attr(attrs, 'name')),
                'depth': calc_ou_depth(dn, base_dn),
                'description': str(safe_attr(attrs, 'description')),
                'whenCreated': format_dt(generalized_time_to_datetime(safe_attr(attrs, 'whenCreated'))),
                'whenChanged': format_dt(generalized_time_to_datetime(safe_attr(attrs, 'whenChanged'))),
                'distinguishedName': dn,
                'gPLink': str(safe_attr(attrs, 'gPLink')),
                'gPOptions': str(safe_attr(attrs, 'gPOptions')),
            })
        except Exception as e:
            log.warning(f"Error processing OU: {e}")

    save_phase_data(output_dir, 'ous', ous)
    log.info(f"Phase 6 complete: {len(ous)} OUs enumerated")
    return ous


# ============================================================================
# Phase 7: ACL Enumeration
# ============================================================================
def _parse_sid_from_bytes(data, offset):
    """Parse a SID from raw bytes at given offset."""
    try:
        revision = data[offset]
        sub_count = data[offset + 1]
        authority = int.from_bytes(data[offset + 2:offset + 8], 'big')
        subs = []
        for i in range(sub_count):
            sub = struct.unpack('<I', data[offset + 8 + i * 4:offset + 12 + i * 4])[0]
            subs.append(str(sub))
        sid_len = 8 + sub_count * 4
        sid_str = f'S-{revision}-{authority}-' + '-'.join(subs)
        return sid_str, sid_len
    except Exception:
        return 'S-1-0-0', 8


def _resolve_sid_name(conn, base_dn, sid_str):
    """Try to resolve a SID to a sAMAccountName."""
    try:
        conn.search(
            search_base=base_dn,
            search_filter=f'(objectSid={sid_str})',
            attributes=['sAMAccountName'],
        )
        if conn.entries:
            return str(conn.entries[0].entry_attributes_as_dict.get('sAMAccountName', [''])[0])
    except Exception:
        pass
    # Well-known SIDs
    well_known = {
        'S-1-0-0': 'Nobody', 'S-1-1-0': 'Everyone', 'S-1-2-0': 'Local',
        'S-1-3-0': 'Creator Owner', 'S-1-3-1': 'Creator Group',
        'S-1-5-7': 'Anonymous Logon', 'S-1-5-9': 'Enterprise Domain Controllers',
        'S-1-5-10': 'Self', 'S-1-5-11': 'Authenticated Users',
        'S-1-5-18': 'SYSTEM', 'S-1-5-19': 'Local Service',
        'S-1-5-20': 'Network Service',
    }
    return well_known.get(sid_str, sid_str)


def phase_7_acls(conn, base_dn, output_dir):
    """Enumerate ACLs on critical objects (domain root, OUs, AdminSDHolder)."""
    print_phase_banner(7, 'ACL Enumeration')
    acls = []

    # Gather target DNs: domain root + all OUs + AdminSDHolder
    target_dns = [base_dn]
    conn.search(
        search_base=base_dn,
        search_filter='(objectClass=organizationalUnit)',
        attributes=['distinguishedName'],
        paged_size=500,
    )
    for entry in conn.entries:
        target_dns.append(str(entry.entry_dn))

    # AdminSDHolder
    admin_sd_dn = f'CN=AdminSDHolder,CN=System,{base_dn}'
    target_dns.append(admin_sd_dn)

    log.info(f"Enumerating ACLs on {len(target_dns)} objects...")

    from ldap3 import SUBTREE, BASE
    SD_FLAGS_OID = '1.2.840.113556.1.4.801'

    for dn in target_dns:
        try:
            conn.search(
                search_base=dn,
                search_filter='(objectClass=*)',
                attributes=['nTSecurityDescriptor', 'name', 'objectClass'],
                search_scope='BASE',
                controls=[
                    (SD_FLAGS_OID, True, b'\x30\x03\x02\x01\x07')
                ],
            )
            if not conn.entries:
                continue

            entry = conn.entries[0]
            attrs = entry.entry_attributes_as_dict
            obj_name = str(safe_attr(attrs, 'name'))
            obj_class = safe_attr(attrs, 'objectClass')
            if isinstance(obj_class, list):
                obj_type = obj_class[-1] if obj_class else 'Unknown'
            else:
                obj_type = str(obj_class)

            sd_raw = safe_attr(attrs, 'nTSecurityDescriptor')
            if not sd_raw or isinstance(sd_raw, str):
                continue

            if isinstance(sd_raw, list):
                sd_raw = sd_raw[0]

            # Parse the Security Descriptor manually
            try:
                _parse_security_descriptor(sd_raw, obj_name, obj_type, dn, conn, base_dn, acls)
            except Exception as e:
                log.debug(f"Could not parse SD for {dn}: {e}")

        except Exception as e:
            log.debug(f"Error reading ACL for {dn}: {e}")

    save_phase_data(output_dir, 'acls', acls)
    log.info(f"Phase 7 complete: {len(acls)} ACEs enumerated")
    return acls


def _parse_security_descriptor(sd_bytes, obj_name, obj_type, dn, conn, base_dn, acls):
    """Parse a binary Windows Security Descriptor."""
    if len(sd_bytes) < 20:
        return

    # SECURITY_DESCRIPTOR header
    revision = sd_bytes[0]
    control = struct.unpack('<H', sd_bytes[2:4])[0]
    owner_offset = struct.unpack('<I', sd_bytes[4:8])[0]
    group_offset = struct.unpack('<I', sd_bytes[8:12])[0]
    sacl_offset = struct.unpack('<I', sd_bytes[12:16])[0]
    dacl_offset = struct.unpack('<I', sd_bytes[16:20])[0]

    # Owner SID
    owner_sid = ''
    if owner_offset > 0 and owner_offset < len(sd_bytes):
        owner_sid, _ = _parse_sid_from_bytes(sd_bytes, owner_offset)
    owner_name = _resolve_sid_name(conn, base_dn, owner_sid)

    # Parse DACL
    if dacl_offset == 0 or dacl_offset >= len(sd_bytes):
        return

    dacl = sd_bytes[dacl_offset:]
    if len(dacl) < 8:
        return

    acl_revision = dacl[0]
    acl_size = struct.unpack('<H', dacl[2:4])[0]
    ace_count = struct.unpack('<H', dacl[4:6])[0]

    offset = 8  # Start of first ACE
    for _ in range(min(ace_count, 200)):  # Limit to prevent runaway
        if offset + 4 > len(dacl):
            break

        ace_type = dacl[offset]
        ace_flags = dacl[offset + 1]
        ace_size = struct.unpack('<H', dacl[offset + 2:offset + 4])[0]

        if ace_size < 4 or offset + ace_size > len(dacl):
            break

        ace_data = dacl[offset:offset + ace_size]
        type_str = ACE_TYPE_MAP.get(ace_type, f'TYPE_{ace_type}')

        # Access mask
        if len(ace_data) >= 8:
            access_mask = struct.unpack('<I', ace_data[4:8])[0]
        else:
            access_mask = 0

        # Parse rights
        rights = []
        for bit, name in AD_RIGHTS.items():
            if access_mask & bit == bit and bit != 0:
                rights.append(name)
        if not rights:
            rights = [f'0x{access_mask:08X}']

        # Trustee SID
        if ace_type in (0x05, 0x06, 0x07):  # Object ACEs
            sid_offset_in_ace = 8
            obj_flags = struct.unpack('<I', ace_data[8:12])[0] if len(ace_data) > 12 else 0
            sid_offset_in_ace = 12
            if obj_flags & 1:  # ObjectType present
                sid_offset_in_ace += 16
            if obj_flags & 2:  # InheritedObjectType
                sid_offset_in_ace += 16
            if sid_offset_in_ace < len(ace_data):
                trustee_sid, _ = _parse_sid_from_bytes(ace_data, sid_offset_in_ace)
            else:
                trustee_sid = 'Unknown'
        else:
            if len(ace_data) > 8:
                trustee_sid, _ = _parse_sid_from_bytes(ace_data, 8)
            else:
                trustee_sid = 'Unknown'

        trustee_name = _resolve_sid_name(conn, base_dn, trustee_sid)

        # Inheritance
        inherited = bool(ace_flags & 0x10)
        access_control = 'Allow' if 'ALLOWED' in type_str else ('Deny' if 'DENIED' in type_str else 'Audit')

        acls.append({
            'name': obj_name,
            'type': obj_type,
            'objectTypeName': type_str,
            'inheritedObjectType': 'Inherited' if inherited else 'Explicit',
            'adRights': '; '.join(rights),
            'accessControl': access_control,
            'identityReference': trustee_name,
            'ownerName': owner_name,
            'distinguishedName': dn,
        })

        offset += ace_size


# ============================================================================
# Phase 8: GPO Enumeration
# ============================================================================
def phase_8_gpos(conn, base_dn, output_dir):
    """Enumerate domain GPOs."""
    print_phase_banner(8, 'GPO Enumeration')
    gpos = []

    conn.search(
        search_base=base_dn,
        search_filter='(objectClass=groupPolicyContainer)',
        attributes=GPO_ATTRIBUTES,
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
            search_filter='(objectClass=groupPolicyContainer)',
            attributes=GPO_ATTRIBUTES,
            paged_size=1000,
            paged_cookie=cookie,
        )
        entries.extend(conn.entries)
        try:
            cookie = conn.result['controls']['1.2.840.113556.1.4.319']['value']['cookie']
        except (KeyError, TypeError, IndexError):
            cookie = None

    log.info(f"Found {len(entries)} GPOs")

    for entry in entries:
        try:
            attrs = entry.entry_attributes_as_dict
            gpos.append({
                'displayName': str(safe_attr(attrs, 'displayName')),
                'name': str(safe_attr(attrs, 'name')),
                'whenCreated': format_dt(generalized_time_to_datetime(safe_attr(attrs, 'whenCreated'))),
                'whenChanged': format_dt(generalized_time_to_datetime(safe_attr(attrs, 'whenChanged'))),
                'distinguishedName': str(safe_attr(attrs, 'distinguishedName')),
                'filePath': str(safe_attr(attrs, 'gPCFileSysPath')),
            })
        except Exception as e:
            log.warning(f"Error processing GPO: {e}")

    save_phase_data(output_dir, 'gpos', gpos)
    log.info(f"Phase 8 complete: {len(gpos)} GPOs enumerated")
    return gpos
