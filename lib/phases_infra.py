#!/usr/bin/env python3
"""
AD-Check Phases: Infrastructure Auditing
Phase 9: Domain Controllers | Phase 10: DNS Records
"""

import logging
import socket
import struct
from datetime import datetime, timezone

from .constants import DNS_ATTRIBUTES
from .utils import (
    generalized_time_to_datetime, format_dt, safe_attr, safe_int,
    resolve_ipv4, save_phase_data, print_phase_banner, print_summary_table, Colors,
)

log = logging.getLogger('adcheck')


# ============================================================================
# Phase 9: Domain Controllers Audit
# ============================================================================
def phase_9_domain_controllers(conn, base_dn, config_dn, output_dir):
    """Enumerate DCs and check SMB protocols."""
    print_phase_banner(9, 'Domain Controllers Audit')
    dcs = []

    # Find DCs via LDAP
    dc_filter = '(&(objectClass=computer)(userAccountControl:1.2.840.113556.1.4.803:=8192))'
    conn.search(
        search_base=base_dn,
        search_filter=dc_filter,
        attributes=[
            'name', 'dNSHostName', 'operatingSystem', 'operatingSystemVersion',
            'distinguishedName', 'sAMAccountName',
        ],
    )
    dc_entries = list(conn.entries)
    log.info(f"Found {len(dc_entries)} Domain Controllers")

    # Get FSMO role holders
    fsmo = _get_fsmo_roles(conn, base_dn, config_dn)

    # Get sites
    sites_map = _get_dc_sites(conn, config_dn)

    for entry in dc_entries:
        try:
            attrs = entry.entry_attributes_as_dict
            dc_name = str(safe_attr(attrs, 'name'))
            dns_hostname = str(safe_attr(attrs, 'dNSHostName'))
            ip = resolve_ipv4(dns_hostname)
            os_name = str(safe_attr(attrs, 'operatingSystem'))
            dn = str(safe_attr(attrs, 'distinguishedName'))

            # Site
            site = sites_map.get(dc_name.upper(), 'Unknown')

            # FSMO roles
            is_infra = dc_name in fsmo.get('infrastructure', [])
            is_naming = dc_name in fsmo.get('naming', [])
            is_schema = dc_name in fsmo.get('schema', [])
            is_rid = dc_name in fsmo.get('rid', [])
            is_pdc = dc_name in fsmo.get('pdc', [])

            # SMB checks
            smb_info = _check_smb(ip or dns_hostname)

            dc = {
                'domain': base_dn,
                'site': site,
                'name': dc_name,
                'ipv4': ip,
                'operatingSystem': os_name,
                'hostname': dns_hostname,
                'infrastructure': is_infra,
                'naming': is_naming,
                'schema': is_schema,
                'rid': is_rid,
                'pdc': is_pdc,
                'smbPortOpen': smb_info['port_open'],
                'smb1': smb_info['smb1'],
                'smb2': smb_info['smb2'],
                'smb3': smb_info['smb3'],
                'smbSigning': smb_info['signing'],
            }
            dcs.append(dc)

            roles = []
            if is_pdc: roles.append('PDC')
            if is_rid: roles.append('RID')
            if is_schema: roles.append('Schema')
            if is_naming: roles.append('Naming')
            if is_infra: roles.append('Infra')
            role_str = ', '.join(roles) if roles else '-'

            log.info(f"  {Colors.YELLOW}►{Colors.RESET} {dc_name:<25} {ip:<16} "
                     f"SMB:{Colors.GREEN if smb_info['port_open'] else Colors.RED}"
                     f"{'Open' if smb_info['port_open'] else 'Closed'}{Colors.RESET} "
                     f"Sign:{smb_info['signing']}  FSMO:[{role_str}]")

        except Exception as e:
            log.warning(f"Error processing DC: {e}")

    save_phase_data(output_dir, 'domain_controllers', dcs)
    log.info(f"Phase 9 complete: {len(dcs)} DCs audited")
    return dcs


def _get_fsmo_roles(conn, base_dn, config_dn):
    """Identify FSMO role holders."""
    fsmo = {'infrastructure': [], 'naming': [], 'schema': [], 'rid': [], 'pdc': []}

    role_dns = {
        'infrastructure': f'CN=Infrastructure,{base_dn}',
        'rid': f'CN=RID Manager$,CN=System,{base_dn}',
        'pdc': base_dn,
        'naming': config_dn if config_dn else f'CN=Partitions,CN=Configuration,{base_dn}',
    }

    for role, dn in role_dns.items():
        try:
            attr = 'fSMORoleOwner'
            conn.search(search_base=dn, search_filter='(objectClass=*)',
                        attributes=[attr], search_scope='BASE')
            if conn.entries:
                owner = str(safe_attr(conn.entries[0].entry_attributes_as_dict, attr))
                if owner:
                    # Extract DC name from NTDS Settings DN
                    parts = owner.split(',')
                    for p in parts:
                        if p.strip().upper().startswith('CN=') and 'NTDS' not in p.upper():
                            dc_name = p.strip()[3:]
                            fsmo[role].append(dc_name)
                            break
        except Exception as e:
            log.debug(f"Could not get FSMO {role}: {e}")

    # Schema master
    try:
        schema_dn = f'CN=Schema,CN=Configuration,{base_dn}'
        conn.search(search_base=schema_dn, search_filter='(objectClass=*)',
                    attributes=['fSMORoleOwner'], search_scope='BASE')
        if conn.entries:
            owner = str(safe_attr(conn.entries[0].entry_attributes_as_dict, 'fSMORoleOwner'))
            if owner:
                parts = owner.split(',')
                for p in parts:
                    if p.strip().upper().startswith('CN=') and 'NTDS' not in p.upper():
                        fsmo['schema'].append(p.strip()[3:])
                        break
    except Exception:
        pass

    return fsmo


def _get_dc_sites(conn, config_dn):
    """Map DC names to their AD sites."""
    sites_map = {}
    try:
        sites_base = f'CN=Sites,{config_dn}' if config_dn else None
        if not sites_base:
            return sites_map
        conn.search(
            search_base=sites_base,
            search_filter='(objectClass=server)',
            attributes=['cn', 'distinguishedName'],
        )
        for entry in conn.entries:
            cn = str(safe_attr(entry.entry_attributes_as_dict, 'cn'))
            dn = str(entry.entry_dn)
            # Extract site from DN: CN=server,CN=Servers,CN=SiteName,CN=Sites,...
            parts = dn.split(',')
            for i, p in enumerate(parts):
                if p.strip().upper() == 'CN=SITES' and i > 0:
                    site_name = parts[i - 1].strip()[3:]
                    sites_map[cn.upper()] = site_name
                    break
    except Exception as e:
        log.debug(f"Could not enumerate sites: {e}")
    return sites_map


def _check_smb(target):
    """Check SMB protocol versions and signing on a host."""
    result = {'port_open': False, 'smb1': False, 'smb2': False, 'smb3': False, 'signing': 'Unknown'}
    if not target:
        return result

    # Check port 445
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5)
        if sock.connect_ex((target, 445)) == 0:
            result['port_open'] = True
        sock.close()
    except Exception:
        return result

    if not result['port_open']:
        return result

    # Try impacket SMBConnection for detailed checks
    try:
        from impacket.smbconnection import SMBConnection
        smb = SMBConnection(target, target, timeout=10)
        try:
            smb.login('', '')  # Anonymous
        except Exception:
            pass

        dialect = smb.getDialect()
        if dialect == 0x0202:
            result['smb2'] = True
        elif dialect == 0x0210:
            result['smb2'] = True
        elif dialect == 0x0300:
            result['smb2'] = True
            result['smb3'] = True
        elif dialect == 0x0302:
            result['smb2'] = True
            result['smb3'] = True
        elif dialect == 0x0311:
            result['smb2'] = True
            result['smb3'] = True
        elif dialect <= 0x00FF:
            result['smb1'] = True

        result['signing'] = 'Required' if smb.isSigningRequired() else 'Not Required'
        smb.close()
    except ImportError:
        log.debug("impacket not available, falling back to socket SMB check")
        result = _check_smb_socket(target, result)
    except Exception as e:
        log.debug(f"SMB check failed for {target}: {e}")
        result = _check_smb_socket(target, result)

    return result


def _check_smb_socket(target, result):
    """Fallback SMB check using raw sockets (negotiate request)."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5)
        sock.connect((target, 445))

        # SMB1 Negotiate
        negotiate = (
            b'\x00\x00\x00\x54'  # NetBIOS header
            b'\xff\x53\x4d\x42'  # SMB1 magic
            b'\x72'              # Negotiate
            b'\x00\x00\x00\x00' # Status
            b'\x18'             # Flags
            b'\x01\x28'        # Flags2
            b'\x00\x00\x00\x00\x00\x00\x00\x00'  # Extra
            b'\x00\x00\x00\x00\x00\x00\x00\x00'  # Extra
            b'\x00\x00'         # TID
            b'\x00\x00'         # PID
            b'\x00\x00'         # UID
            b'\x00\x00'         # MID
            b'\x00'             # WordCount
            b'\x11\x00'         # ByteCount
            b'\x02\x4e\x54\x20\x4c\x4d\x20\x30\x2e\x31\x32\x00'  # NT LM 0.12
            b'\x02\x53\x4d\x42\x20\x32\x2e\x30\x30\x32\x00'      # SMB 2.002
        )
        sock.send(negotiate)
        resp = sock.recv(1024)

        if len(resp) > 4:
            if resp[4:8] == b'\xfeSMB':
                result['smb2'] = True
            elif resp[4:8] == b'\xffSMB':
                result['smb1'] = True
                # Check signing: SecurityMode in negotiate response
                if len(resp) > 39:
                    sec_mode = resp[39]
                    result['signing'] = 'Required' if (sec_mode & 0x08) else 'Not Required'

        sock.close()
    except Exception as e:
        log.debug(f"Socket SMB check failed: {e}")

    return result


# ============================================================================
# Phase 10: DNS Records Enumeration
# ============================================================================
def phase_10_dns_records(conn, base_dn, output_dir):
    """Enumerate AD-integrated DNS records."""
    print_phase_banner(10, 'DNS Records Enumeration')
    records = []

    # Build DomainDnsZones DN
    domain_parts = base_dn.split(',')
    dns_base = 'DC=DomainDnsZones,' + base_dn

    # First enumerate zones
    zone_filter = '(objectClass=dnsZone)'
    try:
        conn.search(
            search_base=f'CN=MicrosoftDNS,{dns_base}',
            search_filter=zone_filter,
            attributes=['name', 'distinguishedName'],
        )
        zones = [(str(safe_attr(e.entry_attributes_as_dict, 'name')),
                  str(e.entry_dn)) for e in conn.entries]
    except Exception as e:
        log.warning(f"Could not enumerate DNS zones from DomainDnsZones: {e}")
        # Fallback: try CN=MicrosoftDNS,CN=System
        try:
            conn.search(
                search_base=f'CN=MicrosoftDNS,CN=System,{base_dn}',
                search_filter=zone_filter,
                attributes=['name', 'distinguishedName'],
            )
            zones = [(str(safe_attr(e.entry_attributes_as_dict, 'name')),
                      str(e.entry_dn)) for e in conn.entries]
        except Exception as e2:
            log.warning(f"Could not enumerate DNS zones: {e2}")
            zones = []

    log.info(f"Found {len(zones)} DNS zones")

    for zone_name, zone_dn in zones:
        log.info(f"  Enumerating zone: {zone_name}")
        try:
            conn.search(
                search_base=zone_dn,
                search_filter='(objectClass=dnsNode)',
                attributes=DNS_ATTRIBUTES,
                paged_size=1000,
            )
            entries = list(conn.entries)

            try:
                cookie = conn.result['controls']['1.2.840.113556.1.4.319']['value']['cookie']
            except (KeyError, TypeError, IndexError):
                cookie = None
            while cookie:
                conn.search(
                    search_base=zone_dn,
                    search_filter='(objectClass=dnsNode)',
                    attributes=DNS_ATTRIBUTES,
                    paged_size=1000,
                    paged_cookie=cookie,
                )
                entries.extend(conn.entries)
                try:
                    cookie = conn.result['controls']['1.2.840.113556.1.4.319']['value']['cookie']
                except (KeyError, TypeError, IndexError):
                    cookie = None

            for entry in entries:
                try:
                    attrs = entry.entry_attributes_as_dict
                    node_name = str(safe_attr(attrs, 'name') or safe_attr(attrs, 'dc'))
                    dns_records_raw = safe_attr(attrs, 'dnsRecord')
                    when_created = format_dt(generalized_time_to_datetime(safe_attr(attrs, 'whenCreated')))
                    when_changed = format_dt(generalized_time_to_datetime(safe_attr(attrs, 'whenChanged')))
                    show_advanced = str(safe_attr(attrs, 'showInAdvancedViewOnly'))
                    dn = str(safe_attr(attrs, 'distinguishedName'))

                    # Parse binary DNS records
                    if isinstance(dns_records_raw, list):
                        for rec_bytes in dns_records_raw:
                            parsed = _parse_dns_record(rec_bytes)
                            records.append({
                                'zoneName': zone_name,
                                'name': node_name,
                                'recordType': parsed['type'],
                                'data': parsed['data'],
                                'ttl': parsed['ttl'],
                                'age': parsed['age'],
                                'timestamp': parsed['timestamp'],
                                'serial': parsed['serial'],
                                'whenCreated': when_created,
                                'whenChanged': when_changed,
                                'showInAdvancedViewOnly': show_advanced,
                                'distinguishedName': dn,
                            })
                    elif dns_records_raw:
                        parsed = _parse_dns_record(dns_records_raw)
                        records.append({
                            'zoneName': zone_name,
                            'name': node_name,
                            'recordType': parsed['type'],
                            'data': parsed['data'],
                            'ttl': parsed['ttl'],
                            'age': parsed['age'],
                            'timestamp': parsed['timestamp'],
                            'serial': parsed['serial'],
                            'whenCreated': when_created,
                            'whenChanged': when_changed,
                            'showInAdvancedViewOnly': show_advanced,
                            'distinguishedName': dn,
                        })
                except Exception as e:
                    log.debug(f"Error parsing DNS node: {e}")
        except Exception as e:
            log.warning(f"Error enumerating zone {zone_name}: {e}")

    save_phase_data(output_dir, 'dns_records', records)
    log.info(f"Phase 10 complete: {len(records)} DNS records enumerated")
    return records


# DNS Record Type mapping
DNS_RECORD_TYPES = {
    0x0000: 'ZERO', 0x0001: 'A', 0x0002: 'NS', 0x0005: 'CNAME',
    0x0006: 'SOA', 0x000C: 'PTR', 0x000F: 'MX', 0x0010: 'TXT',
    0x001C: 'AAAA', 0x0021: 'SRV', 0x0027: 'DNAME',
}


def _parse_dns_record(record_bytes):
    """Parse a binary AD DNS record."""
    result = {'type': 'Unknown', 'data': '', 'ttl': 0, 'age': 0, 'timestamp': '', 'serial': 0}

    if not record_bytes or not isinstance(record_bytes, bytes) or len(record_bytes) < 24:
        return result

    try:
        data_length = struct.unpack('<H', record_bytes[0:2])[0]
        record_type = struct.unpack('<H', record_bytes[2:4])[0]
        version = record_bytes[4]
        rank = record_bytes[5]
        flags = struct.unpack('<H', record_bytes[6:8])[0]
        serial = struct.unpack('<I', record_bytes[8:12])[0]
        ttl_raw = struct.unpack('>I', record_bytes[12:16])[0]
        reserved = struct.unpack('<I', record_bytes[16:20])[0]
        timestamp = struct.unpack('<I', record_bytes[20:24])[0]

        result['type'] = DNS_RECORD_TYPES.get(record_type, f'TYPE_{record_type}')
        result['ttl'] = ttl_raw
        result['serial'] = serial
        result['age'] = timestamp

        # Timestamp: hours since January 1, 1601
        if timestamp > 0:
            try:
                ts_seconds = timestamp * 3600
                epoch = datetime(1601, 1, 1, tzinfo=timezone.utc)
                from datetime import timedelta
                dt = epoch + timedelta(seconds=ts_seconds)
                result['timestamp'] = format_dt(dt)
            except Exception:
                result['timestamp'] = str(timestamp)

        # Parse record data
        data = record_bytes[24:24 + data_length] if len(record_bytes) >= 24 + data_length else b''

        if record_type == 0x0001 and len(data) >= 4:  # A record
            result['data'] = f'{data[0]}.{data[1]}.{data[2]}.{data[3]}'
        elif record_type == 0x001C and len(data) >= 16:  # AAAA
            result['data'] = socket.inet_ntop(socket.AF_INET6, data[:16])
        elif record_type == 0x0005:  # CNAME
            result['data'] = _parse_dns_name(data)
        elif record_type == 0x0002:  # NS
            result['data'] = _parse_dns_name(data)
        elif record_type == 0x000C:  # PTR
            result['data'] = _parse_dns_name(data)
        elif record_type == 0x000F and len(data) >= 2:  # MX
            preference = struct.unpack('<H', data[0:2])[0]
            name = _parse_dns_name(data[2:])
            result['data'] = f'{preference} {name}'
        elif record_type == 0x0021 and len(data) >= 6:  # SRV
            priority = struct.unpack('<H', data[0:2])[0]
            weight = struct.unpack('<H', data[2:4])[0]
            port = struct.unpack('<H', data[4:6])[0]
            name = _parse_dns_name(data[6:])
            result['data'] = f'{priority} {weight} {port} {name}'
        elif record_type == 0x0006 and len(data) >= 20:  # SOA
            result['data'] = '[SOA Record]'
        elif record_type == 0x0010:  # TXT
            result['data'] = data.decode('utf-8', errors='replace')
        else:
            result['data'] = data.hex() if data else ''

    except Exception as e:
        result['data'] = f'[Parse Error: {e}]'

    return result


def _parse_dns_name(data):
    """Parse a DNS name from wire format (length-prefixed labels)."""
    if not data:
        return ''
    labels = []
    i = 0
    while i < len(data):
        length = data[i]
        if length == 0:
            break
        i += 1
        if i + length > len(data):
            break
        labels.append(data[i:i + length].decode('utf-8', errors='replace'))
        i += length
    return '.'.join(labels) if labels else data.decode('utf-8', errors='replace')
