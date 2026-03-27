#!/usr/bin/env python3
"""
██████████████████████████████████████████████████████████████████████████
 AD-Check: Active Directory Security Audit Tool v2.0
 Enterprise-Grade | Kali Linux Edition
 
 Usage:
   python3 adcheck.py -dc <DC_IP> -d <DOMAIN> -u <USER> -p <PASS>
   python3 adcheck.py -dc 10.0.0.1 -d yellowhak.local -u admin -p 'P@ss!' --ldaps
   python3 adcheck.py -dc 10.0.0.1 -d yellowhak.local -u admin -p 'P@ss!' --phases 1,2,3
██████████████████████████████████████████████████████████████████████████
"""

import os
import sys
import time
import argparse
import logging
from datetime import datetime

from ldap3 import Server, Connection, ALL, NTLM, SASL, KERBEROS, SUBTREE, Tls
import ssl

from lib.constants import BANNER
from lib.utils import (
    setup_logging, sid_to_str, save_phase_data, load_phase_data,
    print_phase_banner, print_summary_table, Colors,
)
from lib.phases_identity import phase_1_users, phase_2_computers, phase_11_password_policy
from lib.phases_structure import (
    phase_3_privileged_groups, phase_4_group_members, phase_5_groups,
    phase_6_ous, phase_7_acls, phase_8_gpos,
)
from lib.phases_infra import phase_9_domain_controllers, phase_10_dns_records
from lib.report import generate_markdown_report


class ADCheck:
    """Active Directory Security Auditor — Main Orchestrator."""

    PHASE_MAP = {
        0: ('Credential Validation & DC Discovery', '_phase_0'),
        1: ('User Accounts Audit', '_phase_1'),
        2: ('Computer Accounts Audit', '_phase_2'),
        3: ('Privileged Groups Identification', '_phase_3'),
        4: ('Group Membership Enumeration', '_phase_4'),
        5: ('Groups Enumeration', '_phase_5'),
        6: ('OU Enumeration', '_phase_6'),
        7: ('ACL Enumeration', '_phase_7'),
        8: ('GPO Enumeration', '_phase_8'),
        9: ('Domain Controllers Audit', '_phase_9'),
        10: ('DNS Records Enumeration', '_phase_10'),
        11: ('Default Password Policy', '_phase_11'),
        12: ('Markdown Report Generation', '_phase_12'),
    }

    def __init__(self, args):
        self.dc_host = args.dc
        self.domain = args.domain
        self.username = args.username
        self.password = args.password
        self.use_ldaps = args.ldaps
        self.use_kerberos = args.kerberos
        self.phases = args.phases
        self.output_dir = args.output
        self.log = None
        self.conn = None
        self.base_dn = None
        self.config_dn = None
        self.domain_sid = None
        self.data = {}
        self.start_time = None

    def run(self):
        """Execute all requested phases."""
        self.start_time = time.time()
        print(f"{Colors.CYAN}{BANNER}{Colors.RESET}")

        # Setup
        os.makedirs(self.output_dir, exist_ok=True)
        self.log = setup_logging(self.output_dir)
        self.log.info(f"AD-Check started at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        self.log.info(f"Target DC: {self.dc_host} | Domain: {self.domain}")
        self.log.info(f"Output directory: {os.path.abspath(self.output_dir)}")

        # Determine phases to run
        if self.phases:
            phase_list = sorted(set(int(p) for p in self.phases.split(',')))
            # Always run phase 0 first
            if 0 not in phase_list:
                phase_list.insert(0, 0)
        else:
            phase_list = list(range(13))  # All phases

        self.log.info(f"Phases to execute: {phase_list}")

        # Execute phases
        for phase_num in phase_list:
            if phase_num not in self.PHASE_MAP:
                self.log.warning(f"Unknown phase: {phase_num}, skipping")
                continue

            phase_name, method_name = self.PHASE_MAP[phase_num]
            method = getattr(self, method_name, None)
            if not method:
                self.log.error(f"Phase {phase_num} method not found")
                continue

            try:
                method()
            except KeyboardInterrupt:
                self.log.warning("\n⚠ Interrupted by user. Saving partial results...")
                self._save_partial_results()
                sys.exit(1)
            except Exception as e:
                self.log.error(f"Phase {phase_num} ({phase_name}) failed: {e}")
                self.log.debug(f"Traceback:", exc_info=True)
                continue

        # Final summary
        elapsed = time.time() - self.start_time
        self.log.info(f"\n{'═' * 60}")
        self.log.info(f"{Colors.GREEN}✓ AD-Check completed in {elapsed:.1f}s{Colors.RESET}")
        self.log.info(f"  Output: {os.path.abspath(self.output_dir)}")
        self.log.info(f"{'═' * 60}")

    # ========================================================================
    # Phase 0: Credential Validation & DC Discovery
    # ========================================================================
    def _phase_0(self):
        print_phase_banner(0, 'Credential Validation & DC Discovery')

        # Build base DN from domain
        self.base_dn = ','.join(f'DC={p}' for p in self.domain.split('.'))
        self.log.info(f"Base DN: {self.base_dn}")

        # Configure TLS if LDAPS
        port = 636 if self.use_ldaps else 389
        tls_config = None
        if self.use_ldaps:
            tls_config = Tls(validate=ssl.CERT_NONE, version=ssl.PROTOCOL_TLSv1_2)
            self.log.info("Using LDAPS (port 636)")
        else:
            self.log.info("Using LDAP (port 389)")

        # Create server
        server = Server(
            self.dc_host,
            port=port,
            use_ssl=self.use_ldaps,
            tls=tls_config,
            get_info=ALL,
            connect_timeout=15,
        )

        # Build credentials
        if '\\' in self.username:
            user_string = self.username
        else:
            domain_short = self.domain.split('.')[0].upper()
            user_string = f'{domain_short}\\{self.username}'

        self.log.info(f"Authenticating as: {user_string}")

        # Connect
        try:
            self.conn = Connection(
                server,
                user=user_string,
                password=self.password,
                authentication=NTLM,
                auto_bind=True,
                raise_exceptions=True,
                receive_timeout=30,
            )
        except Exception as e:
            self.log.critical(f"{Colors.RED}✗ Authentication FAILED: {e}{Colors.RESET}")
            self.log.critical("  Check: DC host reachability, credentials, domain name")
            sys.exit(1)

        self.log.info(f"{Colors.GREEN}✓ Authentication successful!{Colors.RESET}")
        self.log.info(f"  Bound to: {self.conn.server.host}:{self.conn.server.port}")

        # Get server info
        if server.info:
            self.log.info(f"  Server: {server.info.other.get('ldapServiceName', [''])[0] if server.info.other else ''}")
            naming_contexts = server.info.naming_contexts if server.info.naming_contexts else []
            for nc in naming_contexts:
                self.log.debug(f"  Naming Context: {nc}")
                if str(nc).upper().startswith('CN=CONFIGURATION'):
                    self.config_dn = str(nc)

        if not self.config_dn:
            self.config_dn = f'CN=Configuration,{self.base_dn}'

        # Get domain SID
        self.conn.search(
            search_base=self.base_dn,
            search_filter='(objectClass=domain)',
            attributes=['objectSid'],
            search_scope='BASE',
        )
        if self.conn.entries:
            raw_sid = self.conn.entries[0].entry_attributes_as_dict.get('objectSid')
            if raw_sid:
                sid_val = raw_sid[0] if isinstance(raw_sid, list) else raw_sid
                self.domain_sid = sid_to_str(sid_val)
                self.log.info(f"  Domain SID: {self.domain_sid}")

        self.log.info(f"{Colors.GREEN}✓ Phase 0 complete — ready to audit{Colors.RESET}")

    # ========================================================================
    # Phase Wrappers
    # ========================================================================
    def _phase_1(self):
        result = phase_1_users(self.conn, self.base_dn, self.output_dir)
        self.data['users'] = result['users']
        self.data['user_alerts'] = result['alerts']

    def _phase_2(self):
        result = phase_2_computers(self.conn, self.base_dn, self.output_dir)
        self.data['computers'] = result['computers']
        self.data['computer_alerts'] = result['alerts']

    def _phase_3(self):
        if not self.domain_sid:
            self.log.warning("Domain SID not available, some groups may not be found")
        result = phase_3_privileged_groups(
            self.conn, self.base_dn, self.domain_sid or '', self.output_dir
        )
        self.data['privileged_groups'] = result

    def _phase_4(self):
        result = phase_4_group_members(self.conn, self.base_dn, self.output_dir)
        self.data['group_members'] = result

    def _phase_5(self):
        result = phase_5_groups(self.conn, self.base_dn, self.output_dir)
        self.data['groups'] = result

    def _phase_6(self):
        result = phase_6_ous(self.conn, self.base_dn, self.output_dir)
        self.data['ous'] = result

    def _phase_7(self):
        result = phase_7_acls(self.conn, self.base_dn, self.output_dir)
        self.data['acls'] = result

    def _phase_8(self):
        result = phase_8_gpos(self.conn, self.base_dn, self.output_dir)
        self.data['gpos'] = result

    def _phase_9(self):
        result = phase_9_domain_controllers(
            self.conn, self.base_dn, self.config_dn, self.output_dir
        )
        self.data['domain_controllers'] = result

    def _phase_10(self):
        result = phase_10_dns_records(self.conn, self.base_dn, self.output_dir)
        self.data['dns_records'] = result

    def _phase_11(self):
        result = phase_11_password_policy(self.conn, self.base_dn, self.output_dir)
        self.data['password_policy'] = result

    def _phase_12(self):
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        domain_short = self.domain.split('.')[0]
        md_path = os.path.join(
            self.output_dir, f'ADCheck_{domain_short}_{timestamp}.md'
        )
        generate_markdown_report(self.data, md_path)

    def _save_partial_results(self):
        """Save whatever data we have so far."""
        if self.data:
            try:
                timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
                domain_short = self.domain.split('.')[0]
                md_path = os.path.join(
                    self.output_dir, f'ADCheck_{domain_short}_{timestamp}_PARTIAL.md'
                )
                generate_markdown_report(self.data, md_path)
            except Exception as e:
                self.log.error(f"Could not save partial results: {e}")


def main():
    parser = argparse.ArgumentParser(
        description='AD-Check: Active Directory Security Audit Tool',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Full audit
  python3 adcheck.py -dc 10.0.0.1 -d yellowhak.local -u administrator -p 'P@ssw0rd!'

  # LDAPS connection
  python3 adcheck.py -dc 10.0.0.1 -d yellowhak.local -u admin -p 'P@ss!' --ldaps

  # Run specific phases only
  python3 adcheck.py -dc 10.0.0.1 -d yellowhak.local -u admin -p 'P@ss!' --phases 1,2,3,12

  # Custom output directory
  python3 adcheck.py -dc 10.0.0.1 -d yellowhak.local -u admin -p 'P@ss!' -o /tmp/audit

Phases:
   0  Credential Validation & DC Discovery
   1  User Accounts Audit
   2  Computer Accounts Audit
   3  Privileged Groups Identification
   4  Group Membership Enumeration
   5  Groups Enumeration
   6  OU Enumeration
   7  ACL Enumeration
   8  GPO Enumeration
   9  Domain Controllers Audit (SMB checks)
  10  DNS Records Enumeration
  11  Default Password Policy
  12  Markdown Report Generation
        """
    )

    parser.add_argument('-dc', '--dc', required=True,
                        help='Domain Controller IP or hostname')
    parser.add_argument('-d', '--domain', required=True,
                        help='Domain name (e.g., yellowhak.local)')
    parser.add_argument('-u', '--username', required=True,
                        help='Domain admin username')
    parser.add_argument('-p', '--password', required=True,
                        help='Password')
    parser.add_argument('--ldaps', action='store_true',
                        help='Use LDAPS (port 636) instead of LDAP (port 389)')
    parser.add_argument('--kerberos', action='store_true',
                        help='Use Kerberos authentication')
    parser.add_argument('--phases', type=str, default=None,
                        help='Comma-separated list of phases to run (e.g., 1,2,3,12)')
    parser.add_argument('-o', '--output', type=str, default='output',
                        help='Output directory (default: output)')

    args = parser.parse_args()

    auditor = ADCheck(args)
    auditor.run()


if __name__ == '__main__':
    main()
