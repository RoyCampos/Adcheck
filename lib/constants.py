#!/usr/bin/env python3
"""
AD-Check Constants Module
All static constants, flag mappings, and reference data.
"""

# ============================================================================
# UserAccountControl Flags (MS-ADTS 2.2.16)
# ============================================================================
UAC_FLAGS = {
    0x00000001: 'SCRIPT',
    0x00000002: 'ACCOUNTDISABLE',
    0x00000008: 'HOMEDIR_REQUIRED',
    0x00000010: 'LOCKOUT',
    0x00000020: 'PASSWD_NOTREQD',
    0x00000040: 'PASSWD_CANT_CHANGE',
    0x00000080: 'ENCRYPTED_TEXT_PWD_ALLOWED',
    0x00000100: 'TEMP_DUPLICATE_ACCOUNT',
    0x00000200: 'NORMAL_ACCOUNT',
    0x00000800: 'INTERDOMAIN_TRUST_ACCOUNT',
    0x00001000: 'WORKSTATION_TRUST_ACCOUNT',
    0x00002000: 'SERVER_TRUST_ACCOUNT',
    0x00010000: 'DONT_EXPIRE_PASSWORD',
    0x00020000: 'MNS_LOGON_ACCOUNT',
    0x00040000: 'SMARTCARD_REQUIRED',
    0x00080000: 'TRUSTED_FOR_DELEGATION',
    0x00100000: 'NOT_DELEGATED',
    0x00200000: 'USE_DES_KEY_ONLY',
    0x00400000: 'DONT_REQ_PREAUTH',
    0x00800000: 'PASSWORD_EXPIRED',
    0x01000000: 'TRUSTED_TO_AUTH_FOR_DELEGATION',
    0x04000000: 'PARTIAL_SECRETS_ACCOUNT',
}

# ============================================================================
# Kerberos Encryption Types (msDS-SupportedEncryptionTypes)
# ============================================================================
ENC_TYPE_FLAGS = {
    0x01: 'DES_CBC_CRC',
    0x02: 'DES_CBC_MD5',
    0x04: 'RC4_HMAC',
    0x08: 'AES128_CTS_HMAC_SHA1',
    0x10: 'AES256_CTS_HMAC_SHA1',
}

# ============================================================================
# Group Type Flags
# ============================================================================
GROUP_TYPE_MAP = {
    2: ('Global', 'Distribution'),
    4: ('Domain Local', 'Distribution'),
    8: ('Universal', 'Distribution'),
    -2147483646: ('Global', 'Security'),
    -2147483644: ('Domain Local', 'Security'),
    -2147483640: ('Universal', 'Security'),
    -2147483643: ('Builtin', 'Security'),
}

# ============================================================================
# Privileged Groups (by SID suffix or well-known name)
# ============================================================================
PRIVILEGED_GROUPS = [
    {'rid': '544',  'builtin': True,  'name_en': 'Administrators',              'name_es': 'Administradores'},
    {'rid': '519',  'builtin': False, 'name_en': 'Enterprise Admins',           'name_es': 'Administradores de Empresa'},
    {'rid': '517',  'builtin': False, 'name_en': 'Cert Publishers',             'name_es': 'Publicadores de Certificados'},
    {'rid': '551',  'builtin': True,  'name_en': 'Backup Operators',            'name_es': 'Operadores de Backup'},
    {'rid': '518',  'builtin': False, 'name_en': 'Schema Admins',               'name_es': 'Administradores de Esquema'},
    {'rid': '557',  'builtin': True,  'name_en': 'Incoming Forest Trust Builders', 'name_es': 'Constructores de Confianza de Bosque Entrante'},
    {'rid': '527',  'builtin': False, 'name_en': 'Enterprise Key Admins',       'name_es': 'Administradores de Claves de Empresa'},
    {'rid': '549',  'builtin': True,  'name_en': 'Server Operators',            'name_es': 'Operadores de Servidor'},
    {'rid': '550',  'builtin': True,  'name_en': 'Print Operators',             'name_es': 'Operadores de Impresión'},
    {'rid': None,   'builtin': False, 'name_en': 'DnsAdmins',                   'name_es': 'Administradores de DNS'},
    {'rid': '548',  'builtin': True,  'name_en': 'Account Operators',           'name_es': 'Operadores de Cuenta'},
    {'rid': '512',  'builtin': False, 'name_en': 'Domain Admins',               'name_es': 'Administradores de Dominio'},
]

# ============================================================================
# Unsupported Operating Systems
# ============================================================================
UNSUPPORTED_OS_PATTERNS = [
    'Windows NT',
    'Windows 2000',
    'Windows XP',
    'Windows Server 2003',
    'Windows Vista',
    'Windows Server 2008',
    'Windows 7',
    'Windows 8',
    'Windows 8.1',
    'Windows Server 2012',
    'Windows Server 2012 R2',
    'Windows 10' # Versions before 22H2 are EOL, flagged for review
]

# ============================================================================
# AD Rights Mapping for ACL parsing
# ============================================================================
AD_RIGHTS = {
    0x00000001: 'CreateChild',
    0x00000002: 'DeleteChild',
    0x00000004: 'ListChildren',
    0x00000008: 'Self',
    0x00000010: 'ReadProperty',
    0x00000020: 'WriteProperty',
    0x00000040: 'DeleteTree',
    0x00000080: 'ListObject',
    0x00000100: 'ExtendedRight',
    0x00010000: 'Delete',
    0x00020000: 'ReadDACL',
    0x00040000: 'WriteDACL',
    0x00080000: 'WriteOwner',
    0x000F01FF: 'GenericAll',
    0x00020094: 'GenericRead',
    0x00020028: 'GenericWrite',
    0x00020004: 'GenericExecute',
}

ACE_TYPE_MAP = {
    0x00: 'ACCESS_ALLOWED',
    0x01: 'ACCESS_DENIED',
    0x02: 'SYSTEM_AUDIT',
    0x05: 'ACCESS_ALLOWED_OBJECT',
    0x06: 'ACCESS_DENIED_OBJECT',
    0x07: 'SYSTEM_AUDIT_OBJECT',
}

# ============================================================================
# LDAP Attributes — User objects
# ============================================================================
USER_ATTRIBUTES = [
    'sAMAccountName', 'displayName', 'userAccountControl', 'pwdLastSet',
    'lastLogonTimestamp', 'whenCreated', 'whenChanged', 'distinguishedName',
    'mail', 'homeDirectory', 'profilePath', 'scriptPath', 'accountExpires',
    'primaryGroupID', 'objectSid', 'sIDHistory', 'description',
    'logonWorkstation', 'adminCount', 'msDS-AllowedToDelegateTo',
    'msDS-SupportedEncryptionTypes', 'lockoutTime', 'cn',
    'msDS-AllowedToActOnBehalfOfOtherIdentity',
]

# ============================================================================
# LDAP Attributes — Computer objects
# ============================================================================
COMPUTER_ATTRIBUTES = [
    'name', 'dNSHostName', 'userAccountControl', 'operatingSystem',
    'operatingSystemVersion', 'lastLogonTimestamp', 'pwdLastSet',
    'whenCreated', 'whenChanged', 'distinguishedName', 'primaryGroupID',
    'objectSid', 'sIDHistory', 'description', 'sAMAccountName',
    'msDS-AllowedToDelegateTo', 'msDS-SupportedEncryptionTypes',
    'msDS-AllowedToActOnBehalfOfOtherIdentity',
]

# ============================================================================
# LDAP Attributes — Group objects
# ============================================================================
GROUP_ATTRIBUTES = [
    'name', 'adminCount', 'groupType', 'managedBy', 'objectSid',
    'sIDHistory', 'description', 'whenCreated', 'whenChanged',
    'distinguishedName', 'member', 'cn',
]

# ============================================================================
# LDAP Attributes — OU objects
# ============================================================================
OU_ATTRIBUTES = [
    'name', 'description', 'whenCreated', 'whenChanged',
    'distinguishedName', 'gPLink', 'gPOptions',
]

# ============================================================================
# LDAP Attributes — GPO objects
# ============================================================================
GPO_ATTRIBUTES = [
    'displayName', 'name', 'whenCreated', 'whenChanged',
    'distinguishedName', 'gPCFileSysPath',
]

# ============================================================================
# LDAP Attributes — DNS records
# ============================================================================
DNS_ATTRIBUTES = [
    'name', 'dnsRecord', 'dNSTombstoned', 'dc',
    'whenCreated', 'whenChanged', 'showInAdvancedViewOnly',
    'distinguishedName',
]

# ============================================================================
# Windows FILETIME epoch offset (100-nanosecond intervals from 1601 to 1970)
# ============================================================================
FILETIME_EPOCH_DIFF = 116444736000000000

# ============================================================================
# Banner
# ============================================================================
BANNER = r"""
    ___    ____       ________              __  
   /   |  / __ \     / ____/ /_  ___  _____/ /__
  / /| | / / / /    / /   / __ \/ _ \/ ___/ //_/
 / ___ |/ /_/ /    / /___/ / / /  __/ /__/ ,<   
/_/  |_/_____/     \____/_/ /_/\___/\___/_/|_|  
                                                 
  Active Directory Security Audit Tool v2.0
  Enterprise-Grade | Kali Linux Edition
  by 0xpRc
"""
