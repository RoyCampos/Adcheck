# AD-Check: Active Directory Security Audit Tool

Enterprise-grade Active Directory security audit tool designed for **Kali Linux**.

## Prerequisites

```bash
pip3 install -r requirements.txt
```

Required: `ldap3`, `openpyxl`, `impacket`, `dnspython`

## Usage

```bash
# Full audit (all 13 phases)
python3 adcheck.py -dc <DC_IP> -d <DOMAIN> -u <USER> -p '<PASSWORD>'

# LDAPS connection
python3 adcheck.py -dc 10.0.0.1 -d contoso.local -u administrator -p 'P@ss!' --ldaps

# Specific phases only
python3 adcheck.py -dc 10.0.0.1 -d contoso.local -u admin -p 'P@ss!' --phases 1,2,3,12

# Custom output directory
python3 adcheck.py -dc 10.0.0.1 -d contoso.local -u admin -p 'P@ss!' -o /tmp/audit
```

## Phases

| Phase | Description |
|-------|-------------|
| 0 | Credential Validation & DC Discovery |
| 1 | User Accounts Audit (UAC, Kerberos, delegation, SID history) |
| 2 | Computer Accounts Audit (delegation, OS, inactivity) |
| 3 | Privileged Groups Identification (12 built-in groups) |
| 4 | Group Membership Enumeration |
| 5 | Groups Enumeration |
| 6 | OU Enumeration |
| 7 | ACL Enumeration (Security Descriptor parsing) |
| 8 | GPO Enumeration |
| 9 | Domain Controllers Audit (FSMO, SMB version/signing) |
| 10 | DNS Records Enumeration |
| 11 | Default Password Policy |
| 12 | Excel Report Generation (14 sheets) |

## Output

- `output/ADCheck_<domain>_<timestamp>.md` — Full Markdown report
- `output/adcheck_<timestamp>.log` — Detailed log file
- `output/phase_*.json` — Intermediate JSON data per phase (crash resilience)

## Excel Sheets

Resumen Auditoría, Usuarios, Miembros de Grupo, Grupos, OUs, ACLs, Computadoras, Política Contraseñas, GPOs, Controladores Dominio, Registros DNS, Grupos Privilegiados, SO Sin Soporte, Alertas Usuarios
