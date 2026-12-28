# TrustGate — External Security Assessment & Threat Intelligence Platform

A modular Flask security assessment platform implementing **20 integrated security features** backed by SQLite authentication, account security controls, automated remediation, and STIX 2.1 / TAXII 2.1 threat intelligence sharing.

## Implemented 20 Security Features

### Domain Intelligence (`/domain-intelligence`)
| # | Security Check | Tools Used | Module |
|---|----------------|------------|--------|
| 1 | Domain information and expiry | `python-whois`, Python | `tools/domain_info.py` |
| 2 | DNS records (`A`, `AAAA`, `MX`, `TXT`, `NS`, `CNAME`) | `dnspython` | `tools/dns_checker.py` |
| 3 | Subdomain discovery | `Subfinder` / `crt.sh` / `dnspython` | `tools/subdomain_checker.py` |
| 4 | IP address resolution & PTR | `socket`, `dnspython` | `tools/ip_resolver.py` |
| 5 | Open port scanning | `Nmap` / TCP socket | `tools/port_scanner.py` |
| 6 | Running services and versions | `Nmap` / banner probe | `tools/port_scanner.py` |

### Website & SSL/TLS Assessment (`/website-assessment`)
| # | Security Check | Tools Used | Module |
|---|----------------|------------|--------|
| 7 | SSL certificate validity | `ssl`, OpenSSL | `tools/ssl_tls_checker.py` |
| 8 | SSL certificate expiry | `ssl`, Python | `tools/ssl_tls_checker.py` |
| 9 | TLS version and configuration | `ssl` / OpenSSL | `tools/ssl_tls_checker.py` |
| 10 | HTTPS enforcement | `requests`, Python | `tools/web_checker.py` |
| 11 | Security headers | `requests` | `tools/web_checker.py` |
| 12 | Cookie security attributes | `requests` | `tools/web_checker.py` |
| 13 | Directory listing exposure | `requests` | `tools/web_checker.py` |

### Remediation, Threat Intelligence & Reporting
| # | Feature | Tools Used | Endpoint / Module |
|---|---------|------------|-------------------|
| 17 | Automatic security configuration fixes | Flask, Python | `/remediation`, `tools/remediation_engine.py` |
| 18 | Guided remediation recommendations | Python | `/remediation`, `tools/remediation_engine.py` |
| 20 | IP & domain threat intelligence validation | Python, STIX 2.1 | `/threat-intelligence`, `tools/threat_intel.py` |
| 21 | Threat indicator confidence scoring | Python | `/api/threat-intel/evaluate` |
| 22 | Trusted indicator allowlisting | SQLite, Python | `/api/threat-intel/allowlist` |
| 23 | Threat intelligence sharing | TAXII 2.1 | `/api/taxii/collections/trustgate/objects` |
| 24 | Security dashboard & reporting | Flask, HTML, CSS, JS | `/overview`, `/history-reports`, `/reports/<id>` |

*(Checks 14, 15, 16, and 19 marked `XXX` in the supervisor checklist are intentionally excluded.)*

## Authentication, Account Security & Settings
- Public landing page (`/landing`)
- Sign Up (`/register`), Sign In (`/login`), Forgot Password (`/forgot-password`), Reset Password (`/reset-password`), Email Verification (`/verify-email`)
- Settings (`/settings`): profile editing, avatar upload, dark/light theme, notification preferences, sign out, account deletion
- Account Security (`/account-security`): change password with strength check, TOTP 2FA setup, backup recovery codes, active device session management, login history

## Datasets (`datasets/`)
- `datasets/security_checks_20.csv` — catalog of the 20 active security checks and modules
- `datasets/sample_assessments.json` — exported Domain & Website assessment dataset
- `datasets/threat_intel_dataset.json` — allowlist and confidence-scoring STIX/TAXII evaluation dataset

## Quick Start (Windows PowerShell)

```powershell
cd C:\xampp\htdocs\Inventors\TrustGate
.\.venv\Scripts\activate
python app.py
```

Run tests:
```powershell
cd C:\xampp\htdocs\Inventors
TrustGate\.venv\Scripts\python.exe -m pytest TrustGate\tests -v
```
