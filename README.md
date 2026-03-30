# 🔍 ADSecurityAudit

A comprehensive, automated Active Directory security audit script.  
A single run produces a colour-coded HTML dashboard report, per-category CSV detail files, and a ZIP archive.

---

## 📸 Report Preview

```
AD Security Audit Report
─────────────────────────────────────────────────
  4 Critical  │  2 Warnings  │  847 Users  │  12 DCs
─────────────────────────────────────────────────
  ✅ Domain Overview
  🔑 Password Policy              → WARNING
  ⚠️  Password Not Required        → 3 accounts
  👑 Domain Admins                → 7 members
  📁 SYSVOL Executables           → CRITICAL
  ...
```

---

## ✨ Features

- **HTML Dashboard** — Risk-scored, colour-coded single-file report that opens directly in any browser
- **Automatic risk detection** — Critical / Warning / OK severity levels assigned automatically
- **16 audit categories** — Users, computers, GPOs, SYSVOL, trusts, DCs, privileged groups, and more
- **CSV + Text reports** — Separate, analysis-ready files for each category
- **ZIP archive** — All outputs compressed automatically at the end of each run
- **Forest-wide support** — Covers multiple domains within the same AD forest
- **Read-only** — Makes no changes to Active Directory

---

## 📋 Requirements

| Requirement | Detail |
|---|---|
| PowerShell | 5.1 or later (PowerShell 7+ supported) |
| ActiveDirectory module | Via RSAT or on a Domain Controller |
| GroupPolicy module | Required for GPO reports |
| Privileges | Domain Administrator |
| Location | Domain Controller or a domain-joined Windows machine |

---

## 🚀 Usage

### Basic (interactive prompts)
```powershell
.\Invoke-ADSecurityAudit.ps1
```

### With parameters
```powershell
.\Invoke-ADSecurityAudit.ps1 -DomainName "contoso.com" -AuditorName "John Smith"
```

### Delete raw files after archiving
```powershell
.\Invoke-ADSecurityAudit.ps1 -DomainName "contoso.com" -RemoveFilesAfterArchive
```

### Debug mode (pauses after each step)
```powershell
.\Invoke-ADSecurityAudit.ps1 -DomainName "contoso.com" -DebugMode
```

### Check execution policy before first run
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

---

## 📁 Output Structure

```
ADSecAudit-domain-timestamp.zip           <- Compressed archive of all outputs
└── ADSecAudit-domain-timestamp/
    ├── ADSecAudit-Report.html             <- Start here — main HTML dashboard
    ├── Reports/
    │   ├── 01-Domain-Overview.txt
    │   ├── 02-All-Users.csv
    │   ├── 03-PasswordPolicy.txt
    │   ├── 04-SYSVOL-Listing.csv
    │   ├── 05-SYSVOL-Executables.csv      <- Only created if executables found
    │   ├── 06-GPO-Summary.csv
    │   ├── 07-GPOReport.html / .xml
    │   ├── 08-Computers-All.csv
    │   ├── 09-Exchange.csv                <- Only created if Exchange exists
    │   ├── 10-adminCount-Objects.csv
    │   ├── 11-PrivilegedGroups-Summary.csv
    │   ├── 12..N-PrivGroup-*.csv          <- One file per non-empty privileged group
    │   ├── Disabled-Accounts.csv
    │   ├── PasswordNotRequired.csv
    │   ├── PasswordNeverExpires.csv
    │   ├── DNS-Partitions.csv
    │   ├── Sites-Subnets.csv
    │   ├── Trusts.csv
    │   └── DomainControllers.csv
    └── Logs/
        ├── Audit-Log-*.log                <- Concise operation log
        └── Audit-AllData-*.txt            <- Full raw AD data dump
```

---

## 🔎 Audit Coverage

| Category | What is collected |
|---|---|
| Domain Overview | Creation date, schema version, tombstone lifetime |
| User Accounts | All attributes, group memberships, last logon details |
| Password Policy | Complexity, length, lockout — benchmarked against NIST 800-63B |
| SYSVOL | Full file listing, executable file detection |
| Group Policy | GPO summary, full HTML/XML detail report |
| Computer Objects | OS version, SPNs, service accounts |
| Exchange | Exchange AD objects (if present) |
| adminCount | Objects with privileged history |
| Privileged Groups | Domain Admins, Enterprise Admins, Schema Admins + 9 more |
| Disabled Accounts | Accounts pending cleanup |
| Password Not Required | Accounts with the PASSWD_NOTREQD flag set |
| Password Never Expires | Accounts with non-expiring passwords |
| DNS Partitions | AD-integrated DNS application directory partitions |
| Sites and Subnets | AD Sites and Services configuration |
| Trust Relationships | Forest and domain trust details |
| Domain Controllers | FSMO roles, partition info, GC / RODC status |

---

## ⚠️ Important Notes

- This script is **read-only** — it makes no changes to Active Directory
- Generated reports contain **sensitive information** — store and transmit securely
- On large environments (10,000+ objects) runtime may be extended
- `Audit-AllData-*.txt` can grow to hundreds of MB on large domains

---

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.

---

## 🤝 Contributing

Pull requests and issues are welcome.  
For new feature requests, please open an issue first.  
Repo: `github.com/YOUR_USERNAME/ADSecurityAudit`
