# 🕵️‍♂️ AD-NetworkExposure-Scanner
**Network Exposure Analysis & Quarantine Automation Toolkit (Dark Cyber Edition)**  
by [Raffaele Fusco](https://www.linkedin.com/in/raffaelefusco/)  
License: [MIT](./LICENSE)

---

## 🌍 Overview
**AD-NetworkExposure-Scanner.ps1** is a PowerShell toolkit that scans internal networks, detects exposed services, calculates contextual risk, and generates local quarantine proposals — all visualized in a **Dark Cyber Dashboard**.

✅ Features:
- Multi-threaded network scan (TCP connect)
- Risk scoring (ports + AD role + whitelist)
- Dark HTML dashboard (Chart.js + heatmap)
- Local quarantine rules (`quarantine_rules.ps1` + rollback)
- No external APIs

---

## ⚙️ Usage
```powershell
# Dry run
.\AD-NetworkExposure-Scanner.ps1 -Target "192.168.31.0/24"

# Generate quarantine scripts (no execution)
.\AD-NetworkExposure-Scanner.ps1 -Target "192.168.31.0/24" -Apply

# Force execution
.\AD-NetworkExposure-Scanner.ps1 -Target "192.168.31.0/24" -Apply -Force
```

Outputs: `C:\Temp\ADNetworkExposureReport_<timestamp>`  
Includes: `exposure_findings.json`, `exposure_report.html`, `change_request.md`, `quarantine_rules.ps1`, `rollback_quarantine.ps1`.

---

## 📜 License
Distributed under the MIT License. See [LICENSE](./LICENSE).
