# xSecurityCenter

**xSecurityCenter is an all-in-one, always-on Windows security, privacy watchdog, offline network diagnostics, drive-health prediction, malware scanner, and system hardening suite.**

Styled with a unified Dark Gray + Warm Orange navigation-drawer interface, xSecurityCenter runs quietly in your Windows system tray so you can monitor VPN protection, diagnose broken networks offline, predict NVMe/SATA drive failures before data loss, scan for malware, manage drivers, and harden Windows from one native desktop hub.

---

## Why xSecurityCenter?

- **Windows maintenance is scattered across a dozen tools** — separate apps for antivirus scans, SMART drive checks, driver updates, debloating, power plans, and network repairs clutter your system.
- **Network outages break cloud-dependent troubleshooters** — when a VPN kill switch or static IP misconfiguration cuts internet access, you need offline diagnostics that actually fix adapters.
- **SSD and HDD failures strike without warning** — Windows does not alert you early when NVMe wear, media errors, or temperature trends indicate an imminent drive failure.
- **xSecurityCenter unifies every layer natively** — delivering always-on tray monitoring, direct kernel IOCTL drive telemetry, offline network recovery, ClamAV + heuristic scanning, and 12-point hardening in one fast .NET WPF app.

---

## Key Features

- **Always-On Tray Hub & `xPrivacyGuard` Watchdog** — Minimizes to the system tray on close, supports elevated logon startup (`--silent`), enforces single-instance activation, and continuously monitors `xPrivacyGuard` process and MASQUE tunnel health with one-click recovery alerts.
- **Offline Network Diagnostics & Dual-Adapter Static IP Troubleshooter** — Runs a 6-step local diagnostic suite with zero internet or AI required (physical NIC link & APIPA check, `xPrivacyGuard` tunnel/kill-switch check, gateway ping, DNS reachability, public IP routing, and DNS resolution), plus one-click **Apply Static IP to Both Adapters** (Ethernet & Wi-Fi) with automatic pre-change snapshot and one-click **Revert**, Flush DNS, Renew DHCP, Restart Adapters, and Winsock/TCP-IP reset.
- **Drive Sentinel (NVMe & SATA SMART Failure Prediction)** — Reads direct IOCTL NVMe health logs and SAT-12/SAT-16/ATA SMART telemetry, tracks wear-rate history and temperatures, correlates Windows storage event logs, and forecasts 30-day drive failure risk with proactive tray alerts.
- **Malware Scanner, Quarantine & 12-Point Security Hardening** — Combines ClamAV with PE/Heuristic/NTFS forensic analysis for Basic and Full system scans, live terminal output, SQLite scan cache and history, quarantine restore/delete, scheduled weekly scans (`/scheduled`), and a 12-point Windows security hardening audit and remediation engine.
- **Driver Manager & System Control Suite** — Dual-source driver updater (Windows Update WHQL, Microsoft Update Catalog, NVIDIA Live API, custom repositories), Driver Store cleanup, Telemetry & Appx debloating, real-time outbound TCP firewall monitor, hardware-aware Smart Power Plan enforcer (`powercfg`), and Explorer Context Menu, Startup, Installed Apps, and Win+X managers.

---

## How It Works

1. **Launch Quietly in the System Tray** — Start xSecurityCenter normally or at logon with `--silent` to keep background watchdogs active with minimal overhead.
2. **Monitor Health Continuously** — Background services track `xPrivacyGuard` tunnel state, NVMe/SATA SMART wear metrics, and active outbound TCP connections.
3. **Diagnose & Remediate in One Click** — Run offline 6-step network checks, apply or revert dual-adapter static IP presets, scan suspicious files with ClamAV + PE heuristics, or apply 12-point Windows hardening fixes.
4. **Maintain & Audit Safely** — Back up registry keys before changes, review SQLite scan history and driver update logs, and manage startup entries or telemetry settings from the navigation drawer.

---

## Privacy & Security

- **100% Local Execution & Zero Telemetry** — No vendor accounts, no analytics beacons, and no cloud dependencies for diagnostics, scanning, or hardening.
- **Reversible System Changes** — Automatic pre-change snapshots for network adapter configurations and registry backups let you roll back safely.
- **Direct Hardware & OS APIs** — Uses native Win32/IOCTL storage calls, `powercfg`, and local SQLite caching rather than opaque third-party wrappers.
- **Open & Auditable** — Licensed under GPL-3.0 with signed standalone Windows installer support.

---

## How It Compares

| Capability | Typical Windows Optimizer / AV Suites | xSecurityCenter |
|---|---|---|
| **Offline Network Recovery** | Generic troubleshooter requiring internet | 6-step offline diagnostics + one-click dual-adapter static IP snapshot & revert |
| **Drive Failure Prediction** | Basic pass/fail or third-party bloatware | Direct IOCTL NVMe/SATA SMART telemetry + 30-day wear-rate forecasting |
| **Malware & Hardening** | Nagware upsells & ad-filled dashboards | ClamAV + PE/NTFS forensics + 12-point Windows hardening with zero ads |
| **Privacy & Control** | Background telemetry & subscription locks | Always-on `xPrivacyGuard` watchdog, debloat, driver control & zero telemetry |

---

## Build & Package

Requires **.NET 8 SDK** on Windows. Run from the repository root:

```powershell
.\.build.ps1                   # Build Release & deploy to %LOCALAPPDATA%\xPrograms\xSecurityCenter
.\.build.ps1 -Clean -Run       # Clean rebuild, deploy, and launch GUI
.\.build-Installer.ps1         # Build standalone signed installer (xSecurityCenter-Setup.exe)
```

---

## License

Licensed under the **GNU General Public License v3.0**. See [LICENSE](LICENSE) for details.
