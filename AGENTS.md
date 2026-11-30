# Agent Notes — xSecurityCenter

## Pending Security Fixes
- **Verify downloaded installers before elevated execution**: In `src/Services/DriverStoreAndInstallService.cs`, enforce `https://`-only URLs for remote driver downloads and require either a matching SHA-256 hash or a verified Windows Authenticode signature (`WinVerifyTrust` / valid certificate chain) before launching any downloaded `.exe` or `.msi` installer as Administrator.
