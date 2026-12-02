using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using xDriverUpdater.Models;

namespace xDriverUpdater.Services;

/// <summary>
/// Enterprise-grade Windows Driver Store manager, backup/export utility,
/// System Restore Point creator, and safe package downloader/installer (pnputil / CAB / ZIP / EXE / MSI).
/// </summary>
public sealed class DriverStoreAndInstallService
{
    private const int MaxHttpsRedirects = 10;

    private static readonly HttpClient Http = new(new SocketsHttpHandler
    {
        AllowAutoRedirect = false
    })
    {
        Timeout = TimeSpan.FromMinutes(15)
    };

    static DriverStoreAndInstallService()
    {
        Http.DefaultRequestHeaders.UserAgent.ParseAdd("xDriverUpdater/1.0 (Windows NT 10.0; Win64; x64)");
    }

    public Task<List<DriverStorePackage>> EnumerateDriverStoreAsync(List<DriverDevice> activeDevices, CancellationToken ct = default)
    {
        return Task.Run(() =>
        {
            var packages = new List<DriverStorePackage>();
            var (exit, output) = RunProcess("pnputil.exe", "/enum-drivers");
            if (exit != 0 && string.IsNullOrWhiteSpace(output))
                return packages;

            var activeInfs = new HashSet<string>(
                activeDevices.Select(d => d.InfName).Where(n => !string.IsNullOrWhiteSpace(n)),
                StringComparer.OrdinalIgnoreCase);

            DriverStorePackage? current = null;
            foreach (var rawLine in output.Split('\n'))
            {
                ct.ThrowIfCancellationRequested();
                var line = rawLine.Trim();
                if (string.IsNullOrWhiteSpace(line))
                {
                    if (current != null && !string.IsNullOrWhiteSpace(current.PublishedName))
                    {
                        packages.Add(current);
                        current = null;
                    }
                    continue;
                }

                var idx = line.IndexOf(':');
                if (idx <= 0) continue;
                var key = line[..idx].Trim();
                var val = line[(idx + 1)..].Trim();

                if (key.Equals("Published Name", StringComparison.OrdinalIgnoreCase))
                {
                    if (current != null && !string.IsNullOrWhiteSpace(current.PublishedName))
                        packages.Add(current);
                    current = new DriverStorePackage { PublishedName = val };
                }
                else if (current != null)
                {
                    if (key.Equals("Original Name", StringComparison.OrdinalIgnoreCase))
                        current.OriginalName = val;
                    else if (key.Equals("Provider Name", StringComparison.OrdinalIgnoreCase))
                        current.ProviderName = val;
                    else if (key.Equals("Class Name", StringComparison.OrdinalIgnoreCase))
                        current.ClassName = val;
                    else if (key.Equals("Driver Version", StringComparison.OrdinalIgnoreCase))
                    {
                        // Format: "08/14/2026 32.0.15.6614"
                        var parts = val.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                        if (parts.Length >= 2)
                        {
                            if (DateTime.TryParse(parts[0], out var dt)) current.DriverDate = dt;
                            current.DriverVersion = parts[1];
                        }
                        else
                        {
                            current.DriverVersion = val;
                        }
                    }
                    else if (key.Equals("Signer Name", StringComparison.OrdinalIgnoreCase))
                        current.SignerName = val;
                }
            }

            if (current != null && !string.IsNullOrWhiteSpace(current.PublishedName))
                packages.Add(current);

            // Mark active and superseded (stale) packages
            foreach (var p in packages)
                p.IsInUse = activeInfs.Contains(p.PublishedName);

            foreach (var group in packages.GroupBy(p => $"{p.OriginalName}|{p.ProviderName}", StringComparer.OrdinalIgnoreCase))
            {
                var ordered = group
                    .OrderByDescending(p => p.IsInUse)
                    .ThenByDescending(p => p.DriverDate ?? DateTime.MinValue)
                    .ToList();

                for (int i = 1; i < ordered.Count; i++)
                {
                    if (!ordered[i].IsInUse)
                        ordered[i].IsSuperseded = true;
                }
            }

            return packages
                .OrderByDescending(p => p.IsSuperseded)
                .ThenBy(p => p.ClassName, StringComparer.OrdinalIgnoreCase)
                .ThenBy(p => p.ProviderName, StringComparer.OrdinalIgnoreCase)
                .ToList();
        }, ct);
    }

    public Task<(bool Success, string Message)> DeleteDriverStorePackageAsync(string publishedInfName, bool force = false)
    {
        return Task.Run(() =>
        {
            if (string.IsNullOrWhiteSpace(publishedInfName) || !publishedInfName.StartsWith("oem", StringComparison.OrdinalIgnoreCase))
                return (false, "Only third-party OEM INF packages (oem*.inf) can be removed.");

            var args = force
                ? $"/delete-driver {publishedInfName} /uninstall /force"
                : $"/delete-driver {publishedInfName}";
            var (exit, output) = RunProcess("pnputil.exe", args);
            return (exit == 0, output.Trim());
        });
    }

    public async Task<(int RemovedCount, List<(DriverStorePackage Package, string Error)> Failed)> DeleteStalePackagesAsync(
        IReadOnlyList<DriverStorePackage> stalePackages,
        Action<string>? log = null,
        IProgress<(int Completed, int Total, DriverStorePackage Current)>? progress = null,
        CancellationToken ct = default)
    {
        int removed = 0;
        var failed = new List<(DriverStorePackage Package, string Error)>();

        for (int i = 0; i < stalePackages.Count; i++)
        {
            ct.ThrowIfCancellationRequested();
            var pkg = stalePackages[i];
            progress?.Report((i, stalePackages.Count, pkg));

            if (pkg.IsInUse || !pkg.IsSuperseded)
            {
                failed.Add((pkg, "Skipped because package is not marked stale/inactive."));
                log?.Invoke($"[DriverStore] Skipped {pkg.PublishedName} ({pkg.OriginalName}): package is not stale/inactive.");
                continue;
            }

            var (ok, msg) = await DeleteDriverStorePackageAsync(pkg.PublishedName, force: false);
            var summary = string.IsNullOrWhiteSpace(msg)
                ? (ok ? "Deleted." : "pnputil failed.")
                : msg.Split('\n', StringSplitOptions.RemoveEmptyEntries).LastOrDefault()?.Trim() ?? msg;

            if (ok)
            {
                removed++;
                log?.Invoke($"[DriverStore] Deleted stale package {pkg.PublishedName} ({pkg.OriginalName}, v{pkg.DriverVersion}): {summary}");
            }
            else
            {
                failed.Add((pkg, summary));
                log?.Invoke($"[DriverStore] Failed to delete {pkg.PublishedName} ({pkg.OriginalName}): {summary}");
            }

            progress?.Report((i + 1, stalePackages.Count, pkg));
        }

        return (removed, failed);
    }

    public Task<(bool Success, string OutputFolder, string Message)> ExportAllDriversBackupAsync(
        string baseBackupDir,
        Action<string>? log = null,
        CancellationToken ct = default)
    {
        return Task.Run(() =>
        {
            var target = Path.Combine(baseBackupDir, $"FullBackup-{DateTime.Now:yyyyMMdd-HHmmss}");
            Directory.CreateDirectory(target);
            log?.Invoke($"[Backup] Exporting all third-party Windows drivers to {target}...");
            var (exit, output) = RunProcess("pnputil.exe", $"/export-driver * \"{target}\"");
            log?.Invoke($"[Backup] pnputil exited with code {exit}.");
            return (exit == 0, target, exit == 0 ? $"Backed up third-party drivers to {target}" : output.Trim());
        }, ct);
    }

    public Task<(bool Success, string OutputFolder, string Message)> ExportPortableOfflineDriverPackAsync(
        string destinationRoot,
        SystemProfile profile,
        List<DriverDevice> devices,
        Action<string>? log = null,
        CancellationToken ct = default)
    {
        return Task.Run(() =>
        {
            var packDir = Path.Combine(destinationRoot, $"xDriverPack-{SanitizeFileName(Environment.MachineName)}-{DateTime.Now:yyyyMMdd-HHmmss}");
            var driversDir = Path.Combine(packDir, "Drivers");
            Directory.CreateDirectory(driversDir);

            log?.Invoke($"[OfflinePack] Exporting all active third-party drivers to {driversDir}...");
            var (exit, output) = RunProcess("pnputil.exe", $"/export-driver * \"{driversDir}\"");
            if (exit != 0)
                return (false, packDir, $"Driver export failed (exit {exit}): {output.Trim()}");

            // Generate standalone offline restore script
            var scriptPath = Path.Combine(packDir, "install-all-drivers.ps1");
            var script = $@"Clear-Host
# xDriverUpdater Portable Offline Driver Pack
# Machine: {Environment.MachineName} | Platform: {profile.PlatformSummary}
# Created: {DateTime.Now:yyyy-MM-dd HH:mm:ss}
$ErrorActionPreference = 'Stop'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {{
    Write-Error 'Please run install-all-drivers.ps1 from an elevated (Administrator) PowerShell prompt.'
    exit 1
}}

$driversPath = Join-Path $PSScriptRoot 'Drivers'
if (-not (Test-Path $driversPath)) {{
    Write-Error ""Drivers folder not found: $driversPath""
    exit 1
}}

Write-Host 'Installing all offline drivers from portable pack...' -ForegroundColor Cyan
& pnputil.exe /add-driver ""$driversPath\*.inf"" /subdirs /install
$code = $LASTEXITCODE
if ($code -eq 0 -or $code -eq 3010 -or $code -eq 259) {{
    Write-Host ""Offline driver restore completed (exit code $code). Reboot if prompted."" -ForegroundColor Green
    exit 0
}}
Write-Error ""pnputil exited with code $code""
exit $code
";
            File.WriteAllText(scriptPath, script, Encoding.UTF8);

            // Generate README summary with hardware inventory
            var readmePath = Path.Combine(packDir, "PACK-INFO.txt");
            var infoSb = new StringBuilder();
            infoSb.AppendLine($"xDriverUpdater Portable Offline Driver Pack");
            infoSb.AppendLine($"Machine:  {Environment.MachineName}");
            infoSb.AppendLine($"Platform: {profile.PlatformSummary}");
            infoSb.AppendLine($"OS:       {profile.OsCaption} (Build {profile.OsBuild}, {profile.OsArch})");
            infoSb.AppendLine($"Created:  {DateTime.Now:yyyy-MM-dd HH:mm:ss}");
            infoSb.AppendLine();
            infoSb.AppendLine("HOW TO USE ON A FRESH WINDOWS INSTALL (100% OFFLINE):");
            infoSb.AppendLine("  1. Right-click install-all-drivers.ps1 -> Run with PowerShell (as Administrator), OR");
            infoSb.AppendLine("  2. Add this folder as a Custom Repository in xDriverUpdater.");
            infoSb.AppendLine();
            infoSb.AppendLine($"Exported OEM Devices ({devices.Count(d => d.InfName.StartsWith("oem", StringComparison.OrdinalIgnoreCase))}):");
            foreach (var d in devices.Where(d => d.InfName.StartsWith("oem", StringComparison.OrdinalIgnoreCase)))
                infoSb.AppendLine($"  - {d.DisplayName} | {d.DriverProvider} | v{d.DriverVersion} ({d.DriverDateText}) | {d.InfName}");
            File.WriteAllText(readmePath, infoSb.ToString(), Encoding.UTF8);

            log?.Invoke($"[OfflinePack] Portable Offline Driver Pack created at {packDir}");
            return (true, packDir, $"Portable Offline Driver Pack created at:\n{packDir}\n\nIncludes Drivers\\*, install-all-drivers.ps1, and PACK-INFO.txt.");
        }, ct);
    }

    public Task<(bool Success, string Message)> ExportSingleDriverBackupAsync(string publishedInfName, string baseBackupDir, Action<string>? log = null)
    {
        return Task.Run(() =>
        {
            if (string.IsNullOrWhiteSpace(publishedInfName) || !publishedInfName.StartsWith("oem", StringComparison.OrdinalIgnoreCase))
                return (true, "Inbox driver does not require OEM INF export.");

            var target = Path.Combine(baseBackupDir, $"Single-{Path.GetFileNameWithoutExtension(publishedInfName)}-{DateTime.Now:yyyyMMdd-HHmmss}");
            Directory.CreateDirectory(target);
            log?.Invoke($"[Backup] Exporting {publishedInfName} -> {target}");
            var (exit, output) = RunProcess("pnputil.exe", $"/export-driver {publishedInfName} \"{target}\"");
            return (exit == 0, exit == 0 ? $"Exported {publishedInfName} to {target}" : output.Trim());
        });
    }

    public Task<(bool Success, string Message)> CreateSystemRestorePointAsync(string description, Action<string>? log = null)
    {
        return Task.Run(() =>
        {
            log?.Invoke($"[Safety] Creating Windows System Restore Point: '{description}'...");
            var cmd = $"-NoProfile -ExecutionPolicy Bypass -Command \"Checkpoint-Computer -Description '{description.Replace("'", "")}' -RestorePointType MODIFY_SETTINGS\"";
            var (exit, output) = RunProcess("powershell.exe", cmd);
            if (exit == 0)
            {
                log?.Invoke("[Safety] System Restore Point created.");
                return (true, "System Restore Point created.");
            }

            // Windows enforces a 24-hour cooldown between restore points by default; treat gracefully
            log?.Invoke($"[Safety] Restore point skipped or cooldown active: {output.Trim()}");
            return (false, output.Trim());
        });
    }

    public async Task<(bool Success, bool RebootRequired, string Message)> InstallCandidateAsync(
        DriverUpdateCandidate candidate,
        DriverDevice? device,
        AppSettings settings,
        WindowsUpdateDriverService wuaService,
        Action<string>? log = null,
        IProgress<double>? progress = null,
        CancellationToken ct = default,
        bool silentMode = false)
    {
        // Browser-only portal link
        if (candidate.InstallerType.Equals("page", StringComparison.OrdinalIgnoreCase))
        {
            if (!TryValidateHttpsUrl(candidate.DownloadUrl, out _, out var pageUrlError))
            {
                log?.Invoke($"[Security] {pageUrlError}");
                return (false, false, pageUrlError);
            }
            OpenUrl(candidate.DownloadUrl);
            log?.Invoke($"[Open] Opened official vendor download page: {candidate.DownloadUrl}");
            return (true, false, "Opened official vendor download page in your browser.");
        }

        // Pre-install safety checks
        if (settings.BackupDriverBeforeInstall && device != null && !string.IsNullOrWhiteSpace(device.InfName))
        {
            await ExportSingleDriverBackupAsync(device.InfName, settings.BackupDirectory, log);
        }

        if (candidate.SourceKind == UpdateSourceKind.WindowsUpdate || candidate.InstallerType == "wua")
        {
            return await wuaService.DownloadAndInstallWuaUpdatesAsync(new List<DriverUpdateCandidate> { candidate }, log, ct);
        }

        if (candidate.InstallerType.Equals("local-inf", StringComparison.OrdinalIgnoreCase))
        {
            return await InstallLocalPackageAsync(candidate.DownloadUrl, log, ct);
        }

        // Resolve Microsoft Update Catalog direct .cab URL on demand
        var effectiveUrl = candidate.DownloadUrl;
        var effectiveType = (candidate.InstallerType ?? "").Trim().ToLowerInvariant();
        if (effectiveType == "ms-catalog-cab")
        {
            log?.Invoke($"[MS Catalog] Resolving direct WHQL .cab download URL for {candidate.CatalogUpdateGuid}...");
            var catalogSvc = new MicrosoftCatalogService();
            var cabUrl = await catalogSvc.ResolveCabDownloadUrlAsync(candidate.CatalogUpdateGuid, ct);
            if (string.IsNullOrWhiteSpace(cabUrl))
                return (false, false, "Could not resolve direct .cab URL from Microsoft Update Catalog. Use 'Open Download / Portal' to grab it manually.");
            effectiveUrl = cabUrl;
            effectiveType = "cab";
        }

        // Enforce HTTPS-only for all remote downloads
        if (!TryValidateHttpsUrl(effectiveUrl, out var validatedDownloadUri, out var urlError))
        {
            log?.Invoke($"[Security] {urlError}");
            return (false, false, urlError);
        }

        Directory.CreateDirectory(settings.DownloadCacheDirectory);
        var fileName = InferFileName(validatedDownloadUri!.AbsoluteUri, effectiveType);
        var localPath = Path.Combine(settings.DownloadCacheDirectory, $"{SanitizeFileName(candidate.Vendor)}-{SanitizeFileName(candidate.Version)}-{fileName}");

        log?.Invoke($"[Download] Downloading {candidate.Title} (v{candidate.Version}) from {validatedDownloadUri.AbsoluteUri}...");
        try
        {
            await DownloadFileWithProgressAsync(validatedDownloadUri.AbsoluteUri, localPath, progress, ct);
        }
        catch (InvalidOperationException ex)
        {
            log?.Invoke($"[Security] {ex.Message}");
            return (false, false, ex.Message);
        }
        log?.Invoke($"[Download] Saved to {localPath}");

        // SHA-256 checksum verification (mandatory failure if provided and invalid/mismatched)
        bool sha256Verified = false;
        if (!string.IsNullOrWhiteSpace(candidate.Sha256))
        {
            if (!TryNormalizeSha256(candidate.Sha256, out var expectedSha256))
            {
                TryDeleteFile(localPath);
                var err = $"Invalid expected SHA-256 checksum format ('{candidate.Sha256.Trim()}'). File deleted for safety.";
                log?.Invoke($"[Verify] {err}");
                return (false, false, err);
            }

            log?.Invoke("[Verify] Verifying SHA-256 checksum...");
            var actual = await ComputeSha256Async(localPath, ct);
            if (!actual.Equals(expectedSha256, StringComparison.OrdinalIgnoreCase))
            {
                TryDeleteFile(localPath);
                var err = $"SHA-256 mismatch! Expected {expectedSha256}, got {actual}. File deleted for safety.";
                log?.Invoke($"[Verify] {err}");
                return (false, false, err);
            }
            sha256Verified = true;
            log?.Invoke("[Verify] SHA-256 verified OK.");
        }

        // Install by type
        if (effectiveType is "inf-zip" or "cab")
        {
            return await InstallLocalPackageAsync(localPath, log, ct, targetDevice: device, allowDowngrade: !candidate.IsNewerThanInstalled);
        }

        if (effectiveType is "exe" or "msi")
        {
            var expectedExt = effectiveType == "msi" ? ".msi" : ".exe";
            if (!Path.GetExtension(localPath).Equals(expectedExt, StringComparison.OrdinalIgnoreCase))
            {
                TryDeleteFile(localPath);
                var extErr = $"Blocked installer execution: expected a {expectedExt} file for installer type '{effectiveType}'. File deleted for safety.";
                log?.Invoke($"[Verify] {extErr}");
                return (false, false, extErr);
            }

            if (!sha256Verified)
            {
                log?.Invoke("[Verify] No SHA-256 checksum provided; verifying Windows Authenticode signature before elevated execution...");
                var (sigValid, _, sigDetails) = VerifyAuthenticodeSignature(localPath);
                if (!sigValid)
                {
                    TryDeleteFile(localPath);
                    var err = $"Blocked unsigned/untrusted {effectiveType.ToUpperInvariant()} installer: no SHA-256 checksum was provided and {sigDetails} File deleted for safety.";
                    log?.Invoke($"[Verify] {err}");
                    return (false, false, err);
                }
                log?.Invoke($"[Verify] {sigDetails}");
            }

            var effectiveArgs = candidate.SilentArgs;
            if (silentMode && effectiveType == "msi" && string.IsNullOrWhiteSpace(effectiveArgs))
                effectiveArgs = "/qn /norestart";
            if (silentMode && effectiveType == "exe" && string.IsNullOrWhiteSpace(effectiveArgs))
                return (false, false, "Skipped EXE installer in silent mode because no silent arguments were defined.");

            log?.Invoke($"[Install] Launching vendor installer{(silentMode ? " (silent)" : "")}: {localPath} {effectiveArgs}");
            var psi = effectiveType == "msi"
                ? new ProcessStartInfo("msiexec.exe", $"/i \"{localPath}\" {effectiveArgs}")
                {
                    UseShellExecute = !silentMode,
                    CreateNoWindow = silentMode,
                    WindowStyle = silentMode ? ProcessWindowStyle.Hidden : ProcessWindowStyle.Normal
                }
                : new ProcessStartInfo(localPath, effectiveArgs)
                {
                    UseShellExecute = !silentMode,
                    CreateNoWindow = silentMode,
                    WindowStyle = silentMode ? ProcessWindowStyle.Hidden : ProcessWindowStyle.Normal
                };

            using var proc = Process.Start(psi);
            if (proc == null) return (false, false, "Failed to start vendor installer.");
            await proc.WaitForExitAsync(ct);
            bool ok = proc.ExitCode is 0 or 3010;
            bool reboot = proc.ExitCode == 3010;
            log?.Invoke($"[Install] Vendor installer exited with code {proc.ExitCode}.");
            return (ok, reboot, ok ? "Vendor installer completed." : $"Installer exited with code {proc.ExitCode}.");
        }

        return (false, false, $"Unsupported installer type: {effectiveType}");
    }

    public Task<(bool Success, bool RebootRequired, string Message)> InstallLocalPackageAsync(
        string fileOrFolderPath,
        Action<string>? log = null,
        CancellationToken ct = default,
        DriverDevice? targetDevice = null,
        bool allowDowngrade = true)
    {
        return Task.Run(() =>
        {
            if (Directory.Exists(fileOrFolderPath))
            {
                var preCheck = VerifyExtractedInfs(fileOrFolderPath, targetDevice, allowDowngrade, log);
                if (!preCheck.Ok)
                    return (false, false, preCheck.Message);

                log?.Invoke($"[PnPUtil] Staging & installing INF drivers in folder: {fileOrFolderPath}");
                var (exit, output) = RunProcess("pnputil.exe", $"/add-driver \"{Path.Combine(fileOrFolderPath, "*.inf")}\" /subdirs /install");
                log?.Invoke(output.Trim());
                return EvaluatePnpUtilInstallResult(exit, output);
            }

            if (!File.Exists(fileOrFolderPath))
                return (false, false, $"File not found: {fileOrFolderPath}");

            var ext = Path.GetExtension(fileOrFolderPath).ToLowerInvariant();
            if (ext == ".inf")
            {
                var preCheck = VerifySingleInf(fileOrFolderPath, targetDevice, allowDowngrade, log);
                if (!preCheck.Ok)
                    return (false, false, preCheck.Message);

                log?.Invoke($"[PnPUtil] Installing INF: {fileOrFolderPath}");
                var (exit, output) = RunProcess("pnputil.exe", $"/add-driver \"{fileOrFolderPath}\" /install");
                log?.Invoke(output.Trim());
                return EvaluatePnpUtilInstallResult(exit, output);
            }

            if (ext is ".zip" or ".cab")
            {
                var extractDir = Path.Combine(Path.GetTempPath(), "xDriverUpdater-Extract", Guid.NewGuid().ToString("N")[..8]);
                Directory.CreateDirectory(extractDir);
                try
                {
                    if (ext == ".zip")
                    {
                        log?.Invoke($"[Extract] Extracting ZIP archive to {extractDir}...");
                        ZipFile.ExtractToDirectory(fileOrFolderPath, extractDir, overwriteFiles: true);
                    }
                    else
                    {
                        log?.Invoke($"[Extract] Expanding CAB package to {extractDir}...");
                        var (expExit, expOut) = RunProcess("expand.exe", $"\"{fileOrFolderPath}\" -F:* \"{extractDir}\"");
                        if (expExit != 0)
                            return (false, false, $"CAB expansion failed: {expOut.Trim()}");
                    }

                    var preCheck = VerifyExtractedInfs(extractDir, targetDevice, allowDowngrade, log);
                    if (!preCheck.Ok)
                        return (false, false, preCheck.Message);

                    log?.Invoke($"[PnPUtil] Installing extracted INF driver(s)...");
                    var (exit, output) = RunProcess("pnputil.exe", $"/add-driver \"{Path.Combine(extractDir, "*.inf")}\" /subdirs /install");
                    log?.Invoke(output.Trim());
                    return EvaluatePnpUtilInstallResult(exit, output);
                }
                finally
                {
                    try { Directory.Delete(extractDir, true); } catch { }
                }
            }

            return (false, false, $"Unsupported file extension: {ext}. Expected .inf, .cab, .zip, or a driver folder.");
        }, ct);
    }

    private static (bool Ok, string Message) VerifyExtractedInfs(
        string folderPath,
        DriverDevice? targetDevice,
        bool allowDowngrade,
        Action<string>? log)
    {
        var infFiles = Directory.EnumerateFiles(folderPath, "*.inf", SearchOption.AllDirectories).Take(40).ToList();
        if (infFiles.Count == 0)
            return (false, "No .inf driver files were found inside the package.");

        if (targetDevice == null)
            return (true, $"Found {infFiles.Count} INF file(s).");

        var deviceHwids = targetDevice.HardwareIds
            .Concat(new[] { targetDevice.HardwareId })
            .Where(h => !string.IsNullOrWhiteSpace(h))
            .Select(h => h.Trim().ToUpperInvariant())
            .Distinct()
            .ToList();

        // Structured INF analysis: a hardware-ID match alone is not proof of a useful driver update.
        if (deviceHwids.Count > 0)
        {
            var analysis = InfPackageAnalyzer.AnalyzeFolder(folderPath, deviceHwids);
            log?.Invoke($"[Verify:INF] {analysis.Summary}");
            if (analysis.Class == InfPackageClass.NoOpMetadata)
                return (false, $"Not installed - informational/non-actionable package. {analysis.Summary}");
            if (analysis.Class == InfPackageClass.NotApplicable)
                return (false, $"Pre-install INF verification failed: {analysis.Summary}");
            if (analysis.Class == InfPackageClass.ManualReview)
                log?.Invoke("[Verify:INF] Warning: effective install operations could not be established; proceeding only because the package ships a payload or dependencies.");
        }

        bool anyHwidMatch = false;
        bool anyDateOk = false;
        DateTime? newestInfDate = null;
        string matchedInfSummary = "";

        bool hasRealInstalledDate = targetDevice.DriverDate.HasValue &&
            !(targetDevice.DriverDate.Value.Year == 2006 && targetDevice.DriverDate.Value.Month == 6 && targetDevice.DriverDate.Value.Day == 21);

        foreach (var inf in infFiles)
        {
            try
            {
                var content = File.ReadAllText(inf);
                var upper = content.ToUpperInvariant();
                var verMatch = Regex.Match(content, @"DriverVer\s*=\s*([0-9/\-]+)\s*,\s*([0-9\.]+)", RegexOptions.IgnoreCase);
                DateTime? infDate = verMatch.Success && DateTime.TryParse(verMatch.Groups[1].Value, out var parsed) ? parsed : null;
                var infVer = verMatch.Success ? verMatch.Groups[2].Value : "unknown";

                if (infDate.HasValue && (!newestInfDate.HasValue || infDate.Value > newestInfDate.Value))
                    newestInfDate = infDate;

                bool hwidHit = deviceHwids.Count == 0 || deviceHwids.Any(h =>
                {
                    // Match full HWID or base VEN+DEV / VID+PID token
                    if (upper.Contains(h)) return true;
                    var baseToken = Regex.Match(h, @"(?:PCI|USB|HDAUDIO)\\(?:VEN|VID)_[0-9A-F]{4}&(?:DEV|PID)_[0-9A-F]{4}");
                    return baseToken.Success && upper.Contains(baseToken.Value);
                });

                if (hwidHit)
                {
                    anyHwidMatch = true;
                    bool dateOk = allowDowngrade || !hasRealInstalledDate || !infDate.HasValue || infDate.Value.Date >= targetDevice.DriverDate!.Value.Date;
                    if (dateOk)
                    {
                        anyDateOk = true;
                        matchedInfSummary = $"{Path.GetFileName(inf)} (DriverVer={infDate?.ToString("yyyy-MM-dd") ?? "?"} v{infVer})";
                    }
                }
            }
            catch { }
        }

        if (!anyHwidMatch)
        {
            var err = $"Pre-install INF verification failed: none of the {infFiles.Count} INF file(s) match {targetDevice.DisplayName} ({targetDevice.HardwareId}).";
            log?.Invoke($"[Verify:INF] {err}");
            return (false, err);
        }

        if (!anyDateOk && !allowDowngrade && hasRealInstalledDate && newestInfDate.HasValue)
        {
            var err = $"Pre-install INF verification skipped install: package DriverDate ({newestInfDate.Value:yyyy-MM-dd}) is older than installed driver ({targetDevice.DriverDate!.Value:yyyy-MM-dd}).";
            log?.Invoke($"[Verify:INF] {err}");
            return (false, err);
        }

        log?.Invoke($"[Verify:INF] Verified compatible INF: {matchedInfSummary}");
        return (true, matchedInfSummary);
    }

    private static (bool Ok, string Message) VerifySingleInf(
        string infPath,
        DriverDevice? targetDevice,
        bool allowDowngrade,
        Action<string>? log)
    {
        if (targetDevice == null)
            return (true, Path.GetFileName(infPath));

        var dir = Path.GetDirectoryName(infPath);
        if (string.IsNullOrWhiteSpace(dir))
            return (true, Path.GetFileName(infPath));

        return VerifyExtractedInfs(dir, targetDevice, allowDowngrade, log);
    }

    private static (bool Success, bool RebootRequired, string Message) EvaluatePnpUtilInstallResult(int exitCode, string output)
    {
        var trimmed = (output ?? "").Trim();
        if (exitCode == 0)
            return (true, false, string.IsNullOrWhiteSpace(trimmed) ? "Driver package installed successfully." : trimmed);
        if (exitCode == 3010)
            return (true, true, string.IsNullOrWhiteSpace(trimmed) ? "Driver package installed successfully (reboot required)." : trimmed);

        // pnputil returns 259 (ERROR_NO_MORE_ITEMS) when the package already exists in the
        // Driver Store and/or Windows determines the device is already up-to-date.
        if (exitCode == 259)
        {
            bool hasFailure = trimmed.Contains("Failed", StringComparison.OrdinalIgnoreCase) ||
                              trimmed.Contains("Error", StringComparison.OrdinalIgnoreCase);
            bool alreadyUpToDate = trimmed.Contains("up-to-date on device", StringComparison.OrdinalIgnoreCase) ||
                                   trimmed.Contains("Already exists in the system", StringComparison.OrdinalIgnoreCase);
            if (alreadyUpToDate && !hasFailure)
                return (true, false, "Driver package is already installed and up-to-date on this device.");
        }

        return (false, false, $"pnputil exited with code {exitCode}: {trimmed}");
    }

    public static bool TryValidateHttpsUrl(string? url, out Uri? validatedUri, out string error)
    {
        validatedUri = null;
        if (string.IsNullOrWhiteSpace(url))
        {
            error = "No download URL provided for this package.";
            return false;
        }

        if (!Uri.TryCreate(url.Trim(), UriKind.Absolute, out var uri))
        {
            error = $"Blocked invalid download URL: '{url.Trim()}'.";
            return false;
        }

        if (!uri.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            error = $"Blocked non-HTTPS URL ('{uri.Scheme}://'). Only https:// URLs are permitted.";
            return false;
        }

        if (string.IsNullOrWhiteSpace(uri.Host))
        {
            error = $"Blocked invalid HTTPS URL (missing host): '{url.Trim()}'.";
            return false;
        }

        validatedUri = uri;
        error = string.Empty;
        return true;
    }

    public static void OpenUrl(string url)
    {
        if (!TryValidateHttpsUrl(url, out var uri, out _)) return;
        try
        {
            Process.Start(new ProcessStartInfo(uri!.AbsoluteUri) { UseShellExecute = true });
        }
        catch { }
    }

    private static async Task DownloadFileWithProgressAsync(string url, string destPath, IProgress<double>? progress, CancellationToken ct)
    {
        if (!TryValidateHttpsUrl(url, out var currentUri, out var initialErr))
            throw new InvalidOperationException(initialErr);

        HttpResponseMessage? resp = null;
        try
        {
            for (int redirectCount = 0; redirectCount <= MaxHttpsRedirects; redirectCount++)
            {
                resp = await Http.GetAsync(currentUri!, HttpCompletionOption.ResponseHeadersRead, ct);

                if (resp.StatusCode is HttpStatusCode.MovedPermanently
                    or HttpStatusCode.Found
                    or HttpStatusCode.SeeOther
                    or HttpStatusCode.TemporaryRedirect
                    or HttpStatusCode.PermanentRedirect)
                {
                    var location = resp.Headers.Location;
                    resp.Dispose();
                    resp = null;

                    if (location == null)
                        throw new InvalidOperationException("Download redirect response missing Location header.");

                    var nextUri = location.IsAbsoluteUri ? location : new Uri(currentUri!, location);
                    if (!TryValidateHttpsUrl(nextUri.AbsoluteUri, out var validatedNext, out var redirectErr))
                        throw new InvalidOperationException($"Redirect blocked: {redirectErr}");

                    if (redirectCount == MaxHttpsRedirects)
                        throw new InvalidOperationException($"Download exceeded maximum HTTPS redirect limit ({MaxHttpsRedirects}).");

                    currentUri = validatedNext;
                    continue;
                }

                break;
            }

            if (resp == null)
                throw new InvalidOperationException("Download failed without an HTTP response.");

            resp.EnsureSuccessStatusCode();
            if (resp.RequestMessage?.RequestUri is { } finalUri &&
                !finalUri.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException($"Blocked non-HTTPS final URL ('{finalUri.Scheme}://'). Only https:// URLs are permitted.");
            }

            var total = resp.Content.Headers.ContentLength ?? -1L;

            try
            {
                await using var stream = await resp.Content.ReadAsStreamAsync(ct);
                await using var fs = new FileStream(destPath, FileMode.Create, FileAccess.Write, FileShare.None, 81920, true);

                var buffer = new byte[81920];
                long readTotal = 0;
                int read;
                while ((read = await stream.ReadAsync(buffer, ct)) > 0)
                {
                    await fs.WriteAsync(buffer.AsMemory(0, read), ct);
                    readTotal += read;
                    if (total > 0)
                        progress?.Report((double)readTotal / total * 100.0);
                }
                progress?.Report(100.0);
            }
            catch
            {
                TryDeleteFile(destPath);
                throw;
            }
        }
        finally
        {
            resp?.Dispose();
        }
    }

    private static bool TryNormalizeSha256(string? expectedSha256, out string normalized)
    {
        normalized = string.Empty;
        if (string.IsNullOrWhiteSpace(expectedSha256))
            return false;

        var trimmed = expectedSha256.Trim();
        if (trimmed.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase))
            trimmed = trimmed["sha256:".Length..].Trim();

        if (!Regex.IsMatch(trimmed, "^[0-9a-fA-F]{64}$"))
            return false;

        normalized = trimmed.ToLowerInvariant();
        return true;
    }

    private static void TryDeleteFile(string path)
    {
        try
        {
            if (File.Exists(path))
                File.Delete(path);
        }
        catch { }
    }

    public static (bool IsValid, string Signer, string Details) VerifyAuthenticodeSignature(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
            return (false, "", "File does not exist for Authenticode verification.");

        const uint WTD_UI_NONE = 2;
        const uint WTD_REVOKE_WHOLECHAIN = 1;
        const uint WTD_CHOICE_FILE = 1;
        const uint WTD_STATEACTION_VERIFY = 1;
        const uint WTD_STATEACTION_CLOSE = 2;
        const uint WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT = 0x00000080;
        const uint WTD_UICONTEXT_EXECUTE = 0;

        var actionGuid = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
        var invalidHwnd = new IntPtr(-1);

        IntPtr filePathPtr = IntPtr.Zero;
        IntPtr fileInfoPtr = IntPtr.Zero;
        WINTRUST_DATA winTrustData = default;
        bool stateOpen = false;

        try
        {
            filePathPtr = Marshal.StringToCoTaskMemUni(filePath);
            var fileInfo = new WINTRUST_FILE_INFO
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(),
                pcwszFilePath = filePathPtr,
                hFile = IntPtr.Zero,
                pgKnownSubject = IntPtr.Zero
            };

            fileInfoPtr = Marshal.AllocCoTaskMem(Marshal.SizeOf<WINTRUST_FILE_INFO>());
            Marshal.StructureToPtr(fileInfo, fileInfoPtr, false);

            winTrustData = new WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
                pPolicyCallbackData = IntPtr.Zero,
                pSIPClientData = IntPtr.Zero,
                dwUIChoice = WTD_UI_NONE,
                fdwRevocationChecks = WTD_REVOKE_WHOLECHAIN,
                dwUnionChoice = WTD_CHOICE_FILE,
                pFile = fileInfoPtr,
                dwStateAction = WTD_STATEACTION_VERIFY,
                hWVTStateData = IntPtr.Zero,
                pwszURLReference = IntPtr.Zero,
                dwProvFlags = WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT,
                dwUIContext = WTD_UICONTEXT_EXECUTE,
                pSignatureSettings = IntPtr.Zero
            };

            stateOpen = true;
            uint status = WinVerifyTrust(invalidHwnd, ref actionGuid, ref winTrustData);

            if (status == 0)
            {
                string signer = "";
                try
                {
                    using var cert = new X509Certificate2(filePath);
                    signer = cert.Subject;
                }
                catch { }

                var details = string.IsNullOrWhiteSpace(signer)
                    ? "Authenticode signature verified via Windows WinVerifyTrust."
                    : $"Authenticode signature verified ({signer}).";
                return (true, signer, details);
            }

            var reason = status switch
            {
                0x800B0100 => "no Authenticode digital signature is present (TRUST_E_NOSIGNATURE)",
                0x80096010 => "Authenticode digest mismatch — file may be tampered or corrupted (TRUST_E_BAD_DIGEST)",
                0x800B0109 => "signing certificate chains to an untrusted root (CERT_E_UNTRUSTEDROOT)",
                0x800B0101 => "signing certificate is expired (CERT_E_EXPIRED)",
                0x800B010C => "signing certificate has been revoked (CERT_E_REVOKED)",
                0x800B0111 => "signer or certificate is explicitly distrusted (TRUST_E_EXPLICIT_DISTRUST)",
                0x800B0004 => "subject is not trusted for the specified action (TRUST_E_SUBJECT_NOT_TRUSTED)",
                0x80092026 => "blocked by system cryptographic security policy (CRYPT_E_SECURITY_SETTINGS)",
                _ => $"WinVerifyTrust failed with status 0x{status:X8}"
            };

            return (false, "", $"Authenticode verification failed: {reason}.");
        }
        finally
        {
            if (stateOpen)
            {
                try
                {
                    winTrustData.dwStateAction = WTD_STATEACTION_CLOSE;
                    WinVerifyTrust(invalidHwnd, ref actionGuid, ref winTrustData);
                }
                catch { }
            }

            if (fileInfoPtr != IntPtr.Zero)
                Marshal.FreeCoTaskMem(fileInfoPtr);
            if (filePathPtr != IntPtr.Zero)
                Marshal.FreeCoTaskMem(filePathPtr);
        }
    }

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern uint WinVerifyTrust(IntPtr hwnd, ref Guid pgActionID, ref WINTRUST_DATA pWVTData);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_FILE_INFO
    {
        public uint cbStruct;
        public IntPtr pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_DATA
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pFile;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }

    private static async Task<string> ComputeSha256Async(string filePath, CancellationToken ct)
    {
        using var sha = SHA256.Create();
        await using var fs = File.OpenRead(filePath);
        var hash = await sha.ComputeHashAsync(fs, ct);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    private static string InferFileName(string url, string installerType)
    {
        var normalizedType = (installerType ?? "").Trim().ToLowerInvariant();
        string? requiredExt = normalizedType switch
        {
            "cab" => ".cab",
            "exe" => ".exe",
            "msi" => ".msi",
            "inf-zip" => ".zip",
            _ => null
        };

        try
        {
            var uri = new Uri(url);
            var seg = Path.GetFileName(uri.LocalPath);
            if (!string.IsNullOrWhiteSpace(seg) && seg.Contains('.'))
            {
                var sanitized = SanitizeFileName(seg);
                if (requiredExt == null || sanitized.EndsWith(requiredExt, StringComparison.OrdinalIgnoreCase))
                    return sanitized;
            }
        }
        catch { }

        return normalizedType switch
        {
            "cab" => "driver.cab",
            "exe" => "installer.exe",
            "msi" => "installer.msi",
            _ => "driver.zip"
        };
    }

    private static string SanitizeFileName(string s)
    {
        if (string.IsNullOrWhiteSpace(s)) return "pkg";
        return Regex.Replace(s, @"[^A-Za-z0-9._\-]", "_");
    }

    public static (int ExitCode, string Output) RunProcess(string fileName, string arguments)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            };

            using var p = Process.Start(psi);
            if (p == null) return (-1, "Failed to start process.");
            var stdout = p.StandardOutput.ReadToEnd();
            var stderr = p.StandardError.ReadToEnd();
            p.WaitForExit();
            var combined = string.IsNullOrWhiteSpace(stderr) ? stdout : $"{stdout}\n{stderr}";
            return (p.ExitCode, combined);
        }
        catch (Exception ex)
        {
            return (-1, ex.Message);
        }
    }
}
