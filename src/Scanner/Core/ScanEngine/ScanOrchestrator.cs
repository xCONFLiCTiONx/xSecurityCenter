using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using xScanner.Analysis;
using xScanner.Core.FileSystem;
using xScanner.Core.ScanCache;
using xScanner.Core.ScanEscalation;
using xScanner.Core.ScanEngine.Scanners;
using xScanner.Database;
using xScanner.Database.Models;
using xScanner.Engines.ClamAV;
using xScanner.Quarantine;

namespace xScanner.Core.ScanEngine
{
    public class ScanProgressEventArgs
    {
        public string CurrentFile { get; set; } = string.Empty;
        public long FilesExamined { get; set; }
        public long FilesScanned { get; set; }
        public long FilesSkipped { get; set; }
        public long ThreatsDetected { get; set; }
        public long SuspiciousFiles { get; set; }
        public bool IsCompleted { get; set; }
        public string LogMessage { get; set; } = string.Empty;
        public bool IsIndeterminate { get; set; } = true;
        public long TotalFiles { get; set; }
        public List<ScanFinding> Findings { get; set; } = new();
    }

    public class ScanOrchestrator
    {
        private readonly ScanDatabase _database;
        private readonly ClamAvManager _clamManager;
        private readonly ScanCacheManager _cacheManager;
        private readonly EscalationManager _escalationManager;
        private readonly QuarantineManager _quarantineManager;
        private readonly List<IScanProvider> _providers;

        public ScanOrchestrator(ScanDatabase database, ClamAvManager clamManager)
        {
            _database = database;
            _clamManager = clamManager;
            _cacheManager = new ScanCacheManager(database);
            _escalationManager = new EscalationManager(database, clamManager);
            _quarantineManager = new QuarantineManager(database);

            _providers = new List<IScanProvider>
            {
                new ProcessScanner(),
                new StartupPersistenceScanner(),
                new ServiceAndDriverScanner(),
                new TaskAndWmiScanner(),
                new SystemConfigScanner(),
                new ActiveNetworkAndBinScanner(),
                new FullFilesystemScanner(),
                new NtfsForensicsScanner(),
                new AdvancedRegistryExtensibilityScanner(),
                new ForensicArtifactsScanner(),
                new AdvancedSecurityAndMemoryScanner()
            };
        }

        public async Task RunBasicScanAsync(List<string>? exclusions, Action<ScanProgressEventArgs> onProgress, CancellationToken cancellationToken = default)
        {
            exclusions ??= _database.GetExclusions();
            onProgress?.Invoke(new ScanProgressEventArgs { CurrentFile = "Enumerating basic scan locations...", LogMessage = "[INFO] Starting basic scan file enumeration...", IsIndeterminate = true });
            var files = await Task.Run(() => FileEnumerator.GetBasicScanFiles(exclusions, cancellationToken), cancellationToken);
            var fileList = new List<string>(files);
            if (cancellationToken.IsCancellationRequested) return;

            onProgress?.Invoke(new ScanProgressEventArgs
            {
                CurrentFile = $"Found {fileList.Count} files to scan.",
                LogMessage = $"[INFO] Basic candidate enumeration: {fileList.Count} files found.",
                IsIndeterminate = false,
                TotalFiles = fileList.Count
            });

            var context = new ScanResultContext("Basic", cancellationToken);
            await RunProvidersAsync(ScanScope.Basic, context, onProgress, cancellationToken);

            await RunScanInternalAsync("Basic", fileList, context, onProgress, cancellationToken);
        }

        public async Task RunBasicScanAsync(Action<ScanProgressEventArgs> onProgress, CancellationToken cancellationToken = default)
        {
            await RunBasicScanAsync(null, onProgress, cancellationToken);
        }

        public async Task RunFullScanAsync(List<string> exclusions, Action<ScanProgressEventArgs> onProgress, CancellationToken cancellationToken = default)
        {
            onProgress?.Invoke(new ScanProgressEventArgs { CurrentFile = "Enumerating all fixed drives...", LogMessage = "[INFO] Starting full scan file enumeration across fixed drives...", IsIndeterminate = true });
            var files = await Task.Run(() => FileEnumerator.GetFullScanFiles(exclusions, cancellationToken), cancellationToken);
            var fileList = new List<string>(files);
            if (cancellationToken.IsCancellationRequested) return;

            onProgress?.Invoke(new ScanProgressEventArgs
            {
                CurrentFile = $"Found {fileList.Count} files to scan.",
                LogMessage = $"[INFO] Full candidate enumeration: {fileList.Count} files found across fixed drives.",
                IsIndeterminate = false,
                TotalFiles = fileList.Count
            });

            var context = new ScanResultContext("Full", cancellationToken);
            await RunProvidersAsync(ScanScope.Both, context, onProgress, cancellationToken);

            await RunScanInternalAsync("Full", fileList, context, onProgress, cancellationToken);
        }

        private async Task RunProvidersAsync(ScanScope targetScope, ScanResultContext context, Action<ScanProgressEventArgs>? onProgress, CancellationToken cancellationToken)
        {
            foreach (var provider in _providers)
            {
                cancellationToken.ThrowIfCancellationRequested();

                bool shouldRun = provider.Scope == ScanScope.Both ||
                                 provider.Scope == targetScope ||
                                 (targetScope == ScanScope.Both && (provider.Scope == ScanScope.Basic || provider.Scope == ScanScope.Full));

                if (!shouldRun) continue;

                context.RegisterProvider(provider.Id, provider.DisplayName);
                onProgress?.Invoke(new ScanProgressEventArgs
                {
                    CurrentFile = $"Running {provider.DisplayName}...",
                    LogMessage = $"[INFO] Starting provider: {provider.DisplayName}",
                    IsIndeterminate = true
                });

                try
                {
                    await provider.ScanAsync(context, cancellationToken);

                    if (context.ProviderStatuses.TryGetValue(provider.Id, out var statusInfo))
                    {
                        if (!string.IsNullOrEmpty(statusInfo.StatusMessage))
                        {
                            foreach (var line in statusInfo.StatusMessage.Split('\n'))
                            {
                                if (!string.IsNullOrWhiteSpace(line))
                                {
                                    onProgress?.Invoke(new ScanProgressEventArgs
                                    {
                                        LogMessage = $"[COMPLETED] {line.Trim()}",
                                        IsIndeterminate = true
                                    });
                                }
                            }
                        }
                    }

                    foreach (var finding in context.Findings)
                    {
                        if (finding.ProviderId == provider.Id)
                        {
                            onProgress?.Invoke(new ScanProgressEventArgs
                            {
                                CurrentFile = finding.Title,
                                LogMessage = $"[FINDING] [{finding.Severity}] {finding.Title}: {finding.Description}",
                                IsIndeterminate = true,
                                Findings = new List<ScanFinding> { finding }
                            });
                        }
                    }
                }
                catch (OperationCanceledException)
                {
                    context.SetProviderStatus(provider.Id, ProviderExecutionStatus.Cancelled, "Scan cancelled.");
                    throw;
                }
                catch (Exception ex)
                {
                    context.SetProviderStatus(provider.Id, ProviderExecutionStatus.Failed, ex.Message);
                    context.AddError($"Provider {provider.Id} failed: {ex.Message}");
                    onProgress?.Invoke(new ScanProgressEventArgs
                    {
                        LogMessage = $"[WARNING] Provider {provider.DisplayName} encountered an error: {ex.Message}",
                        IsIndeterminate = true
                    });
                }
            }
        }

        private async Task RunScanInternalAsync(string scanType, List<string> filePaths, ScanResultContext resultContext, Action<ScanProgressEventArgs>? onProgress, CancellationToken cancellationToken = default)
        {
            var startTime = DateTime.Now;
            string defVersion = _clamManager.GetDefinitionVersion();

            long providerExamined = resultContext.FilesExamined;
            long candidateCount = filePaths.Count;
            long examined = providerExamined;
            long scanned = resultContext.FilesScanned;
            long skipped = resultContext.FilesSkipped;
            long threats = resultContext.ThreatsDetected;
            long suspicious = resultContext.SuspiciousFiles;
            long totalFiles = candidateCount + providerExamined;

            onProgress?.Invoke(new ScanProgressEventArgs
            {
                CurrentFile = $"Starting {scanType} file scan...",
                LogMessage = $"[INFO] Beginning ClamAV file scan of {candidateCount} candidates (plus {providerExamined} provider inputs, total to examine: {totalFiles}) using definitions v{defVersion}...",
                IsIndeterminate = false,
                TotalFiles = totalFiles
            });

            var cacheLookup = _database.GetAllFileRecordsDictionary();
            var filesToScan = new List<string>(filePaths.Count);
            var fileMetadata = new Dictionary<string, (long Size, DateTime LastModified)>(StringComparer.OrdinalIgnoreCase);

            foreach (var file in filePaths)
            {
                if (cancellationToken.IsCancellationRequested) break;

                if (_cacheManager.ShouldScanFile(file, defVersion, cacheLookup, out _, out long fSize, out DateTime fMod))
                {
                    if (FileEnumerator.IsVirtualOrOffline(file))
                    {
                        examined++;
                        skipped++;
                    }
                    else
                    {
                        filesToScan.Add(file);
                        fileMetadata[file] = (fSize, fMod);
                    }
                }
                else
                {
                    examined++;
                    skipped++;
                }
            }

            if (cancellationToken.IsCancellationRequested)
            {
                RecordStoppedScan(startTime, scanType, examined, scanned, skipped, threats, suspicious, defVersion, onProgress);
                return;
            }

            if (filesToScan.Count > 0)
            {
                onProgress?.Invoke(new ScanProgressEventArgs
                {
                    CurrentFile = $"Loading ClamAV signature database ({filesToScan.Count} files queued)...",
                    FilesExamined = examined,
                    FilesScanned = scanned,
                    FilesSkipped = skipped,
                    ThreatsDetected = threats,
                    SuspiciousFiles = suspicious,
                    LogMessage = $"[INFO] Cache check complete: {skipped} cached/skipped, {filesToScan.Count} files queued for ClamAV scan. Loading signature database...",
                    IsIndeterminate = examined == 0,
                    TotalFiles = totalFiles
                });

                var pendingDbRecords = new List<FileRecord>(256);
                var threatsToEscalate = new List<(string FilePath, string ThreatName)>();
                DateTime lastProgressTime = DateTime.UtcNow;

                await _clamManager.ScanFilesBatchAsync(filesToScan, (file, clamRes) =>
                {
                    if (cancellationToken.IsCancellationRequested) return;

                    examined++;
                    scanned++;
                    string logMsg = string.Empty;

                    long fSize = 0;
                    DateTime fMod = DateTime.Now;
                    if (fileMetadata.TryGetValue(file, out var meta))
                    {
                        fSize = meta.Size;
                        fMod = meta.LastModified;
                    }

                    bool isPeSuspicious = false;
                    PEAnalysisResult? peResult = null;
                    string ext = Path.GetExtension(file);
                    if (ext.Equals(".exe", StringComparison.OrdinalIgnoreCase) ||
                        ext.Equals(".dll", StringComparison.OrdinalIgnoreCase) ||
                        ext.Equals(".sys", StringComparison.OrdinalIgnoreCase) ||
                        ext.Equals(".scr", StringComparison.OrdinalIgnoreCase) ||
                        ext.Equals(".com", StringComparison.OrdinalIgnoreCase))
                    {
                        peResult = PEAnalyzer.Analyze(file);
                        isPeSuspicious = peResult.IsSuspicious;
                        if (isPeSuspicious)
                        {
                            suspicious++;
                        }
                    }

                    string sha256 = string.Empty;
                    if (clamRes.IsThreat || isPeSuspicious || fSize <= 25 * 1024 * 1024)
                    {
                        try
                        {
                            sha256 = Heuristics.ComputeSha256(file);
                        }
                        catch { }
                    }

                    string scanResult = "Clean";
                    if (clamRes.IsThreat)
                    {
                        // Cryptographically verify Windows Authenticode signature before trusting a ClamAV hit
                        // (prevents notorious ClamAV false positives like Win.Trojan.Virut-306 on Microsoft Office DLLs)
                        var auth = AuthenticodeVerifier.Verify(file);
                        bool inProtectedSystemDir = IsProtectedSystemOrProgramPath(file);

                        if (auth.IsTrustedMicrosoft)
                        {
                            scanResult = "Clean";
                            logMsg = $"[FALSE POSITIVE SUPPRESSED] ClamAV matched '{clamRes.ThreatName}' on validly Microsoft-signed file (not quarantined): {file} | Signer: {auth.SignerName}";
                        }
                        else if (auth.IsValid && inProtectedSystemDir)
                        {
                            suspicious++;
                            scanResult = "Suspicious";
                            logMsg = $"[SIGNED FILE REVIEW] ClamAV matched '{clamRes.ThreatName}' on validly signed program file (not auto-quarantined): {file} | Signer: {auth.SignerName}";
                            _database.InsertDetection(new DetectionRecord
                            {
                                FilePath = file,
                                ThreatName = clamRes.ThreatName,
                                StaticAnalysisStatus = "ValidSignature",
                                ActionTaken = "Logged (Valid Signature - Not Quarantined)"
                            });
                        }
                        else
                        {
                            threats++;
                            scanResult = "Threat";
                            logMsg = $"[THREAT] Threat detected: {clamRes.ThreatName} in {file}";
                            _database.InsertDetection(new DetectionRecord
                            {
                                FilePath = file,
                                ThreatName = clamRes.ThreatName,
                                StaticAnalysisStatus = isPeSuspicious ? "Suspicious" : "Normal",
                                ActionTaken = "Quarantined"
                            });

                            _quarantineManager.QuarantineFile(file, clamRes.ThreatName);
                            threatsToEscalate.Add((file, clamRes.ThreatName));
                        }
                    }
                    else if (isPeSuspicious && peResult != null)
                    {
                        scanResult = "Suspicious";
                        string indicatorsSummary = string.Join("; ", peResult.Indicators);
                        logMsg = $"[SUSPICIOUS PE] Path: {file} | Reason: {indicatorsSummary} | Architecture: {peResult.Architecture} | Signed: {peResult.HasDigitalSignature} ({peResult.SignerName}) | SHA-256: {sha256} | Entropy: {peResult.MaxEntropy:F2} | Sections: {peResult.Sections.Count}";

                        _database.InsertDetection(new DetectionRecord
                        {
                            FilePath = file,
                            ThreatName = "Suspicious.PE",
                            StaticAnalysisStatus = "Suspicious",
                            ActionTaken = "Logged"
                        });
                    }

                    pendingDbRecords.Add(new FileRecord
                    {
                        FilePath = file,
                        FileSize = fSize,
                        LastModified = fMod,
                        Sha256 = sha256,
                        LastScanTime = DateTime.Now,
                        ScanResult = scanResult,
                        DefinitionVersion = defVersion
                    });

                    if (pendingDbRecords.Count >= 200)
                    {
                        _database.UpsertFileRecordsBatch(pendingDbRecords);
                        pendingDbRecords.Clear();
                    }

                    var now = DateTime.UtcNow;
                    if (!string.IsNullOrEmpty(logMsg) ||
                        scanned == 1 ||
                        examined == totalFiles ||
                        scanned % 15 == 0 ||
                        (now - lastProgressTime).TotalMilliseconds >= 150)
                    {
                        lastProgressTime = now;
                        onProgress?.Invoke(new ScanProgressEventArgs
                        {
                            CurrentFile = file,
                            FilesExamined = examined,
                            FilesScanned = scanned,
                            FilesSkipped = skipped,
                            ThreatsDetected = threats,
                            SuspiciousFiles = suspicious,
                            LogMessage = logMsg,
                            IsIndeterminate = false,
                            TotalFiles = totalFiles
                        });
                    }
                }, cancellationToken);

                if (pendingDbRecords.Count > 0)
                {
                    _database.UpsertFileRecordsBatch(pendingDbRecords);
                    pendingDbRecords.Clear();
                }

                if (cancellationToken.IsCancellationRequested)
                {
                    RecordStoppedScan(startTime, scanType, examined, scanned, skipped, threats, suspicious, defVersion, onProgress);
                    return;
                }

                foreach (var item in threatsToEscalate)
                {
                    if (cancellationToken.IsCancellationRequested) break;
                    await _escalationManager.InvestigateAsync(item.FilePath, item.ThreatName);
                }
            }

            _database.InsertScanRecord(new ScanRecord
            {
                StartTime = startTime,
                EndTime = DateTime.Now,
                ScanType = scanType,
                FilesExamined = examined,
                FilesScanned = scanned,
                FilesSkipped = skipped,
                ThreatsDetected = threats,
                SuspiciousFiles = suspicious,
                DefinitionVersion = defVersion,
                Status = "Completed"
            });

            onProgress?.Invoke(new ScanProgressEventArgs
            {
                FilesExamined = examined,
                FilesScanned = scanned,
                FilesSkipped = skipped,
                ThreatsDetected = threats,
                SuspiciousFiles = suspicious,
                IsCompleted = true,
                LogMessage = $"[INFO] {scanType} scan finished.\n" +
                             $"Candidate enumeration: {candidateCount}\n" +
                             $"Additional scan inputs from providers: {providerExamined}\n" +
                             $"Total examined: {examined}\n" +
                             $"Scanned by ClamAV: {scanned}\n" +
                             $"Skipped/Cached: {skipped}\n" +
                             $"Threats: {threats}\n" +
                             $"Suspicious PE: {suspicious}"
            });
        }

        private static bool IsProtectedSystemOrProgramPath(string filePath)
        {
            if (string.IsNullOrWhiteSpace(filePath)) return false;

            string windowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            string progFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            string progFilesX86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);

            static bool IsUnder(string path, string root)
            {
                if (string.IsNullOrEmpty(root)) return false;
                string norm = root.TrimEnd('\\', '/') + "\\";
                return path.StartsWith(norm, StringComparison.OrdinalIgnoreCase);
            }

            return IsUnder(filePath, windowsDir) ||
                   IsUnder(filePath, progFiles) ||
                   IsUnder(filePath, progFilesX86);
        }

        private void RecordStoppedScan(
            DateTime startTime,
            string scanType,
            long examined,
            long scanned,
            long skipped,
            long threats,
            long suspicious,
            string defVersion,
            Action<ScanProgressEventArgs>? onProgress)
        {
            _database.InsertScanRecord(new ScanRecord
            {
                StartTime = startTime,
                EndTime = DateTime.Now,
                ScanType = scanType,
                FilesExamined = examined,
                FilesScanned = scanned,
                FilesSkipped = skipped,
                ThreatsDetected = threats,
                SuspiciousFiles = suspicious,
                DefinitionVersion = defVersion,
                Status = "Stopped"
            });

            onProgress?.Invoke(new ScanProgressEventArgs
            {
                FilesExamined = examined,
                FilesScanned = scanned,
                FilesSkipped = skipped,
                ThreatsDetected = threats,
                SuspiciousFiles = suspicious,
                IsCompleted = true,
                LogMessage = $"[INFO] {scanType} scan stopped cleanly."
            });
        }
    }
}
