using System;
using System.IO;
using xScanner.Database;
using xScanner.Database.Models;

namespace xScanner.Quarantine
{
    public class QuarantineManager
    {
        private readonly ScanDatabase _database;
        private readonly string _quarantineDir;

        public QuarantineManager(ScanDatabase database)
        {
            _database = database;
            var appData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            _quarantineDir = Path.Combine(appData, "xPrograms", "xSecurityCenter", "Scanner", "QuarantineStore");
            Directory.CreateDirectory(_quarantineDir);
        }

        public bool QuarantineFile(string originalPath, string threatName)
        {
            try
            {
                if (!File.Exists(originalPath)) return false;

                // Never recursively quarantine files already inside any QuarantineStore directory
                if (originalPath.Contains("\\QuarantineStore\\", StringComparison.OrdinalIgnoreCase) ||
                    originalPath.StartsWith(_quarantineDir, StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }

                string fileName = Path.GetFileName(originalPath);
                string uniqueName = $"{Guid.NewGuid():N}_{fileName}";
                string quarantinePath = Path.Combine(_quarantineDir, uniqueName);

                // Atomic-like move with verification
                File.Move(originalPath, quarantinePath, true);

                if (!File.Exists(quarantinePath)) return false;

                _database.InsertQuarantine(new QuarantineRecord
                {
                    OriginalPath = originalPath,
                    QuarantinePath = quarantinePath,
                    ThreatName = threatName,
                    QuarantineTime = DateTime.Now,
                    Status = "Quarantined"
                });

                return true;
            }
            catch
            {
                return false;
            }
        }

        private string? ResolveQuarantineFilePath(string quarantinePath)
        {
            if (!string.IsNullOrWhiteSpace(quarantinePath) && File.Exists(quarantinePath))
                return quarantinePath;

            if (!string.IsNullOrWhiteSpace(quarantinePath))
            {
                string fallback = Path.Combine(_quarantineDir, Path.GetFileName(quarantinePath));
                if (File.Exists(fallback))
                    return fallback;
            }

            return null;
        }

        public bool RestoreFile(long quarantineId, string originalPath, string quarantinePath)
        {
            try
            {
                string? resolvedPath = ResolveQuarantineFilePath(quarantinePath);
                if (resolvedPath == null) return false;

                string? targetDir = Path.GetDirectoryName(originalPath);
                if (!string.IsNullOrEmpty(targetDir))
                {
                    Directory.CreateDirectory(targetDir);
                }

                File.Move(resolvedPath, originalPath, true);
                _database.UpdateQuarantineStatus(quarantineId, "Restored");
                _database.AddExclusion(originalPath);
                return true;
            }
            catch
            {
                return false;
            }
        }

        public bool DeletePermanently(long quarantineId, string quarantinePath)
        {
            try
            {
                string? resolvedPath = ResolveQuarantineFilePath(quarantinePath);
                if (resolvedPath != null && File.Exists(resolvedPath))
                {
                    File.Delete(resolvedPath);
                }
                _database.UpdateQuarantineStatus(quarantineId, "Deleted");
                return true;
            }
            catch
            {
                return false;
            }
        }
    }
}
