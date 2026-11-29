using System.IO;
using System.Text;
using System.Text.RegularExpressions;

namespace xDriverUpdater.Services;

public enum InfPackageClass
{
    /// <summary>Applicable install path performs real operations (files, registry, services...).</summary>
    Functional,
    /// <summary>Matches hardware but the applicable install path has no effective operations and no payload.</summary>
    NoOpMetadata,
    /// <summary>Cannot establish effective changes (e.g. only Include/Needs or payload without INF operations).</summary>
    ManualReview,
    /// <summary>No INF in the package lists this device's hardware ID for this architecture/OS.</summary>
    NotApplicable
}

public sealed class InfPackageAnalysis
{
    public InfPackageClass Class { get; set; } = InfPackageClass.NotApplicable;
    public bool HardwareMatch { get; set; }
    public string MatchedInf { get; set; } = "";
    public string MatchedHardwareId { get; set; } = "";
    public string ApplicableSection { get; set; } = "";
    public List<string> PayloadFiles { get; set; } = new();
    public List<string> EffectiveOperations { get; set; } = new();
    public List<string> Dependencies { get; set; } = new();
    public string Summary { get; set; } = "";

    public bool IsActionable => Class == InfPackageClass.Functional;
}

/// <summary>
/// Parses driver INF files (active directives only, comments ignored) to decide whether a package
/// matching a device hardware ID actually performs any effective install operation on this OS/arch.
/// A hardware-ID match alone is never treated as proof of a useful update.
/// </summary>
public static class InfPackageAnalyzer
{
    private static readonly string[] EffectiveKeys =
    {
        "CopyFiles", "AddReg", "DelReg", "DelFiles", "RenFiles", "AddProperty", "DelProperty",
        "AddInterface", "RegisterDlls", "UnregisterDlls", "UpdateInis", "UpdateIniFields", "Ini2Reg", "BitReg", "ProfileItems"
    };

    private static readonly string[] SubSectionSuffixes =
    {
        ".Services", ".HW", ".CoInstallers", ".Interfaces", ".Software", ".Components", ".Wmi", ".Event"
    };

    public static InfPackageAnalysis AnalyzeFolder(string folder, IEnumerable<string> deviceHardwareIds, int? osBuild = null)
    {
        var build = osBuild ?? Environment.OSVersion.Version.Build;
        var ids = NormalizeDeviceIds(deviceHardwareIds);
        var payload = Directory.EnumerateFiles(folder, "*", SearchOption.AllDirectories)
            .Select(f => Path.GetRelativePath(folder, f))
            .Where(f => !f.EndsWith(".inf", StringComparison.OrdinalIgnoreCase) &&
                        !f.EndsWith(".cat", StringComparison.OrdinalIgnoreCase))
            .ToList();

        InfPackageAnalysis? best = null;
        foreach (var inf in Directory.EnumerateFiles(folder, "*.inf", SearchOption.AllDirectories).Take(40))
        {
            InfPackageAnalysis a;
            try { a = AnalyzeInf(inf, ids, build, payload); }
            catch (Exception ex)
            {
                a = new InfPackageAnalysis { Class = InfPackageClass.ManualReview, MatchedInf = Path.GetFileName(inf), Summary = $"INF could not be parsed: {ex.Message}" };
            }
            if (best == null || Rank(a.Class) < Rank(best.Class))
                best = a;
        }

        best ??= new InfPackageAnalysis { Summary = "No .inf files found in package." };
        best.PayloadFiles = payload;
        return best;
    }

    private static int Rank(InfPackageClass c) => c switch
    {
        InfPackageClass.Functional => 0,
        InfPackageClass.ManualReview => 1,
        InfPackageClass.NoOpMetadata => 2,
        _ => 3
    };

    private static HashSet<string> NormalizeDeviceIds(IEnumerable<string> raw)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var r in raw.Where(r => !string.IsNullOrWhiteSpace(r)))
        {
            var id = r.Trim();
            set.Add(id);
            // Derive the shorter Windows-defined forms (VEN&DEV&SUBSYS and VEN&DEV) used for INF matching.
            var subsys = Regex.Match(id, @"^(?<bus>[A-Z]+)\\(?<ven>(?:VEN|VID)_[0-9A-F]{4})&(?<dev>(?:DEV|PID)_[0-9A-F]{4})&(?<sub>SUBSYS_[0-9A-F]{8})", RegexOptions.IgnoreCase);
            if (subsys.Success)
                set.Add($"{subsys.Groups["bus"].Value}\\{subsys.Groups["ven"].Value}&{subsys.Groups["dev"].Value}&{subsys.Groups["sub"].Value}");

            var m = Regex.Match(id, @"^(?<bus>[A-Z]+)\\(?<ven>(?:VEN|VID)_[0-9A-F]{4})&(?<dev>(?:DEV|PID)_[0-9A-F]{4})", RegexOptions.IgnoreCase);
            if (m.Success)
                set.Add($"{m.Groups["bus"].Value}\\{m.Groups["ven"].Value}&{m.Groups["dev"].Value}");
        }
        return set;
    }

    private static InfPackageAnalysis AnalyzeInf(string infPath, HashSet<string> deviceIds, int build, List<string> payload)
    {
        var sections = ParseSections(infPath);
        var result = new InfPackageAnalysis { MatchedInf = Path.GetFileName(infPath) };

        var sourceFiles = GetLines(sections, "SourceDisksFiles").Count
            + GetLines(sections, "SourceDisksFiles.amd64").Count;
        if (!sections.TryGetValue("Manufacturer", out var mfgLines))
        {
            result.Summary = "INF has no [Manufacturer] section.";
            return result;
        }

        // Collect candidate model sections applicable to AMD64 and this OS build, most specific last.
        var modelSections = new List<(string Name, int Specificity)>();
        foreach (var line in mfgLines)
        {
            var (_, val) = SplitKeyValue(line);
            var parts = SplitCsv(val);
            if (parts.Count == 0 || string.IsNullOrEmpty(parts[0])) continue;
            var baseName = parts[0];
            var decorations = parts.Skip(1).ToList();
            if (decorations.Count == 0)
            {
                // Undecorated manufacturer entry applies to all platforms.
                modelSections.Add((baseName, 0));
                continue;
            }
            foreach (var deco in decorations)
            {
                int spec = DecorationSpecificity(deco, build);
                if (spec >= 0) modelSections.Add(($"{baseName}.{deco}", spec));
            }
        }

        string? bestInstall = null;
        string bestHwid = "";
        int bestSpec = -1;
        foreach (var (name, spec) in modelSections.OrderBy(m => m.Specificity))
        {
            foreach (var line in GetLines(sections, name))
            {
                var (_, val) = SplitKeyValue(line);
                var parts = SplitCsv(val);
                if (parts.Count < 2 || string.IsNullOrEmpty(parts[0])) continue;
                foreach (var hwid in parts.Skip(1))
                {
                    if (deviceIds.Contains(hwid) && spec >= bestSpec)
                    {
                        bestInstall = parts[0]; bestHwid = hwid; bestSpec = spec;
                        result.ApplicableSection = $"[{name}] -> {parts[0]}";
                    }
                }
            }
        }

        if (bestInstall == null)
        {
            result.Summary = $"{result.MatchedInf}: no entry for this device's hardware ID in an AMD64/OS-applicable model section.";
            return result;
        }

        result.HardwareMatch = true;
        result.MatchedHardwareId = bestHwid;

        // Resolve decorated install section (Windows prefers NTamd64, then NT, then undecorated).
        var installName = new[] { $"{bestInstall}.NTamd64", $"{bestInstall}.NT", bestInstall }
            .FirstOrDefault(n => sections.ContainsKey(n)) ?? bestInstall;

        var ops = new List<string>();
        var deps = new List<string>();
        CollectOperations(sections, installName, ops, deps, new HashSet<string>(StringComparer.OrdinalIgnoreCase));
        foreach (var suffix in SubSectionSuffixes)
        {
            var sub = installName + suffix;
            if (sections.ContainsKey(sub))
                CollectOperations(sections, sub, ops, deps, new HashSet<string>(StringComparer.OrdinalIgnoreCase));
        }

        result.EffectiveOperations = ops;
        result.Dependencies = deps;

        bool hasPayload = payload.Count > 0 || sourceFiles > 0;
        if (ops.Count > 0)
            result.Class = InfPackageClass.Functional;
        else if (deps.Count > 0 || hasPayload)
            result.Class = InfPackageClass.ManualReview;
        else
            result.Class = InfPackageClass.NoOpMetadata;

        result.Summary = BuildSummary(result, installName, payload);
        return result;
    }

    private static string BuildSummary(InfPackageAnalysis r, string installName, List<string> payload)
    {
        var sb = new StringBuilder();
        sb.Append($"Hardware compatibility: {r.MatchedHardwareId} is listed in {r.MatchedInf}. ");
        sb.Append($"Applicable INF section: {r.ApplicableSection} (install section [{installName}]). ");
        sb.Append(r.EffectiveOperations.Count > 0
            ? $"Effective operations: {string.Join(", ", r.EffectiveOperations.Take(6))}. "
            : "Package analysis: no active registry changes, file copies, or named service installation. ");
        if (payload.Count > 0)
        {
            var extSummary = string.Join(", ", payload
                .GroupBy(f => string.IsNullOrEmpty(Path.GetExtension(f)) ? "(no ext)" : Path.GetExtension(f).ToLowerInvariant())
                .OrderByDescending(g => g.Count())
                .Take(4)
                .Select(g => $"{g.Key}: {g.Count()}"));
            sb.Append($"Payload files: {payload.Count} ({extSummary}). ");
        }
        else
        {
            sb.Append("No driver payload files in the package. ");
        }
        if (r.Dependencies.Count > 0) sb.Append($"Dependencies: {string.Join(", ", r.Dependencies)}. ");
        sb.Append(r.Class switch
        {
            InfPackageClass.Functional => "Actionable.",
            InfPackageClass.NoOpMetadata => "Informational/non-actionable metadata package.",
            InfPackageClass.ManualReview => "Effective changes could not be established; manual review required.",
            _ => "Not applicable."
        });
        return sb.ToString();
    }

    private static void CollectOperations(Dictionary<string, List<string>> sections, string name,
        List<string> ops, List<string> deps, HashSet<string> visited)
    {
        if (!visited.Add(name) || !sections.TryGetValue(name, out var lines)) return;

        foreach (var line in lines)
        {
            var (key, val) = SplitKeyValue(line);
            if (string.IsNullOrEmpty(key)) continue;
            var parts = SplitCsv(val);

            if (key.Equals("AddService", StringComparison.OrdinalIgnoreCase))
            {
                if (parts.Count > 0 && !string.IsNullOrWhiteSpace(parts[0]))
                    ops.Add($"AddService {parts[0]}");
                continue;
            }
            if (key.Equals("DelService", StringComparison.OrdinalIgnoreCase))
            {
                if (parts.Count > 0 && !string.IsNullOrWhiteSpace(parts[0])) ops.Add($"DelService {parts[0]}");
                continue;
            }
            if (key.Equals("AddSoftware", StringComparison.OrdinalIgnoreCase) || key.Equals("AddComponent", StringComparison.OrdinalIgnoreCase))
            {
                if (parts.Count > 0 && !string.IsNullOrWhiteSpace(parts[0])) ops.Add($"{key} {parts[0]}");
                continue;
            }
            if (key.Equals("Include", StringComparison.OrdinalIgnoreCase) || key.Equals("Needs", StringComparison.OrdinalIgnoreCase))
            {
                if (parts.Any(p => !string.IsNullOrWhiteSpace(p))) deps.Add($"{key}={string.Join(",", parts)}");
                continue;
            }
            if (!EffectiveKeys.Contains(key, StringComparer.OrdinalIgnoreCase)) continue;

            foreach (var p in parts.Where(p => !string.IsNullOrWhiteSpace(p)))
            {
                var target = p.TrimStart('@');
                bool isFileRef = p.StartsWith('@');
                if (isFileRef) { ops.Add($"{key} {p}"); continue; }
                if (sections.TryGetValue(target, out var sub))
                {
                    if (sub.Count > 0) ops.Add($"{key} [{target}] ({sub.Count} active entr{(sub.Count == 1 ? "y" : "ies")})");
                }
                else
                {
                    // Referenced section missing: cannot treat as an operation.
                }
            }
        }
    }

    /// <summary>Returns -1 if the decoration does not apply to AMD64 / this build; otherwise a specificity rank.</summary>
    private static int DecorationSpecificity(string deco, int build)
    {
        var d = deco.Trim();
        if (d.Equals("NT", StringComparison.OrdinalIgnoreCase)) return 1;
        if (!d.StartsWith("NTamd64", StringComparison.OrdinalIgnoreCase)) return -1;
        if (d.Length == "NTamd64".Length) return 2;

        // NTamd64.<major>.<minor>.<productType>.<suite>.<build>  e.g. NTamd64.10.0...22000
        var rest = d["NTamd64".Length..].TrimStart('.');
        var f = rest.Split('.');
        int rank = 3;
        int osMajor = Environment.OSVersion.Version.Major;
        int osMinor = Environment.OSVersion.Version.Minor;
        bool hasMajor = f.Length >= 1 && int.TryParse(f[0], out _);
        int major = hasMajor ? int.Parse(f[0]) : 0;
        if (hasMajor)
        {
            if (major > osMajor) return -1;
            rank++;
        }
        if (f.Length >= 2 && int.TryParse(f[1], out var minor))
        {
            if (major == osMajor && minor > osMinor) return -1;
            rank++;
        }
        if (f.Length >= 5 && int.TryParse(f[4], out var b))
        {
            if (b > build) return -1;
            rank += 1 + b; // higher build => more specific
        }
        return rank;
    }

    #region INF text parsing

    private static Dictionary<string, List<string>> ParseSections(string path)
    {
        var text = File.ReadAllText(path);
        var sections = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        List<string>? current = null;
        var pending = new StringBuilder();

        foreach (var rawLine in text.Split('\n'))
        {
            var line = StripComment(rawLine.TrimEnd('\r')).Trim();
            if (pending.Length > 0) { line = pending + line; pending.Clear(); }
            if (line.EndsWith('\\')) { pending.Append(line[..^1].TrimEnd()).Append(' '); continue; }
            if (line.Length == 0) continue;

            if (line.StartsWith('[') && line.EndsWith(']'))
            {
                var name = line[1..^1].Trim();
                if (!sections.TryGetValue(name, out current))
                {
                    current = new List<string>();
                    sections[name] = current;
                }
                continue;
            }
            current?.Add(line);
        }
        return sections;
    }

    private static string StripComment(string line)
    {
        bool inQuote = false;
        for (int i = 0; i < line.Length; i++)
        {
            if (line[i] == '"') inQuote = !inQuote;
            else if (line[i] == ';' && !inQuote) return line[..i];
        }
        return line;
    }

    private static List<string> GetLines(Dictionary<string, List<string>> s, string name)
        => s.TryGetValue(name, out var l) ? l : new List<string>();

    private static (string Key, string Value) SplitKeyValue(string line)
    {
        int eq = line.IndexOf('=');
        if (eq < 0) return ("", line.Trim());
        return (line[..eq].Trim().Trim('"'), line[(eq + 1)..].Trim());
    }

    private static List<string> SplitCsv(string value)
    {
        var res = new List<string>();
        var sb = new StringBuilder();
        bool inQuote = false;
        foreach (var ch in value)
        {
            if (ch == '"') { inQuote = !inQuote; continue; }
            if (ch == ',' && !inQuote) { res.Add(sb.ToString().Trim()); sb.Clear(); continue; }
            sb.Append(ch);
        }
        res.Add(sb.ToString().Trim());
        return res;
    }

    #endregion
}
