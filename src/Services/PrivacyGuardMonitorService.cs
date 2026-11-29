using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Net.NetworkInformation;
using System.Text;
using System.Text.Json;

namespace xDriverUpdater.Services;

public sealed class PrivacyGuardStatus
{
    public bool IsIpcConnected { get; set; }
    public bool IsProcessRunning { get; set; }
    public int ProcessId { get; set; }
    public bool IsTunnelUp { get; set; }
    public bool IsConnecting { get; set; }
    public string TunnelState { get; set; } = "Unknown"; // Connected, Connecting, Reconnecting, Disconnected, Error, Unknown
    public string StatusMessage { get; set; } = "";
    public bool KillSwitchEnabled { get; set; }
    public bool AlwaysOnVpn { get; set; }
    public string TunnelIp { get; set; } = "";
    public string Carrier { get; set; } = "";
    public string ActivePeer { get; set; } = "";
    public long UptimeSeconds { get; set; }
    public string ExecutablePath { get; set; } = "";
    public DateTime CheckedAt { get; set; } = DateTime.Now;

    public string Headline => !IsProcessRunning
        ? "NOT RUNNING"
        : IsTunnelUp
            ? (string.IsNullOrWhiteSpace(Carrier) ? "Protected (Tunnel Active)" : $"Protected ({Carrier} Active)")
            : IsConnecting
                ? (TunnelState.Equals("Reconnecting", StringComparison.OrdinalIgnoreCase)
                    ? "Reconnecting VPN Tunnel..."
                    : "Connecting VPN Tunnel...")
                : TunnelState.Equals("Error", StringComparison.OrdinalIgnoreCase)
                    ? "VPN Error"
                    : "Running (Tunnel Disconnected)";

    public string BadgeText => !IsProcessRunning
        ? "STOPPED"
        : IsTunnelUp
            ? "PROTECTED"
            : IsConnecting
                ? (TunnelState.Equals("Reconnecting", StringComparison.OrdinalIgnoreCase) ? "RECONNECTING" : "CONNECTING")
                : TunnelState.Equals("Error", StringComparison.OrdinalIgnoreCase)
                    ? "ERROR"
                    : "IDLE";

    public string BadgeBg => !IsProcessRunning
        ? "#331417"
        : IsTunnelUp
            ? "#0E2918"
            : IsConnecting
                ? "#2B1B0E"
                : TunnelState.Equals("Error", StringComparison.OrdinalIgnoreCase)
                    ? "#331417"
                    : "#2B1B0E";

    public string BadgeFg => !IsProcessRunning
        ? "#EF4444"
        : IsTunnelUp
            ? "#22C55E"
            : IsConnecting
                ? "#FAAD3F"
                : TunnelState.Equals("Error", StringComparison.OrdinalIgnoreCase)
                    ? "#EF4444"
                    : "#FAAD3F";
}

public sealed class PrivacyGuardMonitorService
{
    public const string IpcPipeName = "xPrivacyGuard_StatusIpc_v1";

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNameCaseInsensitive = true
    };

    private sealed class IpcStatusPayload
    {
        public int ProtocolVersion { get; set; }
        public int Pid { get; set; }
        public string Status { get; set; } = "";
        public string StatusMessage { get; set; } = "";
        public bool IsConnected { get; set; }
        public bool IsConnecting { get; set; }
        public bool KillSwitchEnabled { get; set; }
        public bool AlwaysOnVpn { get; set; }
        public string AssignedIpv4 { get; set; } = "";
        public string ActivePeer { get; set; } = "";
        public string Carrier { get; set; } = "";
        public long UptimeSeconds { get; set; }
    }

    public PrivacyGuardStatus CheckStatus(string? configuredExePath = null)
    {
        var status = new PrivacyGuardStatus
        {
            ExecutablePath = ResolveExecutablePath(configuredExePath)
        };

        // 1. Ask xPrivacyGuard directly over Named Pipe IPC first (authoritative, zero false positives).
        var ipc = TryQueryIpc();
        if (ipc != null)
        {
            status.IsIpcConnected = true;
            status.IsProcessRunning = true;
            status.ProcessId = ipc.Pid;
            status.TunnelState = string.IsNullOrWhiteSpace(ipc.Status) ? "Unknown" : ipc.Status;
            status.StatusMessage = ipc.StatusMessage ?? "";
            status.IsTunnelUp = ipc.IsConnected || status.TunnelState.Equals("Connected", StringComparison.OrdinalIgnoreCase);
            status.KillSwitchEnabled = ipc.KillSwitchEnabled;
            status.AlwaysOnVpn = ipc.AlwaysOnVpn;
            status.TunnelIp = ipc.AssignedIpv4 ?? "";
            status.Carrier = ipc.Carrier ?? "";
            status.ActivePeer = ipc.ActivePeer ?? "";
            status.UptimeSeconds = ipc.UptimeSeconds;

            // Treat active Connecting/Reconnecting (or the first 15s of Always-On startup) as connecting.
            bool earlyAlwaysOnStart = ipc.AlwaysOnVpn
                && !status.IsTunnelUp
                && status.TunnelState.Equals("Disconnected", StringComparison.OrdinalIgnoreCase)
                && ipc.UptimeSeconds < 15;
            status.IsConnecting = ipc.IsConnecting
                || status.TunnelState.Equals("Connecting", StringComparison.OrdinalIgnoreCase)
                || status.TunnelState.Equals("Reconnecting", StringComparison.OrdinalIgnoreCase)
                || earlyAlwaysOnStart;

            if (ipc.Pid > 0)
            {
                try
                {
                    using var p = Process.GetProcessById(ipc.Pid);
                    var mainPath = p.MainModule?.FileName;
                    if (!string.IsNullOrWhiteSpace(mainPath))
                        status.ExecutablePath = mainPath;
                }
                catch { }
            }

            return status;
        }

        // 2. Fallback if xPrivacyGuard is not running or an older build without IPC is active.
        try
        {
            var procs = Process.GetProcessesByName("xPrivacyGuard");
            if (procs.Length > 0)
            {
                status.IsProcessRunning = true;
                status.ProcessId = procs[0].Id;
                try
                {
                    var mainPath = procs[0].MainModule?.FileName;
                    if (!string.IsNullOrWhiteSpace(mainPath))
                        status.ExecutablePath = mainPath;
                }
                catch { }
                foreach (var p in procs) p.Dispose();
            }
        }
        catch { }

        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.Name.Contains("xPrivacyGuard", StringComparison.OrdinalIgnoreCase) ||
                    nic.Description.Contains("xPrivacyGuard", StringComparison.OrdinalIgnoreCase))
                {
                    if (nic.OperationalStatus == OperationalStatus.Up)
                    {
                        status.IsTunnelUp = true;
                        status.TunnelState = "Connected";
                        var ipv4 = nic.GetIPProperties().UnicastAddresses
                            .FirstOrDefault(u => u.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork);
                        if (ipv4 != null)
                            status.TunnelIp = ipv4.Address.ToString();
                    }
                    break;
                }
            }
        }
        catch { }

        if (status.IsProcessRunning && !status.IsTunnelUp)
            status.TunnelState = "Disconnected";
        else if (!status.IsProcessRunning)
            status.TunnelState = "Stopped";

        return status;
    }

    private static IpcStatusPayload? TryQueryIpc(int timeoutMs = 450)
    {
        try
        {
            using var client = new NamedPipeClientStream(".", IpcPipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
            client.Connect(timeoutMs);
            client.ReadTimeout = timeoutMs;
            using var reader = new StreamReader(client, Encoding.UTF8, detectEncodingFromByteOrderMarks: false, bufferSize: 2048, leaveOpen: true);
            var line = reader.ReadLine();
            if (string.IsNullOrWhiteSpace(line)) return null;
            return JsonSerializer.Deserialize<IpcStatusPayload>(line, JsonOpts);
        }
        catch
        {
            return null;
        }
    }

    public static string ResolveExecutablePath(string? configuredPath = null)
    {
        if (!string.IsNullOrWhiteSpace(configuredPath) && File.Exists(configuredPath))
            return configuredPath;

        var candidates = new[]
        {
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "xPrograms", "xPrivacyGuard", "xPrivacyGuard.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "xPrivacyGuard", "xPrivacyGuard.exe")
        };

        foreach (var c in candidates)
        {
            if (File.Exists(c)) return c;
        }
        return candidates[0];
    }

    public (bool Success, string Message) LaunchPrivacyGuard(string? configuredPath = null)
    {
        var exe = ResolveExecutablePath(configuredPath);
        if (!File.Exists(exe))
            return (false, $"xPrivacyGuard executable not found at: {exe}");

        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = exe,
                WorkingDirectory = Path.GetDirectoryName(exe) ?? "",
                UseShellExecute = true
            });
            return (true, $"Launched xPrivacyGuard ({exe}).");
        }
        catch (Exception ex)
        {
            return (false, $"Failed to launch xPrivacyGuard: {ex.Message}");
        }
    }
}
