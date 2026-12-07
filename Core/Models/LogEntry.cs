namespace ATSisNetworkScanningSystem.Core.Models;

public enum LogSeverity
{
    Info,
    Success,
    Warning,
    Error
}

public sealed class LogEntry
{
    public DateTime Timestamp { get; init; } = DateTime.Now;
    public LogSeverity Severity { get; init; } = LogSeverity.Info;
    public string Module { get; init; } = "Core";
    public string Message { get; init; } = string.Empty;

    public string FormattedTime => Timestamp.ToString("HH:mm:ss.fff");
}
