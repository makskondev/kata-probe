namespace KataProbe;

/// <summary>Console output, optionally mirrored to a log file.</summary>
static class Out
{
    static StreamWriter? _file;
    static readonly object Gate = new();

    public static void Init(string? logPath)
    {
        if (string.IsNullOrWhiteSpace(logPath)) return;
        _file = new StreamWriter(logPath, append: true) { AutoFlush = true };
        Info($"--- log started {DateTime.Now:yyyy-MM-dd HH:mm:ss} ---");
    }

    public static void Info(string message)
    {
        lock (Gate)
        {
            Console.WriteLine(message);
            _file?.WriteLine($"{DateTime.Now:HH:mm:ss.fff} {message}");
        }
    }
}
