namespace KataProbe;

/// <summary>Minimal CLI parser: "command --name value --flag positional...".</summary>
sealed class Args
{
    static readonly HashSet<string> BoolFlags = new(StringComparer.OrdinalIgnoreCase)
    {
        "insecure", "keep", "yes", "all", "yes-delete-all", "full", "verbose-poll"
    };

    readonly Dictionary<string, string> _values = new(StringComparer.OrdinalIgnoreCase);
    readonly HashSet<string> _flags = new(StringComparer.OrdinalIgnoreCase);

    public string Command { get; }
    public List<string> Positional { get; } = new();

    public Args(string[] argv)
    {
        Command = argv.Length > 0 ? argv[0].ToLowerInvariant() : "help";

        for (var i = 1; i < argv.Length; i++)
        {
            var a = argv[i];
            if (!a.StartsWith("--", StringComparison.Ordinal))
            {
                Positional.Add(a);
                continue;
            }

            var name = a[2..];
            var eq = name.IndexOf('=');
            if (eq >= 0)
            {
                _values[name[..eq]] = name[(eq + 1)..];
                continue;
            }

            if (BoolFlags.Contains(name))
            {
                _flags.Add(name);
                continue;
            }

            if (i + 1 >= argv.Length)
                throw new ArgumentException($"Option --{name} requires a value");
            _values[name] = argv[++i];
        }
    }

    public bool Flag(string name, string? env = null) =>
        _flags.Contains(name) ||
        (env is not null && Environment.GetEnvironmentVariable(env) is "1" or "true");

    public string? Get(string name, string? env = null) =>
        _values.TryGetValue(name, out var v)
            ? v
            : env is null ? null : Environment.GetEnvironmentVariable(env);

    public string Require(string name, string? env = null) =>
        Get(name, env) ?? throw new ArgumentException(
            $"Missing --{name}" + (env is null ? "" : $" (or environment variable {env})"));

    public int GetInt(string name, int fallback) =>
        int.TryParse(Get(name), out var n) ? n : fallback;
}
