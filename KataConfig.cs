namespace KataProbe;

sealed record KataConfig(
    string BaseUrl,
    string SensorId,
    string? InstanceId,
    string? CertPath,
    string? KeyPath,
    string? PfxPath,
    string? PfxPassword,
    string? CaPath,
    bool Insecure,
    int RequestTimeoutSec,
    string ResultsPath,
    int BodyLimit)
{
    public static KataConfig From(Args a) => new(
        BaseUrl: a.Require("base-url", "KATA_BASE_URL").TrimEnd('/'),
        SensorId: a.Require("sensor-id", "KATA_SENSOR_ID"),
        InstanceId: a.Get("instance-id", "KATA_INSTANCE_ID"),
        CertPath: a.Get("cert", "KATA_CERT"),
        KeyPath: a.Get("key", "KATA_KEY"),
        PfxPath: a.Get("pfx", "KATA_PFX"),
        PfxPassword: a.Get("pfx-password", "KATA_PFX_PASSWORD"),
        CaPath: a.Get("ca", "KATA_CA"),
        Insecure: a.Flag("insecure", "KATA_INSECURE"),
        RequestTimeoutSec: a.GetInt("request-timeout", 300),
        // KATA 5.1 docs show ".../scans/state?..."; older docs show ".../scans?...". Switch with --results-path scans.
        ResultsPath: (a.Get("results-path") ?? "scans/state").Trim('/'),
        BodyLimit: a.Flag("full") ? int.MaxValue : 4000);
}
