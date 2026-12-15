using System.Diagnostics;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace KataProbe;

sealed record Reply(
    int Status,
    string Reason,
    string Body,
    TimeSpan Elapsed,
    IReadOnlyDictionary<string, string> Headers)
{
    public bool IsSuccess => Status is >= 200 and < 300;
    public string? Header(string name) => Headers.TryGetValue(name, out var v) ? v : null;
    public string Short => Status == 0 ? $"ERROR ({Reason})" : Status.ToString();
}

/// <summary>Thin wrapper over the KATA external-system scanner API with full request/response logging.</summary>
sealed class KataClient : IDisposable
{
    readonly KataConfig _cfg;
    readonly HttpClient _http;
    readonly X509Certificate2Collection? _ca;
    int _serverCertLogged;

    public KataClient(KataConfig cfg)
    {
        _cfg = cfg;

        var clientCert = LoadClientCert(cfg);
        Out.Info($"Client certificate: {clientCert.Subject}, valid until {clientCert.NotAfter:yyyy-MM-dd}, thumbprint {clientCert.Thumbprint}");

        _ca = LoadCa(cfg.CaPath);
        if (cfg.Insecure) Out.Info("WARNING: server certificate validation is DISABLED (--insecure).");

        var handler = new SocketsHttpHandler
        {
            ConnectTimeout = TimeSpan.FromSeconds(15),
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
            SslOptions = new SslClientAuthenticationOptions
            {
                ClientCertificates = new X509CertificateCollection { clientCert },
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                RemoteCertificateValidationCallback = ValidateServer
            }
        };

        _http = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
    }

    string Root => $"{_cfg.BaseUrl}/kata/scanner/v1/sensors/{Uri.EscapeDataString(_cfg.SensorId)}";

    string InstanceQuery(string prefix) =>
        string.IsNullOrEmpty(_cfg.InstanceId) ? "" : $"{prefix}sensorInstanceId={Uri.EscapeDataString(_cfg.InstanceId)}";

    // ---- API calls -------------------------------------------------------------------------

    /// <summary>POST .../scans — multipart/form-data: content (file), scanId, objectType (same field order as the cURL example).</summary>
    public async Task<Reply> SubmitAsync(string filePath, string scanId, string objectType = "file", bool verbose = true)
    {
        var url = $"{Root}/scans{InstanceQuery("?")}";

        var boundary = Guid.NewGuid().ToString("N");
        using var form = new MultipartFormDataContent(boundary);

        var fileContent = new StreamContent(File.OpenRead(filePath));
        fileContent.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        form.Add(fileContent, "content", Path.GetFileName(filePath));
        form.Add(Field(scanId), "scanId");
        form.Add(Field(objectType), "objectType");

        // cURL sends an unquoted boundary; .NET quotes it by default. Mirror cURL to avoid parser quirks.
        form.Headers.Remove("Content-Type");
        form.Headers.TryAddWithoutValidation("Content-Type", $"multipart/form-data; boundary={boundary}");

        using var req = new HttpRequestMessage(HttpMethod.Post, url) { Content = form };
        return await SendAsync(req, verbose, $"file={Path.GetFileName(filePath)} ({new FileInfo(filePath).Length} bytes), scanId={scanId}");
    }

    /// <summary>GET .../scans/state?sensorInstanceId=..&amp;state=a,b,c (path configurable via --results-path).</summary>
    public async Task<Reply> ResultsAsync(IEnumerable<string> states, bool verbose = true)
    {
        var stateParam = string.Join(",", states.Select(Uri.EscapeDataString));
        var url = $"{Root}/{_cfg.ResultsPath}{InstanceQuery("?")}{(string.IsNullOrEmpty(_cfg.InstanceId) ? "?" : "&")}state={stateParam}";

        using var req = new HttpRequestMessage(HttpMethod.Get, url);
        return await SendAsync(req, verbose);
    }

    /// <summary>DELETE .../scans/{scanId}. Never called without a scanId from here (that would wipe every result of the sensor).</summary>
    public async Task<Reply> DeleteAsync(string scanId, bool verbose = true)
    {
        using var req = new HttpRequestMessage(HttpMethod.Delete, $"{Root}/scans/{Uri.EscapeDataString(scanId)}");
        return await SendAsync(req, verbose);
    }

    /// <summary>DELETE .../scans — per the docs this removes the results of ALL objects of the sensor. Explicit opt-in only.</summary>
    public async Task<Reply> DeleteAllAsync()
    {
        using var req = new HttpRequestMessage(HttpMethod.Delete, $"{Root}/scans");
        return await SendAsync(req, true);
    }

    /// <summary>Arbitrary body-less request, handy for endpoints not covered above (e.g. the limits request).</summary>
    public async Task<Reply> RawAsync(HttpMethod method, string path)
    {
        path = path.Replace("{sensorId}", Uri.EscapeDataString(_cfg.SensorId))
                   .Replace("{instanceId}", Uri.EscapeDataString(_cfg.InstanceId ?? ""));

        var url = path.StartsWith("http", StringComparison.OrdinalIgnoreCase) ? path
            : path.StartsWith('/') ? _cfg.BaseUrl + path
            : $"{Root}/{path}";

        using var req = new HttpRequestMessage(method, url);
        return await SendAsync(req, true);
    }

    // ---- plumbing --------------------------------------------------------------------------

    async Task<Reply> SendAsync(HttpRequestMessage req, bool verbose, string? note = null)
    {
        if (verbose) Out.Info($"--> {req.Method} {req.RequestUri}{(note is null ? "" : $"   [{note}]")}");

        var sw = Stopwatch.StartNew();
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(_cfg.RequestTimeoutSec));
            using var resp = await _http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, cts.Token);
            var body = await resp.Content.ReadAsStringAsync(cts.Token);
            sw.Stop();

            var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var h in resp.Headers.Concat(resp.Content.Headers))
                headers[h.Key] = string.Join(", ", h.Value);

            var reply = new Reply((int)resp.StatusCode, resp.ReasonPhrase ?? "", body, sw.Elapsed, headers);

            if (verbose)
            {
                Out.Info($"<-- {reply.Status} {reply.Reason} in {sw.ElapsedMilliseconds} ms");
                foreach (var (k, v) in headers) Out.Info($"    {k}: {v}");
                if (body.Length > 0)
                {
                    var shown = body.Length > _cfg.BodyLimit ? body[.._cfg.BodyLimit] + $"... [{body.Length - _cfg.BodyLimit} more chars, use --full]" : body;
                    Out.Info($"    body: {shown}");
                }
                else
                {
                    Out.Info("    body: <empty>");
                }
            }

            return reply;
        }
        catch (Exception ex)
        {
            sw.Stop();
            var msg = ex.InnerException is null ? ex.Message : $"{ex.Message} -> {ex.InnerException.Message}";
            if (verbose) Out.Info($"<-- FAILED after {sw.ElapsedMilliseconds} ms: {ex.GetType().Name}: {msg}");
            return new Reply(0, ex.GetType().Name, msg, sw.Elapsed, new Dictionary<string, string>());
        }
    }

    static StringContent Field(string value)
    {
        var c = new StringContent(value);
        c.Headers.ContentType = null; // plain form field, like cURL -F
        return c;
    }

    bool ValidateServer(object sender, X509Certificate? cert, X509Chain? chain, SslPolicyErrors errors)
    {
        if (cert is not null && Interlocked.Exchange(ref _serverCertLogged, 1) == 0)
        {
            var c = new X509Certificate2(cert);
            Out.Info($"Server certificate: {c.Subject} | issuer {c.Issuer} | valid until {c.NotAfter:yyyy-MM-dd} | thumbprint {c.Thumbprint} | TLS policy errors: {errors}");
        }

        if (_cfg.Insecure) return true;

        if (_ca is { Count: > 0 })
        {
            if (cert is null) return false;
            using var c2 = new X509Certificate2(cert);
            using var ch = new X509Chain();
            ch.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            ch.ChainPolicy.CustomTrustStore.AddRange(_ca);
            ch.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;

            var ok = ch.Build(c2);
            if (!ok)
                Out.Info("Server certificate chain is NOT trusted by --ca: " +
                         string.Join("; ", ch.ChainStatus.Select(s => s.StatusInformation.Trim())));
            if ((errors & SslPolicyErrors.RemoteCertificateNameMismatch) != 0)
                Out.Info("NOTE: host name does not match the server certificate (ignored with --ca; check SAN before production).");
            return ok;
        }

        return errors == SslPolicyErrors.None;
    }

    static X509Certificate2 LoadClientCert(KataConfig cfg)
    {
        if (!string.IsNullOrEmpty(cfg.PfxPath))
            return X509CertificateLoader.LoadPkcs12FromFile(cfg.PfxPath, cfg.PfxPassword);

        if (string.IsNullOrEmpty(cfg.CertPath) || string.IsNullOrEmpty(cfg.KeyPath))
            throw new ArgumentException("Client certificate required: use --cert + --key (PEM) or --pfx [--pfx-password].");

        using var pem = X509Certificate2.CreateFromPemFile(cfg.CertPath, cfg.KeyPath);
        // Round-trip through PFX so the private key is usable by SChannel on Windows (ephemeral PEM keys are not).
        return X509CertificateLoader.LoadPkcs12(pem.Export(X509ContentType.Pfx), null);
    }

    static X509Certificate2Collection? LoadCa(string? path)
    {
        if (string.IsNullOrEmpty(path)) return null;

        var col = new X509Certificate2Collection();
        try { col.ImportFromPemFile(path); } catch (Exception) { /* maybe DER */ }
        if (col.Count == 0) col.Add(X509CertificateLoader.LoadCertificate(File.ReadAllBytes(path)));

        Out.Info($"Trusted CA(s) from {path}: {string.Join(", ", col.Select(c => c.Subject))}");
        return col;
    }

    public void Dispose() => _http.Dispose();
}
