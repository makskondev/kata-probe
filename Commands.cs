using System.Collections.Concurrent;
using System.Diagnostics;

namespace KataProbe;

static class Commands
{
    public static readonly string[] AllStates = { "detect", "not detected", "processing", "error", "timeout" };

    // scanId must have no spaces/special characters (docs), so a hex GUID is the safe default.
    public static string NewScanId() => Guid.NewGuid().ToString("N");

    static bool IsProcessing(string state) => state.Contains("processing", StringComparison.OrdinalIgnoreCase);

    static string RequireFile(Args a)
    {
        var file = a.Require("file");
        if (!File.Exists(file)) throw new FileNotFoundException($"File not found: {file}");
        return file;
    }

    // ---- submit / results / delete / raw ----------------------------------------------------

    public static async Task<int> Submit(KataClient k, Args a)
    {
        var file = RequireFile(a);
        var id = a.Get("scan-id") ?? NewScanId();
        Out.Info($"scanId = {id}");
        var r = await k.SubmitAsync(file, id, a.Get("object-type") ?? "file");
        return r.IsSuccess ? 0 : 1;
    }

    public static async Task<int> Results(KataClient k, Args a)
    {
        var states = a.Get("state")?.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
                     ?? AllStates;
        var r = await k.ResultsAsync(states);
        PrintItems(ParseOk(r));
        return r.IsSuccess ? 0 : 1;
    }

    public static async Task<int> Delete(KataClient k, Args a)
    {
        var id = a.Get("scan-id");
        if (id is not null)
        {
            var r = await k.DeleteAsync(id);
            return r.IsSuccess ? 0 : 1;
        }

        if (a.Flag("all"))
        {
            if (!a.Flag("yes-delete-all"))
            {
                Out.Info("Refusing: --all removes the results of EVERY object of this sensorId. Add --yes-delete-all if you really mean it.");
                return 2;
            }

            var r = await k.DeleteAllAsync();
            return r.IsSuccess ? 0 : 1;
        }

        throw new ArgumentException("Specify --scan-id <id> (or --all --yes-delete-all).");
    }

    public static async Task<int> Raw(KataClient k, Args a)
    {
        if (a.Positional.Count < 2)
            throw new ArgumentException("usage: raw <METHOD> <path>   e.g. raw GET scans/state?state=processing  (placeholders: {sensorId}, {instanceId})");

        var r = await k.RawAsync(new HttpMethod(a.Positional[0].ToUpperInvariant()), a.Positional[1]);
        return r.IsSuccess ? 0 : 1;
    }

    // ---- scan: the full happy path with timings ---------------------------------------------

    public static async Task<int> Scan(KataClient k, Args a)
    {
        var file = RequireFile(a);
        var id = a.Get("scan-id") ?? NewScanId();
        var interval = TimeSpan.FromSeconds(Math.Max(1, a.GetInt("poll-interval", 2)));
        var timeout = TimeSpan.FromSeconds(a.GetInt("timeout", 600));
        var verbosePoll = a.Flag("verbose-poll");

        Out.Info($"scanId = {id}");
        var clock = Stopwatch.StartNew();

        var sub = await k.SubmitAsync(file, id);
        if (!sub.IsSuccess)
        {
            Out.Info("Submit failed, nothing to poll.");
            return 1;
        }

        var submitMs = clock.ElapsedMilliseconds;
        string? lastState = null;
        var firstPoll = true;
        var notListedPolls = 0;
        ScanItem? finalItem = null;

        while (clock.Elapsed < timeout)
        {
            await Task.Delay(interval);

            var res = await k.ResultsAsync(AllStates, verbose: firstPoll || verbosePoll);
            firstPoll = false;

            if (!res.IsSuccess)
            {
                Out.Info($"[{Stamp(clock)}] results request returned {res.Short}");
                if (res.Status == 204) notListedPolls++;
                if (res.Status is 0 or >= 500 or 429) continue;
                if (res.Status == 204) { LogState(clock, "<empty list>", ref lastState, 0); continue; }
                continue;
            }

            var items = ParseOk(res);
            var mine = items.FirstOrDefault(i => i.ScanId == id);
            if (mine is null) notListedPolls++;

            LogState(clock, mine?.State ?? "<not listed>", ref lastState, items.Count);

            if (mine is not null && !IsProcessing(mine.State))
            {
                finalItem = mine;
                break;
            }
        }

        Out.Info("");
        Out.Info("=========== SUMMARY ===========");
        Out.Info($"scanId:                 {id}");
        Out.Info($"submit round-trip:      {submitMs} ms");
        if (finalItem is null)
        {
            Out.Info($"result:                 NOT FINISHED within {timeout.TotalSeconds:0}s (last state: {lastState ?? "n/a"})");
        }
        else
        {
            Out.Info($"final state:            {finalItem.State}");
            Out.Info($"time to verdict:        {clock.Elapsed.TotalSeconds:0.0} s (poll interval {interval.TotalSeconds:0}s)");
            Out.Info($"raw item:               {finalItem.Raw}");
        }
        Out.Info($"polls without our item: {notListedPolls}");

        if (!a.Flag("keep"))
        {
            Out.Info("");
            Out.Info("-- cleanup: DELETE our scan result");
            var del = await k.DeleteAsync(id);
            if (del.IsSuccess)
            {
                var check = await k.ResultsAsync(AllStates, verbose: false);
                var stillThere = ParseOk(check).Any(i => i.ScanId == id);
                Out.Info($"after delete, scan is {(stillThere ? "STILL LISTED" : "gone from the list")} (results request: {check.Short})");
            }
        }

        return finalItem is null ? 1 : 0;
    }

    static void LogState(Stopwatch clock, string state, ref string? last, int total)
    {
        if (state == last) return;
        Out.Info($"[{Stamp(clock)}] state: {state}   (items in list: {total})");
        last = state;
    }

    static string Stamp(Stopwatch sw) => sw.Elapsed.ToString(@"mm\:ss\.f");

    // ---- dup: same scanId twice + delete idempotency ----------------------------------------

    public static async Task<int> Dup(KataClient k, Args a)
    {
        var file = RequireFile(a);
        var id = a.Get("scan-id") ?? NewScanId();
        var wait = a.GetInt("wait", 15);

        Out.Info($"scanId = {id}");
        Out.Info("== POST #1");
        var p1 = await k.SubmitAsync(file, id);
        Out.Info("== POST #2 (same scanId)");
        var p2 = await k.SubmitAsync(file, id);

        Out.Info($"== waiting {wait}s for processing");
        await Task.Delay(TimeSpan.FromSeconds(wait));

        Out.Info("== GET results");
        var g1 = await k.ResultsAsync(AllStates);
        var items1 = ParseOk(g1);
        var count1 = items1.Count(i => i.ScanId == id);
        Out.Info($"entries with our scanId: {count1}");

        Out.Info("== DELETE #1");
        var d1 = await k.DeleteAsync(id);
        Out.Info("== DELETE #2 (should show what a repeated delete returns)");
        var d2 = await k.DeleteAsync(id);

        Out.Info("== GET results after delete");
        var g2 = await k.ResultsAsync(AllStates, verbose: false);
        var count2 = ParseOk(g2).Count(i => i.ScanId == id);

        Out.Info("");
        Out.Info("=========== SUMMARY ===========");
        Out.Info($"POST #1: {p1.Short}   POST #2 (duplicate scanId): {p2.Short}");
        Out.Info($"entries for scanId after two POSTs: {count1}   (1 = deduplicated or overwritten, 2 = duplicated)");
        Out.Info($"DELETE #1: {d1.Short}   DELETE #2: {d2.Short}   (results request after delete: {g2.Short})");
        Out.Info($"entries after delete: {count2}");
        return 0;
    }

    // ---- burst: rate-limit probing -----------------------------------------------------------

    public static async Task<int> Burst(KataClient k, Args a)
    {
        var file = RequireFile(a);
        var count = a.GetInt("count", 20);
        var parallel = Math.Max(1, a.GetInt("parallel", 4));

        if (!a.Flag("yes"))
        {
            Out.Info($"This submits {count} files ({parallel} in parallel) to a SHARED antivirus service to look for 429 limits.");
            Out.Info("Agree it with the KATA owners first, then re-run with --yes.");
            return 2;
        }

        var ids = Enumerable.Range(0, count).Select(_ => NewScanId()).ToList();
        var replies = new ConcurrentBag<(string Id, Reply Reply)>();

        var sw = Stopwatch.StartNew();
        await Parallel.ForEachAsync(ids,
            new ParallelOptions { MaxDegreeOfParallelism = parallel },
            async (id, _) => replies.Add((id, await k.SubmitAsync(file, id, "file", verbose: false))));
        sw.Stop();

        Out.Info($"Sent {count} requests in {sw.Elapsed.TotalSeconds:0.0}s ({count / Math.Max(0.001, sw.Elapsed.TotalSeconds):0.0} req/s)");
        foreach (var g in replies.GroupBy(r => r.Reply.Short).OrderBy(g => g.Key))
            Out.Info($"  {g.Key}: {g.Count()}");

        var lat = replies.Select(r => r.Reply.Elapsed.TotalMilliseconds).OrderBy(x => x).ToList();
        Out.Info($"Latency ms: min {lat.First():0}, median {lat[lat.Count / 2]:0}, max {lat.Last():0}");

        var retryAfter = replies.Select(r => r.Reply.Header("Retry-After")).Where(x => x is not null).Distinct().ToList();
        Out.Info($"Retry-After values seen: {(retryAfter.Count == 0 ? "none" : string.Join(", ", retryAfter))}");

        if (!a.Flag("keep"))
        {
            Out.Info("-- cleanup");
            foreach (var (id, reply) in replies.Where(r => r.Reply.IsSuccess))
                await k.DeleteAsync(id, verbose: false);
        }

        return 0;
    }

    // ---- eicar ------------------------------------------------------------------------------

    public static int Eicar(Args a)
    {
        var path = a.Get("out") ?? "eicar.com.txt";
        // Split on purpose: keeps endpoint AV from quarantining this source file.
        var content = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!" + "$H+H*";
        File.WriteAllText(path, content, System.Text.Encoding.ASCII);
        Out.Info($"Wrote the standard EICAR test file to {path}. Endpoint AV may quarantine it; tell your security team before submitting it to KATA.");
        return 0;
    }

    // ---- helpers ----------------------------------------------------------------------------

    static List<ScanItem> ParseOk(Reply r) =>
        r.Status == 200 ? ResultParser.Parse(r.Body) : new List<ScanItem>();

    static void PrintItems(List<ScanItem> items)
    {
        Out.Info($"Parsed {items.Count} item(s):");
        foreach (var i in items) Out.Info($"  {i.ScanId,-34} {i.State}");
    }

    public const string Help = """
        kata-probe — manual probe for the KATA 5.1 external-system scanner API

        USAGE
          kata-probe <command> [options]

        CONNECTION (option or environment variable)
          --base-url <url>        KATA_BASE_URL       e.g. https://10.10.10.1:443
          --sensor-id <uuid>      KATA_SENSOR_ID      id of the registered external system
          --instance-id <id>      KATA_INSTANCE_ID    optional sensorInstanceId
          --cert <pem> --key <pem>                    client certificate + key (PEM)   KATA_CERT / KATA_KEY
          --pfx <file> [--pfx-password <pw>]          or a PKCS#12 bundle              KATA_PFX / KATA_PFX_PASSWORD
          --ca <pem>              KATA_CA             trust this CA for the server certificate
          --insecure              KATA_INSECURE=1     skip server certificate validation (diagnostics only)
          --results-path <p>      default "scans/state"; try "scans" if the docs/version differ
          --request-timeout <s>   default 300
          --log <file>            mirror all output to a file
          --full                  do not truncate response bodies

        COMMANDS
          submit  --file F [--scan-id ID] [--object-type file]
                                  POST one file, print the raw reply
          results [--state detect,not detected,processing,error,timeout]
                                  GET results list, print raw body and parsed items
          scan    --file F [--scan-id ID] [--poll-interval 2] [--timeout 600] [--keep] [--verbose-poll]
                                  full flow: POST, poll until a final state, timings, then DELETE
          dup     --file F [--scan-id ID] [--wait 15]
                                  POST twice with the same scanId; GET; DELETE twice
          burst   --file F [--count 20] [--parallel 4] [--keep] --yes
                                  parallel POSTs to look for 429 / Retry-After
          delete  --scan-id ID    DELETE one result      (--all --yes-delete-all wipes the whole sensor!)
          raw     <METHOD> <path> any body-less request; path relative to the sensor root,
                                  or starting with "/" for an absolute path ({sensorId} is substituted)
          eicar   [--out file]    write the harmless standard EICAR test file
          help
        """;
}
