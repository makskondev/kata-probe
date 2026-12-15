using System.Text.Json;

namespace KataProbe;

sealed record ScanItem(string ScanId, string State, string Raw);

/// <summary>
/// Tolerant parser for the "get scan results" response. The 5.1 docs do not show the JSON shape,
/// so we accept an array or an object wrapping arrays, scanId as string or number,
/// and state as string or array of strings.
/// </summary>
static class ResultParser
{
    static readonly string[] IdNames = { "scanId", "scan_id", "id" };
    static readonly string[] StateNames = { "state", "status", "verdict", "result" };

    public static List<ScanItem> Parse(string body)
    {
        var list = new List<ScanItem>();
        if (string.IsNullOrWhiteSpace(body)) return list;

        try
        {
            using var doc = JsonDocument.Parse(body);
            Collect(doc.RootElement, list);
        }
        catch (JsonException ex)
        {
            Out.Info($"  (response body is not valid JSON: {ex.Message})");
        }

        return list;
    }

    static void Collect(JsonElement e, List<ScanItem> list)
    {
        switch (e.ValueKind)
        {
            case JsonValueKind.Array:
                foreach (var item in e.EnumerateArray()) Collect(item, list);
                break;

            case JsonValueKind.Object:
                var id = FindString(e, IdNames);
                if (id is not null)
                {
                    list.Add(new ScanItem(id, FindState(e) ?? "?", e.GetRawText()));
                    break;
                }

                foreach (var p in e.EnumerateObject())
                    if (p.Value.ValueKind is JsonValueKind.Array or JsonValueKind.Object)
                        Collect(p.Value, list);
                break;
        }
    }

    static string? FindString(JsonElement obj, string[] names)
    {
        foreach (var n in names)
        foreach (var p in obj.EnumerateObject())
        {
            if (!p.Name.Equals(n, StringComparison.OrdinalIgnoreCase)) continue;
            return p.Value.ValueKind switch
            {
                JsonValueKind.String => p.Value.GetString(),
                JsonValueKind.Number => p.Value.GetRawText(),
                _ => null
            };
        }

        return null;
    }

    static string? FindState(JsonElement obj)
    {
        foreach (var n in StateNames)
        foreach (var p in obj.EnumerateObject())
        {
            if (!p.Name.Equals(n, StringComparison.OrdinalIgnoreCase)) continue;
            return p.Value.ValueKind switch
            {
                JsonValueKind.String => p.Value.GetString(),
                JsonValueKind.Array => string.Join(", ",
                    p.Value.EnumerateArray().Select(x => x.ValueKind == JsonValueKind.String ? x.GetString() : x.GetRawText())),
                _ => p.Value.GetRawText()
            };
        }

        return null;
    }
}
