using System.Text.RegularExpressions;

var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();

app.UseDefaultFiles();
app.UseStaticFiles();

app.MapGet("/api/sample", () => Results.Ok(new
{
    sampleLogs = """
    2026-12-02 10:14:02 10.0.1.15 GET /api/v2/grants - 443 - 192.168.1.40 200 0 0 142
    2026-12-02 10:14:15 10.0.1.15 POST /api/v2/compliance - 443 - 192.168.1.40 500 19 0 3840
    2026-12-02 10:14:16 [WindowsEvent] CRITICAL EventID=1309 Source=ASP.NET: Config error in web.config (0x8007000d)
    2026-12-02 10:15:01 10.0.1.15 POST /api/v2/compliance - 443 - 192.168.1.42 503 0 0 5120
    2026-12-02 10:15:03 [AppLog] ERROR SqlException: Execution Timeout Expired on dbo.GrantProposals
    2026-12-02 10:16:10 [SMTP] ERROR 550 5.7.1 Relay denied on port 25 (TLS required)
    """
}));

app.MapPost("/api/analyze", (LogRequest req) =>
{
    var lines = (req.LogText ?? "").Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
    var incidents = new List<Incident>();
    var latencies = new List<int>();

    foreach (var line in lines)
    {
        var iisMatch = Regex.Match(line, @"\s(500|503|404)\s(\d+)\s\d+\s(\d+)$");
        if (iisMatch.Success)
        {
            var status = iisMatch.Groups[1].Value;
            var subStatus = iisMatch.Groups[2].Value;
            var ms = int.Parse(iisMatch.Groups[3].Value);
            latencies.Add(ms);

            var rec = (status, subStatus) switch
            {
                ("500", "19") => "Validate web.config XML syntax and IIS App Pool permissions.",
                ("503", _) => "Check IIS Application Pool state and worker process crashes.",
                _ => "Inspect application stdout logs and endpoint routing."
            };

            incidents.Add(new Incident("CRITICAL", "IIS W3C", $"HTTP {status}.{subStatus} ({ms}ms)", line, rec));
            continue;
        }

        var okMatch = Regex.Match(line, @"\s200\s\d+\s\d+\s(\d+)$");
        if (okMatch.Success)
        {
            latencies.Add(int.Parse(okMatch.Groups[1].Value));
            continue;
        }

        if (line.Contains("CRITICAL", StringComparison.OrdinalIgnoreCase) || line.Contains("ERROR", StringComparison.OrdinalIgnoreCase))
        {
            var source = line.Contains("[SMTP]") ? "SMTP Relay"
                       : line.Contains("[WindowsEvent]") ? "Windows Event"
                       : "Application / SQL";

            var rec = source switch
            {
                "SMTP Relay" => "Verify SMTP port 587/TLS credentials and relay allowlist.",
                "Windows Event" => "Review Event Viewer Application Log and recent config deployments.",
                _ => "Check SQL Server blocking sessions (sp_who2) and query timeouts."
            };

            incidents.Add(new Incident(line.Contains("CRITICAL") ? "CRITICAL" : "HIGH", source, "Service Error Detected", line, rec));
        }
    }

    var avgLatency = latencies.Count > 0 ? Math.Round(latencies.Average(), 1) : 0;
    var rca = $"# Automated RCA Summary ({DateTime.UtcNow:yyyy-MM-dd HH:mm} UTC)\n" +
              $"- **Lines Scanned:** {lines.Length}\n" +
              $"- **Incidents Flagged:** {incidents.Count}\n" +
              $"- **Average IIS Latency:** {avgLatency} ms\n\n" +
              string.Join("\n", incidents.Select((i, idx) => $"{idx + 1}. **[{i.Severity}] {i.Source} — {i.Signature}**\n   - Action: {i.Recommendation}"));

    return Results.Ok(new { totalLines = lines.Length, incidentCount = incidents.Count, avgLatencyMs = avgLatency, incidents, rca });
});

app.Run();

record LogRequest(string LogText);
record Incident(string Severity, string Source, string Signature, string RawLine, string Recommendation);
