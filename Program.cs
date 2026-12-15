using KataProbe;

try
{
    var a = new Args(args);
    Out.Init(a.Get("log"));

    switch (a.Command)
    {
        case "help" or "-h" or "--help" or "/?":
            Out.Info(Commands.Help);
            return 0;

        case "eicar":
            return Commands.Eicar(a);
    }

    using var client = new KataClient(KataConfig.From(a));

    return a.Command switch
    {
        "submit" => await Commands.Submit(client, a),
        "results" => await Commands.Results(client, a),
        "scan" => await Commands.Scan(client, a),
        "dup" => await Commands.Dup(client, a),
        "burst" => await Commands.Burst(client, a),
        "delete" => await Commands.Delete(client, a),
        "raw" => await Commands.Raw(client, a),
        _ => Unknown(a.Command)
    };
}
catch (ArgumentException ex)
{
    Console.Error.WriteLine($"Error: {ex.Message}");
    Console.Error.WriteLine("Run 'kata-probe help' for usage.");
    return 2;
}
catch (Exception ex)
{
    Console.Error.WriteLine($"Unexpected error: {ex}");
    return 1;
}

static int Unknown(string command)
{
    Console.Error.WriteLine($"Unknown command '{command}'. Run 'kata-probe help'.");
    return 2;
}
