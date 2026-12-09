namespace Paperwasp.Sys;

/// <summary>
/// Networked commands need a person at the keyboard (brief §3.1): the plan is shown and "yes" must be typed at
/// an interactive terminal. With redirected input they refuse, unless PAPERWASP_OWNER_APPROVED=yes is set AND the
/// owner has recorded standing permission in the config (D5: not granted).
/// </summary>
public sealed class Gate(TextReader input, TextWriter output, bool inputRedirected, Func<string, string?> env, bool standingPermission)
{
    public const string EnvVar = "PAPERWASP_OWNER_APPROVED";

    public static Gate ForConsole(bool standingPermission) =>
        new(Console.In, Console.Out, Console.IsInputRedirected, Environment.GetEnvironmentVariable, standingPermission);

    /// <summary>Shows the plan and returns true only on an explicit go-ahead.</summary>
    public bool Confirm(string plan, long requestCount)
    {
        output.WriteLine("── Plan ────────────────────────────────────────────────────");
        output.WriteLine(plan);
        output.WriteLine("────────────────────────────────────────────────────────────");
        output.WriteLine($"This sends about {requestCount} request(s) to the forum.");
        var approvedByEnv = string.Equals(env(EnvVar), "yes", StringComparison.Ordinal);
        if (inputRedirected)
        {
            if (approvedByEnv && standingPermission)
            {
                output.WriteLine($"{EnvVar}=yes with standing permission: going ahead.");
                return true;
            }
            output.WriteLine(approvedByEnv
                ? $"Refused: {EnvVar} is set but no standing permission is recorded (safety.standing_permission). Run it in your own terminal."
                : "Refused: input is redirected. Networked commands need a person typing \"yes\" at a terminal.");
            return false;
        }
        output.Write("Type yes to go ahead: ");
        output.Flush();
        var answer = input.ReadLine();
        var ok = string.Equals(answer?.Trim(), "yes", StringComparison.OrdinalIgnoreCase);
        output.WriteLine(ok ? "Going ahead." : "Cancelled.");
        return ok;
    }
}
