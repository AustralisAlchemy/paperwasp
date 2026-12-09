using System.Diagnostics;
using System.Text;

namespace Paperwasp.Sys;

/// <summary>
/// Windows toast notifications without a package (brief §7.3): a hidden powershell.exe shows a ToastText02 under
/// PowerShell's AppUserModelID. Never throws; the log always gets the same text. Off Windows it does nothing.
/// </summary>
public static class Notify
{
    private const string AppId = @"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe";

    /// <summary>The PowerShell script that shows the toast (strings as single-quoted literals).</summary>
    public static string Script(string title, string text)
    {
        static string Q(string s) => "'" + s.Replace("'", "''", StringComparison.Ordinal).Replace("\r", " ", StringComparison.Ordinal).Replace("\n", " ", StringComparison.Ordinal) + "'";
        return string.Join("\n",
            "$ErrorActionPreference = 'Stop'",
            "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] > $null",
            "$x = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)",
            "$n = $x.GetElementsByTagName('text')",
            $"$null = $n.Item(0).AppendChild($x.CreateTextNode({Q(title)}))",
            $"$null = $n.Item(1).AppendChild($x.CreateTextNode({Q(text.Length > 250 ? text[..250] + "..." : text)}))",
            "$t = [Windows.UI.Notifications.ToastNotification]::new($x)",
            $"[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier({Q(AppId)}).Show($t)");
    }

    public static bool Toast(string title, string text)
    {
        if (!OperatingSystem.IsWindows()) return false;
        try
        {
            var encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(Script(title, text)));
            using var p = Process.Start(new ProcessStartInfo("powershell.exe", $"-NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand {encoded}")
            {
                UseShellExecute = false, CreateNoWindow = true,
            });
            p?.WaitForExit(30_000);
            return p is { HasExited: true, ExitCode: 0 };
        }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or InvalidOperationException or IOException)
        {
            return false;
        }
    }
}
