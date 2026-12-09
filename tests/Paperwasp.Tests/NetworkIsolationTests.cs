using System.Net;
using System.Net.Http;
using System.Reflection;
using System.Reflection.Emit;

namespace Paperwasp.Tests;

/// <summary>
/// Only Fetcher (and, later, the mirror's AssetFetcher) may touch networking types. This scans the compiled IL of
/// every Paperwasp assembly for calls into them, so it tests what could open a connection, not names in source.
/// </summary>
public class NetworkIsolationTests
{
    private static readonly string[] AllowedTypes = ["Paperwasp.Net.Fetcher", "Paperwasp.Net.AssetFetcher"];

    private static readonly Dictionary<short, OpCode> OpCodesByValue = typeof(OpCodes)
        .GetFields(BindingFlags.Public | BindingFlags.Static)
        .Select(f => (OpCode)f.GetValue(null)!)
        .ToDictionary(o => o.Value);

    public static bool IsNetworking(Type? t)
    {
        for (; t is not null; t = t.DeclaringType)
        {
            var ns = t.Namespace ?? "";
            if (ns.StartsWith("System.Net.Sockets", StringComparison.Ordinal) || ns.StartsWith("System.Net.WebSockets", StringComparison.Ordinal)
                || ns.StartsWith("System.Net.Quic", StringComparison.Ordinal) || ns.StartsWith("System.Net.NetworkInformation", StringComparison.Ordinal))
                return true;
            if (typeof(HttpMessageInvoker).IsAssignableFrom(t) || typeof(HttpMessageHandler).IsAssignableFrom(t)
                || typeof(WebRequest).IsAssignableFrom(t) || t == typeof(Dns)
#pragma warning disable SYSLIB0014
                || t == typeof(WebClient) || t == typeof(ServicePointManager))
#pragma warning restore SYSLIB0014
                return true;
        }
        return false;
    }

    private static bool Allowed(Type t)
    {
        for (Type? x = t; x is not null; x = x.DeclaringType)
            if (AllowedTypes.Contains(x.FullName)) return true;
        return false;
    }

    /// <summary>(containing type, member) for every networking reference in the assembly's IL.</summary>
    public static List<string> Scan(Assembly asm, bool skipAllowed = true)
    {
        var found = new List<string>();
        const BindingFlags all = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly;
        foreach (var type in asm.GetTypes())
        {
            if (skipAllowed && Allowed(type)) continue;
            // fields, base types and signatures that name networking types also count
            if (IsNetworking(type.BaseType)) found.Add($"{type.FullName} derives from {type.BaseType}");
            foreach (var f in type.GetFields(all))
                if (IsNetworking(f.FieldType)) found.Add($"{type.FullName}.{f.Name} field of type {f.FieldType}");
            var methods = type.GetMethods(all).Cast<MethodBase>().Concat(type.GetConstructors(all));
            foreach (var m in methods)
            {
                byte[]? il;
                try { il = m.GetMethodBody()?.GetILAsByteArray(); }
                catch (Exception) { continue; }
                if (il is null) continue;
                var tArgs = type.IsGenericType ? type.GetGenericArguments() : null;
                var mArgs = m.IsGenericMethod ? m.GetGenericArguments() : null;
                foreach (var token in Tokens(il))
                {
                    MemberInfo? member;
                    try { member = m.Module.ResolveMember(token, tArgs, mArgs); }
                    catch (Exception) { continue; }
                    var declaring = member as Type ?? member?.DeclaringType;
                    if (IsNetworking(declaring)) found.Add($"{type.FullName}.{m.Name} uses {declaring}.{member!.Name}");
                }
            }
        }
        return found;
    }

    private static IEnumerable<int> Tokens(byte[] il)
    {
        var i = 0;
        while (i < il.Length)
        {
            OpCode op;
            if (il[i] == 0xFE) { op = OpCodesByValue[(short)(0xFE00 | il[i + 1])]; i += 2; }
            else { op = OpCodesByValue[il[i]]; i += 1; }
            switch (op.OperandType)
            {
                case OperandType.InlineMethod or OperandType.InlineField or OperandType.InlineType or OperandType.InlineTok:
                    yield return BitConverter.ToInt32(il, i);
                    i += 4;
                    break;
                case OperandType.InlineNone: break;
                case OperandType.ShortInlineBrTarget or OperandType.ShortInlineI or OperandType.ShortInlineVar: i += 1; break;
                case OperandType.InlineVar: i += 2; break;
                case OperandType.InlineI8 or OperandType.InlineR: i += 8; break;
                case OperandType.InlineSwitch: i += 4 + 4 * BitConverter.ToInt32(il, i); break;
                default: i += 4; break;
            }
        }
    }

    public static IEnumerable<object[]> PaperwaspAssemblies() =>
    [
        [typeof(Paperwasp.Net.Fetcher).Assembly.GetName().Name!],
        ["paperwasp"],
        ["Paperwasp.App"],
    ];

    [Theory]
    [MemberData(nameof(PaperwaspAssemblies))]
    public void Only_the_fetcher_touches_the_network(string assemblyName)
    {
        var asm = Assembly.Load(assemblyName);
        var violations = Scan(asm);
        Assert.True(violations.Count == 0, "networking outside Fetcher:\n" + string.Join("\n", violations));
    }

    [Fact]
    public void The_scanner_finds_networking_in_the_fetcher_and_in_a_planted_example()
    {
        Assert.Contains(Scan(typeof(Paperwasp.Net.Fetcher).Assembly, skipAllowed: false), v => v.StartsWith("Paperwasp.Net.Fetcher", StringComparison.Ordinal));
        var planted = Scan(typeof(NetworkIsolationTests).Assembly).Where(v => v.Contains(nameof(PlantedViolation))).ToList();
        Assert.Contains(planted, v => v.Contains("SocketsHttpHandler"));
        Assert.Contains(planted, v => v.Contains("TcpClient"));
        Assert.Contains(planted, v => v.Contains("Dns"));
    }

    private static class PlantedViolation
    {
        // Never called: exists so the scanner has something to find.
        public static object A() => new SocketsHttpHandler();
        public static object B() => new System.Net.Sockets.TcpClient();
        public static object C() => Dns.GetHostAddresses("x");
    }
}
