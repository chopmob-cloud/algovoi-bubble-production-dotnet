using AlgoVoi.BubbleProduction.Broker;
using AlgoVoi.BubbleProduction.Core;
using AlgoVoi.BubbleProduction.Production;
using AlgoVoi.BubbleProduction.Tests.Core;
using Xunit;

namespace AlgoVoi.BubbleProduction.Tests.Broker;

internal static class BrokerFixtures
{
    public const long Now = 1_700_000_000L;
    public const string CallerId = "app-a";
    public const string KeyId = "ed-k1";

    public static HybridKeyPair DeterministicKeyPair(byte classicalSeed, byte pqcSeed) =>
        HybridKeyPair.FromPrivateSeeds(
            Enumerable.Repeat(classicalSeed, 32).ToArray(),
            Enumerable.Repeat(pqcSeed, 32).ToArray());

    public static HybridKeyPair CallerKeyPair() => DeterministicKeyPair(0x11, 0x22);

    public static HybridKeyPair BrokerKeyPair() => DeterministicKeyPair(0x33, 0x44);

    public static HybridKeyPair SignerKeyPair() => DeterministicKeyPair(0x55, 0x66);

    public static string Nonce(char fill = 'a') => new(fill, 64);

    public static CanonValue EnvObject(params (string Key, string Value)[] entries)
    {
        var fields = new Dictionary<string, CanonValue>(StringComparer.Ordinal);
        foreach (var (key, value) in entries)
        {
            fields[key] = CanonValue.String(value);
        }

        return CanonValue.Object(fields);
    }
}

internal sealed class MemoryAuditSink : IBrokerAuditSink
{
    private readonly object _gate = new();
    private readonly List<BrokerAuditEntry> _entries = new();

    public BrokerException? Failure { get; set; }

    public int Calls { get; private set; }

    public IReadOnlyList<BrokerAuditEntry> Entries
    {
        get
        {
            lock (_gate)
            {
                return _entries.ToArray();
            }
        }
    }

    public CanonValue Append(BrokerAuditEntry entry)
    {
        lock (_gate)
        {
            Calls++;
            if (Failure is not null)
            {
                throw Failure;
            }

            _entries.Add(entry);
            return CanonValue.Object(
                ("outcome", CanonValue.String(entry.Outcome)),
                ("record_type", CanonValue.String(entry.RecordType)));
        }
    }

    public void Clear()
    {
        lock (_gate)
        {
            _entries.Clear();
            Calls = 0;
        }
    }
}

internal static class BrokerTestExtensions
{
    public static string? TryError(Action action)
    {
        try
        {
            action();
            return null;
        }
        catch (Exception error)
        {
            return error.Message;
        }
    }
}
