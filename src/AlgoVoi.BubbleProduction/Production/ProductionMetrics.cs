using System.Globalization;
using System.Text;
using AlgoVoi.BubbleProduction.Core;

namespace AlgoVoi.BubbleProduction.Production;

/// <summary>Raised for an unknown metric name or unsafe label.</summary>
public sealed class MetricsException : Exception
{
    public MetricsException(string message) : base(message)
    {
    }
}

/// <summary>
/// Bounded, secret-free, thread-safe operational metric registry with a
/// Prometheus text renderer.
/// </summary>
public sealed class ProductionMetrics
{
    /// <summary>Maximum absolute metric value.</summary>
    public const long MaxAbsValue = 1_000_000_000_000L;

    private static readonly string[] AllowedNameList =
    [
        "broker_refusals_total",
        "broker_rate_limit_hits_total",
        "anchor_failures_total",
        "witness_conflicts_total",
        "audit_chain_failures_total",
        "ceremony_latency_seconds",
        "audit_backlog_records",
        "clock_skew_seconds",
    ];

    private static readonly string[] CounterNameList =
    [
        "broker_refusals_total",
        "broker_rate_limit_hits_total",
        "anchor_failures_total",
        "witness_conflicts_total",
        "audit_chain_failures_total",
    ];

    private static readonly string[] AllowedReasonList =
    [
        "bad_auth",
        "bad_policy",
        "rate_limit",
        "anchor_failure",
        "witness_conflict",
        "head_conflict",
        "audit_chain_failure",
        "clock_skew",
        "ceremony_timeout",
    ];

    private static readonly HashSet<string> AllowedNames = new(AllowedNameList, StringComparer.Ordinal);
    private static readonly HashSet<string> CounterNames = new(CounterNameList, StringComparer.Ordinal);
    private static readonly HashSet<string> AllowedReasons = new(AllowedReasonList, StringComparer.Ordinal);

    private readonly object _gate = new();
    private readonly Dictionary<(string Name, string? Reason), double> _values = new();

    /// <summary>Allowlist of secret-free metric names.</summary>
    public static IReadOnlyList<string> AllowedMetricNames => AllowedNameList;

    /// <summary>Allowlist of reason label values.</summary>
    public static IReadOnlyList<string> AllowedMetricReasons => AllowedReasonList;

    /// <summary>Reports whether <paramref name="name"/> is an allowlisted metric name.</summary>
    public static bool IsAllowedMetricName(string? name) =>
        name is not null && AllowedNames.Contains(name);

    /// <summary>Reports whether <paramref name="reason"/> is an allowlisted reason token.</summary>
    public static bool IsAllowedMetricReason(string? reason) =>
        reason is not null && AllowedReasons.Contains(reason);

    /// <summary>Validates a metric name and optional reason label.</summary>
    public static (string Id, IReadOnlyList<KeyValuePair<string, string>> Labels) MetricKey(
        string? name,
        string? reason)
    {
        if (!IsAllowedMetricName(name))
        {
            throw new MetricsException("unknown metric name");
        }

        var labels = new List<KeyValuePair<string, string>>();
        if (reason is not null)
        {
            if (!IsAllowedMetricReason(reason))
            {
                throw new MetricsException("reason label must be an allowlisted reason token");
            }

            labels.Add(new KeyValuePair<string, string>("reason", reason));
        }

        var id = new StringBuilder(name!);
        id.Append('|').Append('[');
        for (var i = 0; i < labels.Count; i++)
        {
            if (i > 0)
            {
                id.Append(',');
            }

            id.Append('[')
                .Append(JsonString(labels[i].Key))
                .Append(',')
                .Append(JsonString(labels[i].Value))
                .Append(']');
        }

        id.Append(']');
        return (id.ToString(), labels);
    }

    /// <summary>Increments an allowlisted counter.</summary>
    public void Inc(string name, long amount = 1, string? reason = null)
    {
        if (!CounterNames.Contains(name))
        {
            throw new MetricsException("metric is not a counter");
        }

        if (amount < 0 || amount > MaxAbsValue)
        {
            throw new MetricsException("counter increment must be a bounded non-negative int");
        }

        ValidateKey(name, reason);
        lock (_gate)
        {
            var key = (name, reason);
            _values.TryGetValue(key, out var current);
            _values[key] = current + (double)amount;
        }
    }

    /// <summary>
    /// Refuses a floating-point counter increment, matching Python's strict
    /// <c>type(amount) is int</c> check.
    /// </summary>
    public void Inc(string name, double amount, string? reason = null)
    {
        if (!CounterNames.Contains(name))
        {
            throw new MetricsException("metric is not a counter");
        }

        throw new MetricsException("counter increment must be a bounded non-negative int");
    }

    /// <summary>Sets an allowlisted gauge value.</summary>
    public void SetValue(string name, long value, string? reason = null)
    {
        if (CounterNames.Contains(name))
        {
            throw new MetricsException("counter cannot be set directly");
        }

        if (value < -MaxAbsValue || value > MaxAbsValue)
        {
            throw new MetricsException("gauge value must be a bounded finite number");
        }

        ValidateKey(name, reason);
        lock (_gate)
        {
            _values[(name, reason)] = value;
        }
    }

    /// <summary>Sets an allowlisted gauge value.</summary>
    public void SetValue(string name, double value, string? reason = null)
    {
        if (CounterNames.Contains(name))
        {
            throw new MetricsException("counter cannot be set directly");
        }

        if (!double.IsFinite(value) || Math.Abs(value) > MaxAbsValue)
        {
            throw new MetricsException("gauge value must be a bounded finite number");
        }

        ValidateKey(name, reason);
        lock (_gate)
        {
            _values[(name, reason)] = value;
        }
    }

    /// <summary>Renders the bounded Prometheus text format.</summary>
    public string RenderPrometheus()
    {
        List<(string Name, string? Reason, double Value)> entries;
        lock (_gate)
        {
            entries = _values
                .Select(pair => (pair.Key.Name, pair.Key.Reason, pair.Value))
                .ToList();
        }

        entries.Sort((left, right) =>
        {
            var byName = string.CompareOrdinal(left.Name, right.Name);
            if (byName != 0)
            {
                return byName;
            }

            var leftHasReason = left.Reason is not null;
            var rightHasReason = right.Reason is not null;
            if (leftHasReason != rightHasReason)
            {
                return leftHasReason ? 1 : -1;
            }

            return string.CompareOrdinal(left.Reason, right.Reason);
        });

        if (entries.Count == 0)
        {
            return string.Empty;
        }

        var output = new StringBuilder();
        foreach (var (name, reason, value) in entries)
        {
            output.Append(name);
            if (reason is not null)
            {
                output.Append("{reason=\"").Append(reason).Append("\"}");
            }

            output.Append(' ').Append(FormatMetricValue(value)).Append('\n');
        }

        return output.ToString();
    }

    private static void ValidateKey(string name, string? reason)
    {
        if (!IsAllowedMetricName(name))
        {
            throw new MetricsException("unknown metric name");
        }

        if (reason is not null && !IsAllowedMetricReason(reason))
        {
            throw new MetricsException("reason label must be an allowlisted reason token");
        }
    }

    private static string FormatMetricValue(double value)
    {
        if (value == 0.0)
        {
            return "0";
        }

        if (double.IsFinite(value) && Math.Truncate(value) == value)
        {
            return value.ToString("0", CultureInfo.InvariantCulture);
        }

        return Canon.Dumps(CanonValue.Float(value));
    }

    private static string JsonString(string text) => $"\"{text}\"";
}
