using AlgoVoi.BubbleProduction.Production;
using Xunit;
using static AlgoVoi.BubbleProduction.Tests.Production.ProductionFixtures;

namespace AlgoVoi.BubbleProduction.Tests.Production;

public sealed class ProductionMetricsTests
{
    private static void ExpectMetricsError(Action action, string expected)
    {
        var error = Assert.Throws<MetricsException>(action);
        Assert.Equal(expected, error.Message);
    }

    [Fact]
    public void MatchesPython()
    {
        var metrics = Section("production_metrics");
        var errors = Field(metrics, "errors");
        var pm = new ProductionMetrics();
        pm.Inc("broker_refusals_total", 2, "bad_auth");
        pm.Inc("broker_refusals_total");
        pm.Inc("anchor_failures_total", 1, "anchor_failure");
        pm.SetValue("clock_skew_seconds", 1.5);
        pm.SetValue("ceremony_latency_seconds", 2.0);
        pm.SetValue("audit_backlog_records", 3, "rate_limit");

        Assert.Equal(Str(metrics, "render"), pm.RenderPrometheus());

        ExpectMetricsError(() => pm.Inc("nope"), errors.ObjectValue["unknown"].StringValue);
        ExpectMetricsError(
            () => pm.SetValue("broker_refusals_total", 1),
            errors.ObjectValue["counter_set"].StringValue);
        ExpectMetricsError(
            () => pm.Inc("clock_skew_seconds"),
            errors.ObjectValue["gauge_inc"].StringValue);
        ExpectMetricsError(
            () => pm.Inc("broker_refusals_total", 1, "secret"),
            errors.ObjectValue["bad_reason"].StringValue);
        ExpectMetricsError(
            () => pm.Inc("broker_refusals_total", -1),
            errors.ObjectValue["negative"].StringValue);
        ExpectMetricsError(
            () => pm.SetValue("clock_skew_seconds", double.NaN),
            errors.ObjectValue["bad_value"].StringValue);

        ExpectMetricsError(
            () => pm.Inc("broker_refusals_total", 1.5),
            "counter increment must be a bounded non-negative int");
        ExpectMetricsError(
            () => pm.Inc("broker_refusals_total", 1_000_000_000_001L),
            "counter increment must be a bounded non-negative int");
    }

    [Fact]
    public void RejectsFloatIncrementsLikePython()
    {
        var pm = new ProductionMetrics();
        ExpectMetricsError(
            () => pm.Inc("broker_refusals_total", 1.0),
            "counter increment must be a bounded non-negative int");
        ExpectMetricsError(
            () => pm.Inc("broker_refusals_total", -1.0),
            "counter increment must be a bounded non-negative int");
        Assert.Equal(string.Empty, pm.RenderPrometheus());
    }

    [Fact]
    public void GaugesAndRendering()
    {
        var pm = new ProductionMetrics();
        pm.SetValue("clock_skew_seconds", 0L);
        pm.SetValue("audit_backlog_records", -47.0, "rate_limit");
        pm.SetValue("ceremony_latency_seconds", 0.0000001);
        var rendered = pm.RenderPrometheus();
        Assert.Contains("clock_skew_seconds 0\n", rendered);
        Assert.Contains("audit_backlog_records{reason=\"rate_limit\"} -47\n", rendered);
        Assert.Contains("ceremony_latency_seconds 1e-07\n", rendered);
        ExpectMetricsError(
            () => pm.SetValue("clock_skew_seconds", double.PositiveInfinity),
            "gauge value must be a bounded finite number");
        ExpectMetricsError(
            () => pm.SetValue("clock_skew_seconds", 1_000_000_000_001L),
            "gauge value must be a bounded finite number");
        ExpectMetricsError(
            () => pm.SetValue("nope", 1),
            "unknown metric name");
    }

    [Fact]
    public void KeysAndAllowlists()
    {
        Assert.True(ProductionMetrics.IsAllowedMetricName("broker_refusals_total"));
        Assert.False(ProductionMetrics.IsAllowedMetricName("secret"));
        Assert.True(ProductionMetrics.IsAllowedMetricReason("bad_auth"));
        Assert.False(ProductionMetrics.IsAllowedMetricReason("secret"));
        Assert.Equal(8, ProductionMetrics.AllowedMetricNames.Count);
        Assert.Equal(9, ProductionMetrics.AllowedMetricReasons.Count);

        var (id, labels) = ProductionMetrics.MetricKey("clock_skew_seconds", null);
        Assert.Equal("clock_skew_seconds|[]", id);
        Assert.Empty(labels);

        var (withReasonId, withReasonLabels) =
            ProductionMetrics.MetricKey("broker_refusals_total", "bad_auth");
        Assert.Equal("broker_refusals_total|[[\"reason\",\"bad_auth\"]]", withReasonId);
        Assert.Single(withReasonLabels);
        Assert.Equal("reason", withReasonLabels[0].Key);
        Assert.Equal("bad_auth", withReasonLabels[0].Value);

        Assert.Equal(
            "unknown metric name",
            Assert.Throws<MetricsException>(() => ProductionMetrics.MetricKey("nope", null)).Message);
        Assert.Equal(
            "reason label must be an allowlisted reason token",
            Assert.Throws<MetricsException>(() =>
                ProductionMetrics.MetricKey("broker_refusals_total", "secret")).Message);
    }

    [Fact]
    public void RenderIsDeterministicAndSorted()
    {
        var pm = new ProductionMetrics();
        for (var i = 0; i < 100; i++)
        {
            pm.Inc("broker_refusals_total", 2, "bad_auth");
        }

        pm.Inc("broker_refusals_total");
        pm.SetValue("clock_skew_seconds", 1.5);
        var first = pm.RenderPrometheus();
        var second = pm.RenderPrometheus();
        Assert.Equal(first, second);
        Assert.Equal(
            "broker_refusals_total 1\n" +
            "broker_refusals_total{reason=\"bad_auth\"} 200\n" +
            "clock_skew_seconds 1.5\n",
            first);
    }

    [Fact]
    public async Task ConcurrentIncrements()
    {
        var pm = new ProductionMetrics();
        var tasks = Enumerable.Range(0, 4).Select(_ => Task.Run(() =>
        {
            for (var i = 0; i < 50; i++)
            {
                pm.Inc("broker_refusals_total", 1, "bad_auth");
            }
        })).ToArray();
        await Task.WhenAll(tasks);
        Assert.Equal(
            "broker_refusals_total{reason=\"bad_auth\"} 200\n",
            pm.RenderPrometheus());
    }
}
