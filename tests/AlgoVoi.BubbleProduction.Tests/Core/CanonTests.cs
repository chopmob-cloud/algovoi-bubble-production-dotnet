using System.Security.Cryptography;
using System.Text;
using AlgoVoi.BubbleProduction.Core;
using Xunit;

namespace AlgoVoi.BubbleProduction.Tests.Core;

public sealed class CanonTests
{
    [Fact]
    public void FixtureSamplesMatchPythonByteForByte()
    {
        var samples = Fixtures.Root.GetProperty("canon");
        Assert.Equal(5, samples.GetArrayLength());
        foreach (var sample in samples.EnumerateArray())
        {
            var inputRaw = sample.GetProperty("input").GetRawText();
            var expected = sample.GetProperty("dumps").GetString()!;
            var parsed = Canon.Loads(inputRaw);
            var dumped = Canon.Dumps(parsed);
            Assert.Equal(expected, dumped);
            Assert.Equal(Bytes.Utf8(expected), Canon.CanonicalBytes(parsed));
        }
    }

    [Fact]
    public void ProductionCommonPayloadDigestMatchesPython()
    {
        var common = Fixtures.Root.GetProperty("production_common");
        var payloadRaw = common.GetProperty("statement").GetProperty("payload").GetRawText();
        var parsed = Canon.Loads(payloadRaw);
        var digest = Bytes.BytesToHex(SHA256.HashData(Canon.CanonicalBytes(parsed)));
        Assert.Equal(Fixtures.Hex(common, "payload_digest"), digest);
    }

    [Fact]
    public void FloatsMatchPythonRepr()
    {
        var cases = new (double Value, string Expected)[]
        {
            (1.5, "1.5"),
            (1e-4, "0.0001"),
            (1e-5, "1e-05"),
            (1e-7, "1e-07"),
            (0.1, "0.1"),
            (-0.0, "-0.0"),
            (123.456, "123.456"),
            (1.0, "1.0"),
            (1e16, "1e+16"),
            (5e-324, "5e-324"),
            (1.7976931348623157e308, "1.7976931348623157e+308"),
            (0.30000000000000004, "0.30000000000000004"),
            (1.2345678901234568e-5, "1.2345678901234568e-05"),
        };
        foreach (var (value, expected) in cases)
        {
            Assert.Equal(expected, Canon.Dumps(CanonValue.Float(value)));
        }

        foreach (var nonFinite in new[] { double.NaN, double.PositiveInfinity, double.NegativeInfinity })
        {
            var error = Assert.Throws<CanonException>(() => Canon.Dumps(CanonValue.Float(nonFinite)));
            Assert.Equal("Out of range float values are not JSON compliant", error.Message);
        }
    }

    [Fact]
    public void KeyOrderAndEscapesMatchPython()
    {
        var keyed = CanonValue.Object(
            ("\u00e9", CanonValue.Int(1)),
            ("e", CanonValue.Int(2)),
            ("\U0001f600", CanonValue.Int(3)),
            ("\ue000", CanonValue.Int(4)));
        Assert.Equal(
            "{\"e\": 2, \"\\u00e9\": 1, \"\\ue000\": 4, \"\\ud83d\\ude00\": 3}",
            Canon.Dumps(keyed));

        var control = CanonValue.Object(
            ("ctrl", CanonValue.String("\u0001\u001f\u007f")),
            ("quote", CanonValue.String("\"\\/\b\f\n\r\t")));
        Assert.Equal(
            "{\"ctrl\": \"\\u0001\\u001f\\u007f\", \"quote\": \"\\\"\\\\/\\b\\f\\n\\r\\t\"}",
            Canon.Dumps(control));

        Assert.Equal("\"\\ud83d\\ude00\"", Canon.Dumps(CanonValue.String("\U0001f600")));
        Assert.Equal("null", Canon.Dumps(CanonValue.Null));
        Assert.Equal("true", Canon.Dumps(CanonValue.Bool(true)));
        Assert.Equal("false", Canon.Dumps(CanonValue.Bool(false)));
        Assert.Equal("123456789012345678901234567890", Canon.Dumps(CanonValue.BigInt(System.Numerics.BigInteger.Parse("123456789012345678901234567890"))));
    }

    [Fact]
    public void LoneSurrogatesAreRefusedOnDumpAndLoad()
    {
        var lone = new string('\ud800', 1);
        var dumpError = Assert.Throws<CanonException>(() => Canon.Dumps(CanonValue.String(lone)));
        Assert.Equal("invalid string encoding: lone surrogate", dumpError.Message);
        var keyError = Assert.Throws<CanonException>(() => Canon.Dumps(CanonValue.Object((lone, CanonValue.Int(1)))));
        Assert.Equal("invalid string encoding: lone surrogate", keyError.Message);

        foreach (var bad in new[]
                 {
                     "{\"a\": \"\\ud800\"}",
                     "{\"a\": \"\\udc00\"}",
                     "{\"a\": \"\\ud800x\"}",
                     "{\"\\ud800\": 1}",
                     "{\"a\": \"\\ud800\\ud800\"}",
                     "{\"a\": \"\\ud800\\u0041\"}",
                 })
        {
            var error = Assert.Throws<CanonException>(() => Canon.Loads(bad));
            Assert.Equal("invalid string encoding: lone surrogate", error.Message);
        }

        var parsed = Canon.Loads("{\"a\": \"\\ud83d\\ude00\"}");
        Assert.Equal("\U0001f600", parsed.Get("a").StringValue);
        Assert.Equal("{\"a\": \"\\ud83d\\ude00\"}", Canon.Dumps(parsed));
    }

    [Fact]
    public void LoadsStrictAndRoundtripsMatchReference()
    {
        var duplicate = Assert.Throws<CanonException>(() => Canon.Loads("{\"a\":1,\"a\":2}"));
        Assert.Contains("duplicate key: a", duplicate.Message);

        foreach (var bad in new[] { "[1,2]", "\"text\"", "42", "null", "true" })
        {
            Assert.Equal(
                "top level JSON value must be an object",
                Assert.Throws<CanonException>(() => Canon.Loads(bad)).Message);
        }

        foreach (var (literal, constant) in new[]
                 {
                     ("{\"a\": NaN}", "NaN"),
                     ("{\"a\": Infinity}", "Infinity"),
                     ("{\"a\": -Infinity}", "-Infinity"),
                 })
        {
            var error = Assert.Throws<CanonException>(() => Canon.Loads(literal));
            Assert.Equal($"invalid constant: {constant}", error.Message);
        }

        foreach (var bad in new[]
                 {
                     "{\"a\": 1} trailing", "{\"a\": 1", "{\"a\": }", "{\"a\" 1}", "{\"a\":1,}",
                     "[1, 2", "{\"a\": \"unterminated}", "{\"a\": \"bad\\escape\"}",
                     "{\"a\": \"raw\ncontrol\"}", "{\"a\": 01}", "{\"a\": \"\\u12\"}",
                 })
        {
            Assert.Throws<CanonException>(() => Canon.Loads(bad));
        }

        const string canonical = "{\"a\": [1, 2], \"b\": \"x\"}";
        var parsed = Canon.Loads(canonical);
        Assert.Equal(canonical, Canon.Dumps(parsed));
        Assert.True(Canon.Roundtrips(canonical));
        Assert.False(Canon.Roundtrips("{\"b\": \"x\", \"a\": [1, 2]}"));
        Assert.True(Canon.Roundtrips("{\"x\": 1.0}"));
        Assert.False(Canon.Roundtrips("{\"x\": 1e16}"));
        Assert.Equal("{\"x\": 1e+16}", Canon.Dumps(Canon.Loads("{\"x\": 1e16}")));

        var zero = Canon.Loads("{\"a\": -0, \"b\": -0.0}");
        Assert.Equal(CanonKind.Int, zero.Get("a").Kind);
        Assert.Equal(CanonKind.Float, zero.Get("b").Kind);
        Assert.Equal("{\"a\": 0, \"b\": -0.0}", Canon.Dumps(zero));

        var typed = Canon.Loads("{\"x\": 1.0, \"y\": 1}");
        Assert.Equal(CanonKind.Float, typed.Get("x").Kind);
        Assert.Equal(CanonKind.Int, typed.Get("y").Kind);
        Assert.Equal("{\"x\": 1.0, \"y\": 1}", Canon.Dumps(typed));

        foreach (var overflow in new[] { "{\"a\": 1e999}", "{\"a\": -1e999}" })
        {
            var error = Assert.Throws<CanonException>(() => Canon.Loads(overflow));
            Assert.Contains("non-finite number", error.Message);
        }

        // Escaped and literal spellings parse equal, but only canonical escaping round-trips.
        var escapedJson = "{\"a\": \"caf\\u00e9\"}";
        var literalJson = "{\"a\": \"café\"}";
        Assert.Equal(Canon.Loads(escapedJson), Canon.Loads(literalJson));
        Assert.True(Canon.Roundtrips(escapedJson));
        Assert.False(Canon.Roundtrips(literalJson));

        Assert.False(Canon.Roundtrips(" {\"a\": 1}"));
        Assert.False(Canon.Roundtrips("{\"a\": 1}\n"));
        Assert.True(Canon.Roundtrips("{\"a\": 1}"));
        foreach (var variant in new[]
                 {
                     "{\"b\": 2, \"a\": 1}", "{\"a\":1,\"b\":2}", "{\"a\": 1,\"b\": 2}",
                     "{\"a\": 1, \"b\": 2 }",
                 })
        {
            Assert.False(Canon.Roundtrips(variant));
        }
    }

    [Fact]
    public void ObjectSemanticsMatchPythonDicts()
    {
        var proto = Canon.Loads("{\"__proto__\": {\"polluted\": true}, \"b\": 2}");
        Assert.Equal(
            "{\"__proto__\": {\"polluted\": true}, \"b\": 2}",
            Canon.Dumps(proto));
        var duplicate = Assert.Throws<CanonException>(() => Canon.Loads("{\"__proto__\": 1, \"__proto__\": 2}"));
        Assert.Contains("duplicate key: __proto__", duplicate.Message);

        Assert.Throws<CanonException>(() => CanonValue.Object(("a", CanonValue.Int(1)), ("a", CanonValue.Int(2))));
        var nested = CanonValue.Object(
            ("z", CanonValue.Object(("y", CanonValue.Int(1)), ("x", CanonValue.Array(CanonValue.Object(("b", CanonValue.Int(1)), ("a", CanonValue.Int(2))))))),
            ("a", CanonValue.Bool(true)));
        Assert.Equal(
            "{\"a\": true, \"z\": {\"x\": [{\"a\": 2, \"b\": 1}], \"y\": 1}}",
            Canon.Dumps(nested));
    }

    [Fact]
    public void BigIntegersAndDeepNestingMatchReference()
    {
        var big = Canon.Loads("{\"n\": 123456789012345678901234567890}");
        Assert.Equal(CanonKind.BigInt, big.Get("n").Kind);
        Assert.Equal("{\"n\": 123456789012345678901234567890}", Canon.Dumps(big));
        var negative = Canon.Loads("{\"n\": -123456789012345678901234567890}");
        Assert.Equal("{\"n\": -123456789012345678901234567890}", Canon.Dumps(negative));

        var deep = string.Concat(Enumerable.Repeat("{\"a\":", 2001)) + "0" + new string('}', 2001);
        var loadError = Assert.Throws<CanonException>(() => Canon.Loads(deep));
        Assert.Equal("JSON nesting too deep", loadError.Message);
        Assert.False(Canon.Roundtrips(deep));

        var nested = CanonValue.Int(0);
        for (var i = 0; i < 2001; i++)
        {
            nested = CanonValue.Object(("a", nested));
        }

        var dumpError = Assert.Throws<CanonException>(() => Canon.Dumps(nested));
        Assert.Equal("JSON nesting too deep", dumpError.Message);
        Assert.Equal(Canon.MaxCanonDepth, 2000);
    }
}
