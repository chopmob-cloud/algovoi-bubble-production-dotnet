using System.Text;
using AlgoVoi.BubbleProduction.Core;
using Xunit;

namespace AlgoVoi.BubbleProduction.Tests.Core;

public sealed class BytesTests
{
    [Fact]
    public void Utf8AndHexHelpersMatchReference()
    {
        Assert.Equal([(byte)'c', (byte)'a', (byte)'f', 0xc3, 0xa9], Bytes.Utf8("café"));
        Assert.Equal("00010aff", Bytes.BytesToHex([0x00, 0x01, 0x0a, 0xff]));
        Assert.Equal(string.Empty, Bytes.BytesToHex([]));
        Assert.Equal([0x00, 0x01, 0x0a, 0xff], Bytes.HexToBytes("00010aff"));
        Assert.Equal([0x00, 0x01, 0x0a, 0xff], Bytes.HexToBytes("00010AFF"));
        Assert.Empty(Bytes.HexToBytes(string.Empty));

        var odd = Assert.Throws<BytesException>(() => Bytes.HexToBytes("abc"));
        Assert.Equal("hex string must have even length", odd.Message);
        var bad = Assert.Throws<BytesException>(() => Bytes.HexToBytes("zz"));
        Assert.Equal("invalid hex", bad.Message);
        foreach (var invalid in new[] { " 0", "0 ", "0g", "g0", "0x" })
        {
            Assert.Equal("invalid hex", Assert.Throws<BytesException>(() => Bytes.HexToBytes(invalid)).Message);
        }

        Assert.Equal([0x0a, 0x0b], Bytes.MustHexToBytes("0a0b"));
        var mustBad = Assert.Throws<BytesException>(() => Bytes.MustHexToBytes("zz"));
        Assert.Contains("invalid hex", mustBad.Message);

        // Strict UTF-8 refuses lone surrogates instead of replacing them.
        Assert.Throws<EncoderFallbackException>(() => Bytes.Utf8(new string('\ud800', 1)));
    }

    [Fact]
    public void ConcatAndIntegerHelpersMatchReference()
    {
        var a = new byte[] { 1, 2 };
        var b = new byte[] { 3 };
        var output = Bytes.ConcatBytes(a, b, []);
        Assert.Equal([1, 2, 3], output);
        Assert.Equal([1, 2], a);
        Assert.Equal([3], b);
        Assert.Empty(Bytes.ConcatBytes());
        Assert.Equal([1, 2, 3, 4], Bytes.UInt32BE(0x01020304));
        Assert.Equal([0xff, 0xff, 0xff, 0xff], Bytes.UInt32BE(uint.MaxValue));
        Assert.Equal([1, 2, 3, 4, 5, 6, 7, 8], Bytes.UInt64BE(0x0102030405060708));
        Assert.Equal([0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], Bytes.UInt64BE(ulong.MaxValue));
    }

    [Fact]
    public void RandomBytesReturnsRequestedLength()
    {
        Assert.Empty(Bytes.RandomBytes(0));
        var a = Bytes.RandomBytes(32);
        var b = Bytes.RandomBytes(32);
        Assert.Equal(32, a.Length);
        Assert.Equal(32, b.Length);
        Assert.NotEqual(a, b);
        Assert.Throws<BytesException>(() => Bytes.RandomBytes(-1));
    }

    [Fact]
    public void ConstantTimeEqualMatchesReference()
    {
        Assert.True(Bytes.ConstantTimeEqual([], []));
        Assert.True(Bytes.ConstantTimeEqual([1, 2, 3], [1, 2, 3]));
        Assert.False(Bytes.ConstantTimeEqual([1, 2, 3], [1, 2, 4]));
        Assert.False(Bytes.ConstantTimeEqual([1, 2, 3], [1, 2]));
        Assert.False(Bytes.ConstantTimeEqual([], [1]));
        Assert.False(Bytes.ConstantTimeEqual(null, []));
        Assert.False(Bytes.ConstantTimeEqual([], null));
    }

    [Fact]
    public void ZeroizeWipesBuffer()
    {
        var secret = new byte[32];
        Array.Fill(secret, (byte)0xab);
        Bytes.Zeroize(secret);
        Assert.Equal(new byte[32], secret);
    }

    [Fact]
    public void Base64HelpersMatchPythonStrictness()
    {
        var payload = new byte[] { 0x00, 0x01, 0x0a, 0xff };
        Assert.Equal("AAEK/w==", Bytes.Base64Encode(payload));
        Assert.Equal(payload, Bytes.Base64Decode("AAEK/w=="));
        Assert.Empty(Bytes.Base64Decode(string.Empty));

        // Fixture genesis hashes decode strictly.
        var algorand = "wGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit8=";
        Assert.Equal(32, Bytes.Base64Decode(algorand).Length);
        Assert.Equal("c061c4d8", Bytes.BytesToHex(Bytes.Base64Decode(algorand)).Substring(0, 8));

        // Python validate=True accepts "AAAA" and non-canonical pad bits "AB==".
        Assert.Equal([0, 0, 0], Bytes.Base64Decode("AAAA"));
        Assert.Equal([0], Bytes.Base64Decode("AB=="));

        foreach (var bad in new[]
                 {
                     "AAA", "AAAA\n", " AA==", "AA== ", "AAAA====", "A===", "====", "AA=A",
                     "not-b64!!!", "AAAAA",
                 })
        {
            Assert.Throws<BytesException>(() => Bytes.Base64Decode(bad));
        }
    }

    [Fact]
    public void Base64UrlHelpersRoundtripAndRefuseBadAlphabet()
    {
        // 0xfb 0xff 0xbf -> standard "+/+/" -> unpadded base64url "-_-_".
        var weird = new byte[] { 0xfb, 0xff, 0xbf };
        Assert.Equal("+/+/", Bytes.Base64Encode(weird));
        Assert.Equal("-_-_", Bytes.Base64UrlEncode(weird));
        Assert.Equal(weird, Bytes.Base64UrlDecode("-_-_"));
        Assert.Equal(weird, Bytes.Base64UrlDecode("-_-_".PadRight(4, '=')));

        var payload = new byte[] { 0x00, 0x01, 0x0a, 0xff };
        var encoded = Bytes.Base64UrlEncode(payload);
        Assert.DoesNotContain('+', encoded);
        Assert.DoesNotContain('/', encoded);
        Assert.DoesNotContain('=', encoded);
        Assert.Equal(payload, Bytes.Base64UrlDecode(encoded));
        Assert.Empty(Bytes.Base64UrlDecode(string.Empty));
        Assert.Equal([0], Bytes.Base64UrlDecode("AA"));
        Assert.Equal([0], Bytes.Base64UrlDecode("AA=="));

        foreach (var bad in new[] { "+/+/", "AA=A", "AA=", "A", "!!!!", "AA A" })
        {
            Assert.Throws<BytesException>(() => Bytes.Base64UrlDecode(bad));
        }
    }
}
