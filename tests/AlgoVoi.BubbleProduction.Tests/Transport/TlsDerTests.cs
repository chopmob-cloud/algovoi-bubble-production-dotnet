using System.Numerics;
using System.Text;
using AlgoVoi.BubbleProduction.Core;
using AlgoVoi.BubbleProduction.Transport;
using Xunit;

namespace AlgoVoi.BubbleProduction.Tests.Transport;

public sealed class TlsDerTests
{
    private static byte[] FixtureBytes(string name) => TransportFixtures.FixtureBytes(name);

    private static void ExpectDerError(Action call, string want)
    {
        var error = Assert.Throws<DerException>(call);
        Assert.Equal(want, error.Message);
    }

    [Fact]
    public void BoundsMatchReferenceConstants()
    {
        Assert.Equal(1_048_576, TlsDer.MaxCertBytes);
        Assert.Equal(4_194_304, TlsDer.MaxCrlBytes);
        Assert.Equal(65_536, TlsDer.MaxOcspResponseBytes);
        Assert.Equal(60.0, TlsDer.MaxClockSkewSeconds);
        Assert.Equal(31_536_000.0, TlsDer.MaxTimeoutSeconds);
    }

    [Fact]
    public void EncodeDecodeRoundTrip()
    {
        var zero = TlsDer.EncodeInteger(BigInteger.Zero);
        Assert.Equal("020100", Bytes.BytesToHex(zero));
        var high = TlsDer.EncodeInteger(new BigInteger(128));
        Assert.Equal("02020080", Bytes.BytesToHex(high));
        var negative = Assert.Throws<DerException>(() => TlsDer.EncodeInteger(new BigInteger(-1)));
        Assert.Equal("negative DER integer unsupported", negative.Message);

        var oid = TlsDer.EncodeOid("1.2.840.113549.1.1.11");
        Assert.Equal("06092a864886f70d01010b", Bytes.BytesToHex(oid));
        ExpectDerError(() => TlsDer.EncodeOid("1"), "bad OID");
        ExpectDerError(() => TlsDer.EncodeOid("1.x.2"), "bad OID");

        var encoded = TlsDer.EncodeSequence(
            zero,
            high,
            oid,
            TlsDer.EncodeOctetString(Encoding.ASCII.GetBytes("abc")),
            TlsDer.EncodeBitString([1, 2, 3], 0));
        var root = TlsDer.ReadNode(encoded, 0, encoded.Length);
        Assert.Equal(0x30, root.Tag);
        Assert.Equal(encoded.Length, root.End);
        var nodes = TlsDer.Children(encoded, root);
        Assert.Equal(5, nodes.Count);
        Assert.Equal(BigInteger.Zero, TlsDer.DecodeInteger(encoded, nodes[0]));
        Assert.Equal(new BigInteger(128), TlsDer.DecodeInteger(encoded, nodes[1]));
        Assert.Equal("1.2.840.113549.1.1.11", TlsDer.DecodeOid(encoded, nodes[2]));
        Assert.Equal(Encoding.ASCII.GetBytes("abc"), TlsDer.ContentOf(encoded, nodes[3]));
        Assert.Equal([1, 2, 3], TlsDer.DecodeBitString(encoded, nodes[4]));
        Assert.Equal(zero, TlsDer.RawNode(encoded, nodes[0]));
        var longTlv = TlsDer.EncodeTlv(0x04, Enumerable.Repeat((byte)0xaa, 128).ToArray());
        Assert.Equal("048180", Bytes.BytesToHex(longTlv.AsSpan(0, 3).ToArray()));
    }

    [Fact]
    public void RefusesMalformedDer()
    {
        ExpectDerError(() => TlsDer.ReadNode([0x30], 0, 1), "truncated DER header");
        ExpectDerError(() => TlsDer.ReadNode([0x1f, 0x01], 0, 2), "high-tag-number DER unsupported");
        ExpectDerError(() => TlsDer.ReadNode([0x30, 0x80], 0, 2), "indefinite DER length");
        ExpectDerError(() => TlsDer.ReadNode([0x30, 0x85, 0x01], 0, 3), "DER length too large");
        ExpectDerError(() => TlsDer.ReadNode([0x30, 0x82, 0x01], 0, 3), "truncated DER length");
        ExpectDerError(() => TlsDer.ReadNode([0x30, 0x03, 0x01, 0x02], 0, 4), "DER value past end of buffer");

        byte[] primitiveBytes = [0x02, 0x01, 0x00];
        var primitive = TlsDer.ReadNode(primitiveBytes, 0, 3);
        ExpectDerError(() => TlsDer.Children(primitiveBytes, primitive), "primitive DER node has no children");

        byte[] emptyInt = [0x02, 0x00];
        var emptyNode = TlsDer.ReadNode(emptyInt, 0, 2);
        ExpectDerError(() => TlsDer.DecodeInteger(emptyInt, emptyNode), "bad DER integer");

        byte[] negativeBytes = [0x02, 0x01, 0x80];
        var negativeNode = TlsDer.ReadNode(negativeBytes, 0, 3);
        ExpectDerError(() => TlsDer.DecodeInteger(negativeBytes, negativeNode), "negative DER integer");

        byte[] notOid = [0x04, 0x01, 0x00];
        var notOidNode = TlsDer.ReadNode(notOid, 0, 3);
        ExpectDerError(() => TlsDer.DecodeOid(notOid, notOidNode), "bad DER OID");

        byte[] emptyBits = [0x03, 0x00];
        var emptyBitsNode = TlsDer.ReadNode(emptyBits, 0, 2);
        ExpectDerError(() => TlsDer.DecodeBitString(emptyBits, emptyBitsNode), "bad BIT STRING");

        byte[] badPadding = [0x03, 0x02, 0x08, 0x00];
        var badPaddingNode = TlsDer.ReadNode(badPadding, 0, 4);
        ExpectDerError(() => TlsDer.DecodeBitString(badPadding, badPaddingNode), "bad BIT STRING padding");

        byte[] badSeq = [0x30, 0x03, 0x05, 0x00, 0x05];
        var badRoot = TlsDer.ReadNode(badSeq, 0, badSeq.Length);
        Assert.Throws<DerException>(() => TlsDer.Children(badSeq, badRoot));
    }

    [Fact]
    public void ParsesTimesWithReferenceCases()
    {
        var cases = new (byte Tag, string Text, long Want)[]
        {
            (0x17, "231123123456Z", 1_700_742_896_000),
            (0x17, "991231235959Z", 946_684_799_000),
            (0x17, "500101000000Z", -631_152_000_000),
            (0x17, "491231000000Z", 2_524_521_600_000),
            (0x17, "2311231234Z", 1_700_742_840_000),
            (0x18, "20231123123456Z", 1_700_742_896_000),
            (0x18, "20231123123456.789Z", 1_700_742_896_789),
            (0x18, "20231123123456.7Z", 1_700_742_896_700),
            (0x18, "20231123123456+0200", 1_700_735_696_000),
            (0x18, "20231123123456-0130", 1_700_748_296_000),
            (0x18, "202311231234.5Z", 1_700_742_840_500),
        };
        foreach (var item in cases)
        {
            var raw = TlsDer.EncodeTlv(item.Tag, Encoding.ASCII.GetBytes(item.Text));
            var node = TlsDer.ReadNode(raw, 0, raw.Length);
            var parsed = TlsDer.ParseTime(raw, node);
            Assert.Equal(item.Want, parsed.UnixMilliseconds);
        }

        var bad = new (byte Tag, string Text, string Want)[]
        {
            (0x17, "20231123123456", "bad UTCTime"),
            (0x17, "231123123456", "bad UTCTime"),
            (0x18, "not-a-time", "bad GeneralizedTime"),
            (0x18, "20260231000000Z", "time out of range"),
            (0x18, "20231301000000Z", "time out of range"),
            (0x16, "20231123123456Z", "bad time tag"),
            (0x18, "20231123123456.Z", "bad GeneralizedTime"),
        };
        foreach (var item in bad)
        {
            var raw = TlsDer.EncodeTlv(item.Tag, Encoding.ASCII.GetBytes(item.Text));
            var node = TlsDer.ReadNode(raw, 0, raw.Length);
            var error = Assert.Throws<DerException>(() => TlsDer.ParseTime(raw, node));
            Assert.Equal(item.Want, error.Message);
        }
    }

    [Fact]
    public void PemAndCertificateFixturesParse()
    {
        var caPem = FixtureBytes("ca.pem");
        var caDer = FixtureBytes("ca.der");
        Assert.Equal(caDer, TlsDer.PemToDer(caPem, "CERTIFICATE"));
        Assert.Null(TlsDer.PemToDer(caPem, "X509 CRL"));
        Assert.Null(TlsDer.PemToDer(
            Encoding.ASCII.GetBytes("-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----"),
            "CERTIFICATE"));

        var serverDer = FixtureBytes("server.der");
        var server = TlsDer.ParseCertificate(serverDer);
        Assert.Equal(serverDer, server.Der);
        Assert.NotEqual(server.IssuerDer, server.SubjectDer);
        Assert.NotEmpty(server.SpkiDer);
        Assert.True(server.SpkiDer.Length < server.Der.Length);
        Assert.NotEmpty(server.SubjectDer);
        Assert.Equal(TlsPublicKeyKind.Ec, server.PublicKey.Kind);
        Assert.Equal(EcCurve.P256, server.PublicKey.Curve);
        Assert.Equal(server.PublicKey, TlsDer.ParseSpkiPublicKey(server.SpkiDer));
        var client = TlsDer.ParseCertificate(FixtureBytes("client.der"));
        Assert.Equal(Bytes.BytesToHex(client.IssuerDer), Bytes.BytesToHex(server.IssuerDer));
        Assert.NotEqual(client.Serial, server.Serial);

        ExpectDerError(() => TlsDer.ParseCertificate([1, 2, 3]), "DER value past end of buffer");
        ExpectDerError(() => TlsDer.ParseCertificate([0x05, 0x00]), "certificate is not a single SEQUENCE");
        ExpectDerError(() => TlsDer.ParseCertificate([0x30, 0x00]), "certificate shape");
    }

    [Fact]
    public void CertificateLoadingAndKeyPairing()
    {
        var cert = FixtureBytes("client.pem");
        var key = FixtureBytes("client.key");
        var certs = TlsDer.LoadCertificatesPem(cert);
        Assert.Single(certs);
        Assert.NotNull(TlsDer.LoadPrivateKeyPem(key));
        Assert.NotEmpty(TlsDer.LoadRootStorePem(FixtureBytes("ca.pem")));
        Assert.Throws<DerException>(() => TlsDer.LoadCertificatesPem(Encoding.ASCII.GetBytes("junk")));
        Assert.Throws<DerException>(() => TlsDer.LoadPrivateKeyPem(Encoding.ASCII.GetBytes("junk")));
        Assert.Throws<DerException>(() => TlsDer.LoadRootStorePem(Encoding.ASCII.GetBytes("junk")));

        TlsDer.AssertCertKeyMatch(cert, key);
        var wrong = Assert.Throws<DerException>(() => TlsDer.AssertCertKeyMatch(cert, FixtureBytes("server.key")));
        Assert.Equal("private key does not match certificate", wrong.Message);
        var malformed = Assert.Throws<DerException>(() => TlsDer.AssertCertKeyMatch(Encoding.ASCII.GetBytes("junk"), key));
        Assert.Equal("private key does not match certificate", malformed.Message);
    }
}
