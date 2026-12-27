using System.Globalization;
using System.Numerics;
using System.Text;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.X509;

namespace AlgoVoi.BubbleProduction.Transport;

/// <summary>Raised when definite-length DER parsing or encoding refuses its input.</summary>
public sealed class DerException : Exception
{
    /// <summary>Constructs a DER refusal with a reference-taxonomy message.</summary>
    public DerException(string message) : base(message)
    {
    }

    /// <summary>The refusal message, matching the reference taxonomy.</summary>
    public override string Message => base.Message;
}

/// <summary>One parsed definite-length DER TLV node.</summary>
public readonly record struct DerNode(
    byte Tag,
    int Start,
    int HeaderLength,
    int ContentStart,
    int ContentLength,
    int End);

/// <summary>The NIST elliptic curves whose ECDSA public keys are supported.</summary>
public enum EcCurve
{
    /// <summary>NIST P-256 / prime256v1.</summary>
    P256,

    /// <summary>NIST P-384 / secp384r1.</summary>
    P384,

    /// <summary>NIST P-521 / secp521r1.</summary>
    P521,
}

/// <summary>Parsed SubjectPublicKeyInfo public key.</summary>
public sealed class TlsPublicKey : IEquatable<TlsPublicKey>
{
    private TlsPublicKey(
        EcCurve curve,
        BigInteger modulus,
        BigInteger exponent,
        byte[] point,
        byte[] ed25519)
    {
        Curve = curve;
        Modulus = modulus;
        Exponent = exponent;
        Point = point;
        Ed25519 = ed25519;
        Kind = point.Length > 0 ? TlsPublicKeyKind.Ec : ed25519.Length > 0 ? TlsPublicKeyKind.Ed25519 : TlsPublicKeyKind.Rsa;
    }

    /// <summary>The public key algorithm family.</summary>
    public TlsPublicKeyKind Kind { get; }

    /// <summary>Curve for an elliptic-curve key.</summary>
    public EcCurve Curve { get; }

    /// <summary>RSA modulus.</summary>
    public BigInteger Modulus { get; }

    /// <summary>RSA public exponent.</summary>
    public BigInteger Exponent { get; }

    /// <summary>SEC1 point bytes for an elliptic-curve key.</summary>
    public byte[] Point { get; }

    /// <summary>Ed25519 public key bytes.</summary>
    public byte[] Ed25519 { get; }

    internal static TlsPublicKey Rsa(BigInteger modulus, BigInteger exponent) =>
        new(default, modulus, exponent, [], []);

    internal static TlsPublicKey Ec(EcCurve curve, byte[] point) =>
        new(curve, BigInteger.Zero, BigInteger.Zero, (byte[])point.Clone(), []);

    internal static TlsPublicKey FromEd25519(byte[] key) =>
        new(default, BigInteger.Zero, BigInteger.Zero, [], (byte[])key.Clone());

    public bool Equals(TlsPublicKey? other)
    {
        if (other is null)
        {
            return false;
        }

        return Kind == other.Kind
            && Curve == other.Curve
            && Modulus == other.Modulus
            && Exponent == other.Exponent
            && Point.AsSpan().SequenceEqual(other.Point)
            && Ed25519.AsSpan().SequenceEqual(other.Ed25519);
    }

    public override bool Equals(object? obj) => Equals(obj as TlsPublicKey);

    public override int GetHashCode() => HashCode.Combine(Kind, Curve, Modulus, Exponent, Point.Length, Ed25519.Length);
}

/// <summary>Public key algorithm families accepted by the revocation layer.</summary>
public enum TlsPublicKeyKind
{
    /// <summary>RSA.</summary>
    Rsa,

    /// <summary>NIST elliptic curve.</summary>
    Ec,

    /// <summary>Ed25519.</summary>
    Ed25519,
}

/// <summary>Subset of a parsed X.509 DER certificate consumed by the revocation and TLS layers.</summary>
public sealed class TlsCertificateInfo
{
    internal TlsCertificateInfo(
        byte[] der,
        BigInteger serial,
        byte[] issuerDer,
        byte[] subjectDer,
        byte[] keyBytes,
        byte[] spkiDer,
        TlsPublicKey publicKey)
    {
        Der = der;
        Serial = serial;
        IssuerDer = issuerDer;
        SubjectDer = subjectDer;
        KeyBytes = keyBytes;
        SpkiDer = spkiDer;
        PublicKey = publicKey;
    }

    /// <summary>Full DER certificate bytes.</summary>
    public byte[] Der { get; }

    /// <summary>Certificate serial number.</summary>
    public BigInteger Serial { get; }

    /// <summary>Raw DER issuer name.</summary>
    public byte[] IssuerDer { get; }

    /// <summary>Raw DER subject name.</summary>
    public byte[] SubjectDer { get; }

    /// <summary>SubjectPublicKey BIT STRING payload without the padding count.</summary>
    public byte[] KeyBytes { get; }

    /// <summary>Raw DER SubjectPublicKeyInfo.</summary>
    public byte[] SpkiDer { get; }

    /// <summary>Parsed public key.</summary>
    public TlsPublicKey PublicKey { get; }
}

/// <summary>A UTC timestamp parsed from a DER UTCTime/GeneralizedTime.</summary>
public readonly record struct DerTime(long UnixMilliseconds) : IComparable<DerTime>
{
    /// <summary>Converts a UTC instant to epoch milliseconds.</summary>
    public static DerTime FromDateTimeOffset(DateTimeOffset value) =>
        new(value.ToUnixTimeMilliseconds());

    /// <summary>Converts back to a UTC instant.</summary>
    public DateTimeOffset ToDateTimeOffset() => DateTimeOffset.FromUnixTimeMilliseconds(UnixMilliseconds);

    public int CompareTo(DerTime other) => UnixMilliseconds.CompareTo(other.UnixMilliseconds);

    public static bool operator <(DerTime left, DerTime right) => left.UnixMilliseconds < right.UnixMilliseconds;

    public static bool operator >(DerTime left, DerTime right) => left.UnixMilliseconds > right.UnixMilliseconds;

    public static bool operator <=(DerTime left, DerTime right) => left.UnixMilliseconds <= right.UnixMilliseconds;

    public static bool operator >=(DerTime left, DerTime right) => left.UnixMilliseconds >= right.UnixMilliseconds;

    public override string ToString() => UnixMilliseconds.ToString(CultureInfo.InvariantCulture);
}

/// <summary>One parsed PEM private key.</summary>
public sealed class TlsPrivateKey
{
    internal TlsPrivateKey(byte[] der, byte[] spkiDer, AsymmetricKeyParameter keyParameter)
    {
        Der = der;
        SpkiDer = spkiDer;
        KeyParameter = keyParameter;
    }

    /// <summary>Raw DER of the key structure.</summary>
    public byte[] Der { get; }

    /// <summary>Raw DER SubjectPublicKeyInfo derived from the private key.</summary>
    public byte[] SpkiDer { get; }

    internal AsymmetricKeyParameter KeyParameter { get; }
}

/// <summary>
/// Minimal definite-length DER reader/writer plus the PEM, certificate,
/// SubjectPublicKeyInfo and key-pairing helpers used by the TLS revocation
/// and transport layers. Ported from the validated Rust/Python references.
/// </summary>
public static class TlsDer
{
    /// <summary>Maximum DER peer certificate size accepted by the revocation layer.</summary>
    public const int MaxCertBytes = 1_048_576;

    /// <summary>Maximum CRL file size accepted by the revocation layer.</summary>
    public const int MaxCrlBytes = 4_194_304;

    /// <summary>Maximum OCSP response size accepted by the revocation layer.</summary>
    public const int MaxOcspResponseBytes = 65_536;

    /// <summary>Clock-skew allowance in seconds for CRL and OCSP freshness checks.</summary>
    public const double MaxClockSkewSeconds = 60.0;

    /// <summary>Upper bound applied to every configurable timeout, in seconds.</summary>
    public const double MaxTimeoutSeconds = 31_536_000.0;

    private const string OidRsaEncryption = "1.2.840.113549.1.1.1";
    private const string OidEcPublicKey = "1.2.840.10045.2.1";
    private const string OidPrime256V1 = "1.2.840.10045.3.1.7";
    private const string OidSecp384R1 = "1.3.132.0.34";
    private const string OidSecp521R1 = "1.3.132.0.35";
    private const string OidEd25519 = "1.3.101.112";

    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    /// <summary>Reads one DER TLV node at <paramref name="offset"/> bounded by <paramref name="limit"/>.</summary>
    public static DerNode ReadNode(byte[] buf, int offset, int limit)
    {
        ArgumentNullException.ThrowIfNull(buf);
        var effectiveLimit = Math.Min(limit, buf.Length);
        if (offset >= effectiveLimit || (long)offset + 2 > effectiveLimit)
        {
            throw new DerException("truncated DER header");
        }

        var tag = buf[offset];
        if ((tag & 0x1f) == 0x1f)
        {
            throw new DerException("high-tag-number DER unsupported");
        }

        var lengthByte = buf[offset + 1];
        var headerLength = 2;
        int contentLength;
        if (lengthByte < 0x80)
        {
            contentLength = lengthByte;
        }
        else if (lengthByte == 0x80)
        {
            throw new DerException("indefinite DER length");
        }
        else
        {
            var count = lengthByte & 0x7f;
            if (count > 4)
            {
                throw new DerException("DER length too large");
            }

            if ((long)offset + 2 + count > effectiveLimit)
            {
                throw new DerException("truncated DER length");
            }

            long value = 0;
            for (var index = 0; index < count; index++)
            {
                value = checked((value * 256) + buf[offset + 2 + index]);
                if (value > int.MaxValue)
                {
                    throw new DerException("DER length too large");
                }
            }

            contentLength = (int)value;
            headerLength = 2 + count;
        }

        long contentStart = (long)offset + headerLength;
        long end = contentStart + contentLength;
        if (end > effectiveLimit)
        {
            throw new DerException("DER value past end of buffer");
        }

        return new DerNode(tag, offset, headerLength, (int)contentStart, contentLength, (int)end);
    }

    /// <summary>Returns the child nodes of a constructed DER node.</summary>
    public static IReadOnlyList<DerNode> Children(byte[] buf, DerNode node)
    {
        ArgumentNullException.ThrowIfNull(buf);
        if ((node.Tag & 0x20) == 0)
        {
            throw new DerException("primitive DER node has no children");
        }

        var result = new List<DerNode>();
        var offset = node.ContentStart;
        while (offset < node.End)
        {
            var child = ReadNode(buf, offset, node.End);
            result.Add(child);
            offset = child.End;
        }

        if (offset != node.End)
        {
            throw new DerException("trailing DER content");
        }

        return result;
    }

    /// <summary>Returns the raw TLV bytes of a node.</summary>
    public static byte[] RawNode(byte[] buf, DerNode node)
    {
        ArgumentNullException.ThrowIfNull(buf);
        return buf.AsSpan(node.Start, node.End - node.Start).ToArray();
    }

    /// <summary>Returns the content bytes of a node.</summary>
    public static byte[] ContentOf(byte[] buf, DerNode node)
    {
        ArgumentNullException.ThrowIfNull(buf);
        return buf.AsSpan(node.ContentStart, node.End - node.ContentStart).ToArray();
    }

    /// <summary>Encodes a DER length.</summary>
    public static byte[] EncodeLength(int length)
    {
        if (length < 0)
        {
            throw new DerException("negative DER length");
        }

        if (length < 0x80)
        {
            return [(byte)length];
        }

        var bytes = new List<byte>();
        var remaining = length;
        while (remaining > 0)
        {
            bytes.Insert(0, (byte)(remaining % 256));
            remaining /= 256;
        }

        var output = new byte[1 + bytes.Count];
        output[0] = (byte)(0x80 | bytes.Count);
        bytes.CopyTo(output, 1);
        return output;
    }

    /// <summary>Encodes one DER TLV.</summary>
    public static byte[] EncodeTlv(byte tag, byte[] content)
    {
        ArgumentNullException.ThrowIfNull(content);
        var length = EncodeLength(content.Length);
        var output = new byte[1 + length.Length + content.Length];
        output[0] = tag;
        length.CopyTo(output, 1);
        content.CopyTo(output, 1 + length.Length);
        return output;
    }

    /// <summary>Concatenates byte slices.</summary>
    public static byte[] Concat(params byte[][] parts)
    {
        ArgumentNullException.ThrowIfNull(parts);
        var total = 0;
        foreach (var part in parts)
        {
            total += part.Length;
        }

        var output = new byte[total];
        var offset = 0;
        foreach (var part in parts)
        {
            part.CopyTo(output, offset);
            offset += part.Length;
        }

        return output;
    }

    /// <summary>Encodes a non-negative DER INTEGER.</summary>
    public static byte[] EncodeInteger(BigInteger value)
    {
        if (value.Sign < 0)
        {
            throw new DerException("negative DER integer unsupported");
        }

        if (value.IsZero)
        {
            return EncodeTlv(0x02, [0]);
        }

        var bytes = value.ToByteArray(isUnsigned: true, isBigEndian: true);
        if (bytes.Length == 0)
        {
            return EncodeTlv(0x02, [0]);
        }

        if ((bytes[0] & 0x80) != 0)
        {
            var padded = new byte[bytes.Length + 1];
            padded[0] = 0;
            bytes.CopyTo(padded, 1);
            bytes = padded;
        }

        return EncodeTlv(0x02, bytes);
    }

    /// <summary>Decodes a non-negative DER INTEGER.</summary>
    public static BigInteger DecodeInteger(byte[] buf, DerNode node)
    {
        ArgumentNullException.ThrowIfNull(buf);
        if ((node.Tag != 0x02 && node.Tag != 0x0a) || node.ContentLength == 0)
        {
            throw new DerException("bad DER integer");
        }

        if ((buf[node.ContentStart] & 0x80) != 0)
        {
            throw new DerException("negative DER integer");
        }

        return new BigInteger(
            buf.AsSpan(node.ContentStart, node.End - node.ContentStart),
            isUnsigned: true,
            isBigEndian: true);
    }

    /// <summary>Encodes a dotted OID as a DER OBJECT IDENTIFIER.</summary>
    public static byte[] EncodeOid(string oid)
    {
        ArgumentNullException.ThrowIfNull(oid);
        var parts = oid.Split('.');
        if (parts.Length < 2)
        {
            throw new DerException("bad OID");
        }

        var numbers = new ulong[parts.Length];
        for (var index = 0; index < parts.Length; index++)
        {
            var part = parts[index];
            if (part.Length == 0 || !part.All(IsAsciiDigit))
            {
                throw new DerException("bad OID");
            }

            if (!ulong.TryParse(part, NumberStyles.None, CultureInfo.InvariantCulture, out var value)
                || value > long.MaxValue)
            {
                throw new DerException("bad OID");
            }

            numbers[index] = value;
        }

        var bytes = new List<byte> { unchecked((byte)((numbers[0] * 40) + numbers[1])) };
        for (var index = 2; index < numbers.Length; index++)
        {
            var part = numbers[index];
            if (part == 0)
            {
                bytes.Add(0);
                continue;
            }

            var chunk = new List<byte>();
            var value = part;
            while (value > 0)
            {
                chunk.Insert(0, (byte)(value & 0x7f));
                value >>= 7;
            }

            for (var position = 0; position < chunk.Count - 1; position++)
            {
                chunk[position] |= 0x80;
            }

            bytes.AddRange(chunk);
        }

        return EncodeTlv(0x06, bytes.ToArray());
    }

    /// <summary>Decodes a DER OBJECT IDENTIFIER to dotted form.</summary>
    public static string DecodeOid(byte[] buf, DerNode node)
    {
        ArgumentNullException.ThrowIfNull(buf);
        if (node.Tag != 0x06 || node.ContentLength == 0)
        {
            throw new DerException("bad DER OID");
        }

        var first = buf[node.ContentStart];
        var parts = new List<string>
        {
            ((ulong)first / 40).ToString(CultureInfo.InvariantCulture),
            ((ulong)first % 40).ToString(CultureInfo.InvariantCulture),
        };
        var value = 0UL;
        for (var index = node.ContentStart + 1; index < node.End; index++)
        {
            var octet = buf[index];
            value = unchecked((value * 128) | (ulong)(uint)(octet & 0x7f));
            if ((octet & 0x80) == 0)
            {
                parts.Add(value.ToString(CultureInfo.InvariantCulture));
                value = 0;
            }
        }

        return string.Join('.', parts);
    }

    /// <summary>Encodes a DER OCTET STRING.</summary>
    public static byte[] EncodeOctetString(byte[] bytes)
    {
        ArgumentNullException.ThrowIfNull(bytes);
        return EncodeTlv(0x04, bytes);
    }

    /// <summary>Encodes a DER BIT STRING.</summary>
    public static byte[] EncodeBitString(byte[] bytes, byte unusedBits)
    {
        ArgumentNullException.ThrowIfNull(bytes);
        var content = new byte[1 + bytes.Length];
        content[0] = unusedBits;
        bytes.CopyTo(content, 1);
        return EncodeTlv(0x03, content);
    }

    /// <summary>Encodes a DER SEQUENCE from already-encoded items.</summary>
    public static byte[] EncodeSequence(params byte[][] items)
    {
        ArgumentNullException.ThrowIfNull(items);
        return EncodeTlv(0x30, Concat(items));
    }

    /// <summary>Decodes a DER BIT STRING payload (ignoring the padding count).</summary>
    public static byte[] DecodeBitString(byte[] buf, DerNode node)
    {
        ArgumentNullException.ThrowIfNull(buf);
        if (node.Tag != 0x03 || node.ContentLength == 0)
        {
            throw new DerException("bad BIT STRING");
        }

        var unused = buf[node.ContentStart];
        if (unused > 7)
        {
            throw new DerException("bad BIT STRING padding");
        }

        return buf.AsSpan(node.ContentStart + 1, node.End - node.ContentStart - 1).ToArray();
    }

    /// <summary>Parses a DER UTCTime or GeneralizedTime node to epoch milliseconds.</summary>
    public static DerTime ParseTime(byte[] buf, DerNode node)
    {
        ArgumentNullException.ThrowIfNull(buf);
        if (node.Tag != 0x17 && node.Tag != 0x18)
        {
            throw new DerException("bad time tag");
        }

        string text;
        try
        {
            text = StrictUtf8.GetString(buf, node.ContentStart, node.End - node.ContentStart);
        }
        catch (DecoderFallbackException)
        {
            throw new DerException(node.Tag == 0x17 ? "bad UTCTime" : "bad GeneralizedTime");
        }

        var bytes = Encoding.UTF8.GetBytes(text);
        string bodyText;
        string zone;
        if (text.EndsWith('Z'))
        {
            bodyText = text[..^1];
            zone = "Z";
        }
        else if (bytes.Length >= 5)
        {
            var signIndex = bytes.Length - 5;
            var sign = bytes[signIndex];
            if ((sign == '+' || sign == '-') && bytes.AsSpan(signIndex + 1).ToArray().All(IsAsciiDigit))
            {
                bodyText = text[..signIndex];
                zone = text[signIndex..];
            }
            else
            {
                throw new DerException(node.Tag == 0x17 ? "bad UTCTime" : "bad GeneralizedTime");
            }
        }
        else
        {
            throw new DerException(node.Tag == 0x17 ? "bad UTCTime" : "bad GeneralizedTime");
        }

        var body = Encoding.UTF8.GetBytes(bodyText);
        long fractionMs = 0;
        byte[] digits;
        if (node.Tag == 0x18)
        {
            var dot = bodyText.IndexOf('.');
            if (dot >= 0)
            {
                var before = bodyText[..dot];
                var fraction = bodyText[(dot + 1)..];
                if (fraction.Length == 0 || !fraction.All(IsAsciiDigit))
                {
                    throw new DerException("bad GeneralizedTime");
                }

                var millisDigits = fraction.Length > 3 ? fraction[..3] : fraction.PadRight(3, '0');
                fractionMs = long.Parse(millisDigits, NumberStyles.None, CultureInfo.InvariantCulture);
                digits = Encoding.UTF8.GetBytes(before);
            }
            else
            {
                digits = body;
            }
        }
        else
        {
            digits = body;
        }

        long year;
        long month;
        long day;
        long hour;
        long minute;
        long second;
        if (node.Tag == 0x17)
        {
            if (digits.Length != 10 && digits.Length != 12)
            {
                throw new DerException("bad UTCTime");
            }

            var yy = ParseDigits(digits, 0, 2) ?? throw new DerException("bad UTCTime");
            year = yy >= 50 ? 1900 + yy : 2000 + yy;
            month = ParseDigits(digits, 2, 2) ?? throw new DerException("bad UTCTime");
            day = ParseDigits(digits, 4, 2) ?? throw new DerException("bad UTCTime");
            hour = ParseDigits(digits, 6, 2) ?? throw new DerException("bad UTCTime");
            minute = ParseDigits(digits, 8, 2) ?? throw new DerException("bad UTCTime");
            second = digits.Length == 12
                ? ParseDigits(digits, 10, 2) ?? throw new DerException("bad UTCTime")
                : 0;
        }
        else
        {
            if (digits.Length != 12 && digits.Length != 14)
            {
                throw new DerException("bad GeneralizedTime");
            }

            year = ParseDigits(digits, 0, 4) ?? throw new DerException("bad GeneralizedTime");
            month = ParseDigits(digits, 4, 2) ?? throw new DerException("bad GeneralizedTime");
            day = ParseDigits(digits, 6, 2) ?? throw new DerException("bad GeneralizedTime");
            hour = ParseDigits(digits, 8, 2) ?? throw new DerException("bad GeneralizedTime");
            minute = ParseDigits(digits, 10, 2) ?? throw new DerException("bad GeneralizedTime");
            second = digits.Length == 14
                ? ParseDigits(digits, 12, 2) ?? throw new DerException("bad GeneralizedTime")
                : 0;
        }

        if (month < 1 || month > 12
            || day < 1 || day > DaysInMonth(year, month)
            || hour < 0 || hour > 23
            || minute < 0 || minute > 59
            || second < 0 || second > 59)
        {
            throw new DerException("time out of range");
        }

        var days = DaysFromCivil(year, month, day);
        var seconds = (days * 86_400) + (hour * 3_600) + (minute * 60) + second;
        var millis = (seconds * 1_000) + fractionMs;
        if (zone != "Z")
        {
            var sign = zone[0] == '+' ? 1L : -1L;
            var zoneHours = long.Parse(zone[1..3], NumberStyles.None, CultureInfo.InvariantCulture);
            var zoneMinutes = long.Parse(zone[3..5], NumberStyles.None, CultureInfo.InvariantCulture);
            var offsetMillis = ((zoneHours * 60) + zoneMinutes) * 60 * 1_000;
            millis -= sign * offsetMillis;
        }

        return new DerTime(millis);
    }

    /// <summary>Decodes a PEM block with the given label to DER, matching first-block rules.</summary>
    public static byte[]? PemToDer(byte[] data, string label)
    {
        ArgumentNullException.ThrowIfNull(data);
        ArgumentNullException.ThrowIfNull(label);
        string text;
        try
        {
            text = StrictUtf8.GetString(data);
        }
        catch (DecoderFallbackException)
        {
            return null;
        }

        var begin = $"-----BEGIN {label}-----";
        var end = $"-----END {label}-----";
        var start = text.IndexOf(begin, StringComparison.Ordinal);
        if (start < 0)
        {
            return null;
        }

        var after = start + begin.Length;
        var stop = text.IndexOf(end, after, StringComparison.Ordinal);
        if (stop < 0)
        {
            return null;
        }

        var body = string.Concat(text.AsSpan(after, stop - after).ToString()
            .Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
        if (body.Length == 0)
        {
            return null;
        }

        try
        {
            return Convert.FromBase64String(body);
        }
        catch (FormatException)
        {
            return null;
        }
    }

    /// <summary>Parses a DER SubjectPublicKeyInfo into a public key.</summary>
    public static TlsPublicKey ParseSpkiPublicKey(byte[] spkiDer)
    {
        ArgumentNullException.ThrowIfNull(spkiDer);
        DerException Malformed() => new("malformed public key");
        DerNode root;
        IReadOnlyList<DerNode> fields;
        IReadOnlyList<DerNode> algorithm;
        string algorithmOid;
        byte[] keyBytes;
        try
        {
            root = ReadNode(spkiDer, 0, spkiDer.Length);
            if (root.Tag != 0x30 || root.End != spkiDer.Length)
            {
                throw Malformed();
            }

            fields = Children(spkiDer, root);
            if (fields.Count != 2 || fields[0].Tag != 0x30 || fields[1].Tag != 0x03)
            {
                throw Malformed();
            }

            algorithm = Children(spkiDer, fields[0]);
            if (algorithm.Count == 0)
            {
                throw Malformed();
            }

            algorithmOid = DecodeOid(spkiDer, algorithm[0]);
            keyBytes = DecodeBitString(spkiDer, fields[1]);
        }
        catch (DerException)
        {
            throw Malformed();
        }

        switch (algorithmOid)
        {
            case OidRsaEncryption:
                return ParseRsaPublicKey(keyBytes);
            case OidEcPublicKey:
                if (algorithm.Count != 2 || algorithm[1].Tag != 0x06)
                {
                    throw Malformed();
                }

                string curveOid;
                try
                {
                    curveOid = DecodeOid(spkiDer, algorithm[1]);
                }
                catch (DerException)
                {
                    throw Malformed();
                }

                var curve = curveOid switch
                {
                    OidPrime256V1 => EcCurve.P256,
                    OidSecp384R1 => EcCurve.P384,
                    OidSecp521R1 => EcCurve.P521,
                    _ => throw new DerException("unsupported public key"),
                };
                ValidateEcPoint(curve, keyBytes);
                return TlsPublicKey.Ec(curve, keyBytes);
            case OidEd25519:
                if (keyBytes.Length != 32)
                {
                    throw Malformed();
                }

                return TlsPublicKey.FromEd25519(keyBytes);
            default:
                throw new DerException("unsupported public key");
        }
    }

    /// <summary>Parses a DER certificate into the fields used by the revocation layer.</summary>
    public static TlsCertificateInfo ParseCertificate(byte[] der)
    {
        ArgumentNullException.ThrowIfNull(der);
        var root = ReadNode(der, 0, der.Length);
        if (root.Tag != 0x30 || root.End != der.Length)
        {
            throw new DerException("certificate is not a single SEQUENCE");
        }

        var top = Children(der, root);
        if (top.Count != 3)
        {
            throw new DerException("certificate shape");
        }

        var tbs = top[0];
        if (tbs.Tag != 0x30)
        {
            throw new DerException("tbsCertificate shape");
        }

        var fields = Children(der, tbs);
        var index = fields.Count > 0 && fields[0].Tag == 0xa0 ? 1 : 0;
        if (index + 5 >= fields.Count)
        {
            throw new DerException("tbsCertificate fields");
        }

        var serialNode = fields[index];
        var issuerNode = fields[index + 2];
        var subjectNode = fields[index + 4];
        var spkiNode = fields[index + 5];
        if (serialNode.Tag != 0x02
            || issuerNode.Tag != 0x30
            || subjectNode.Tag != 0x30
            || spkiNode.Tag != 0x30)
        {
            throw new DerException("tbsCertificate field tags");
        }

        var spkiChildren = Children(der, spkiNode);
        if (spkiChildren.Count != 2 || spkiChildren[1].Tag != 0x03)
        {
            throw new DerException("subjectPublicKeyInfo shape");
        }

        var keyBytes = DecodeBitString(der, spkiChildren[1]);
        var spkiDer = RawNode(der, spkiNode);
        var publicKey = ParseSpkiPublicKey(spkiDer);
        var serial = DecodeInteger(der, serialNode);
        return new TlsCertificateInfo(
            (byte[])der.Clone(),
            serial,
            RawNode(der, issuerNode),
            RawNode(der, subjectNode),
            keyBytes,
            spkiDer,
            publicKey);
    }

    /// <summary>Loads all PEM certificate blocks from a byte slice into DER certificates.</summary>
    public static IReadOnlyList<byte[]> LoadCertificatesPem(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);
        var certs = new List<byte[]>();
        var begin = Encoding.ASCII.GetBytes("-----BEGIN CERTIFICATE-----");
        var end = Encoding.ASCII.GetBytes("-----END CERTIFICATE-----");
        var offset = 0;
        while (true)
        {
            var start = FindSubslice(data, begin, offset);
            if (start < 0)
            {
                break;
            }

            var after = start + begin.Length;
            var endRelative = FindSubslice(data, end, after);
            if (endRelative < 0)
            {
                break;
            }

            var stop = endRelative + end.Length;
            var der = PemToDer(data.AsSpan(start, stop - start).ToArray(), "CERTIFICATE")
                ?? throw new DerException("certificate PEM is invalid");
            certs.Add(der);
            offset = stop;
        }

        if (certs.Count == 0)
        {
            throw new DerException("certificate PEM has no certificates");
        }

        return certs;
    }

    /// <summary>Loads one PKCS#8, PKCS#1 or SEC1 PEM private key.</summary>
    public static TlsPrivateKey LoadPrivateKeyPem(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);
        string text;
        try
        {
            text = StrictUtf8.GetString(data);
        }
        catch (DecoderFallbackException)
        {
            throw new DerException("private key PEM has no key");
        }

        if (!text.Contains("-----BEGIN PRIVATE KEY-----", StringComparison.Ordinal)
            && !text.Contains("-----BEGIN EC PRIVATE KEY-----", StringComparison.Ordinal)
            && !text.Contains("-----BEGIN RSA PRIVATE KEY-----", StringComparison.Ordinal))
        {
            if (text.Contains("-----BEGIN ", StringComparison.Ordinal))
            {
                throw new DerException("private key PEM is invalid");
            }

            throw new DerException("private key PEM has no key");
        }

        AsymmetricKeyParameter? keyParameter;
        byte[] der;
        try
        {
            using var reader = new StringReader(text);
            var pem = new PemReader(reader);
            var read = pem.ReadObject();
            switch (read)
            {
                case AsymmetricCipherKeyPair pair:
                    keyParameter = pair.Private;
                    der = [];
                    break;
                case AsymmetricKeyParameter parameter:
                    keyParameter = parameter;
                    der = PrivateKeyInfoFactory.CreatePrivateKeyInfo(parameter).GetDerEncoded();
                    break;
                default:
                    throw new DerException("private key PEM is invalid");
            }
        }
        catch (DerException)
        {
            throw;
        }
        catch (Exception)
        {
            throw new DerException("private key PEM is invalid");
        }

        AsymmetricKeyParameter publicParameter;
        try
        {
            publicParameter = keyParameter switch
            {
                ECPrivateKeyParameters ec => new ECPublicKeyParameters(ec.Parameters.G.Multiply(ec.D), ec.Parameters),
                RsaPrivateCrtKeyParameters rsa => new RsaKeyParameters(false, rsa.Modulus, rsa.PublicExponent),
                Ed25519PrivateKeyParameters ed => ed.GeneratePublicKey(),
                _ => throw new DerException("private key PEM is invalid"),
            };
            var spki = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(publicParameter).GetDerEncoded();
            return new TlsPrivateKey(der, spki, keyParameter);
        }
        catch (DerException)
        {
            throw;
        }
        catch (Exception)
        {
            throw new DerException("private key PEM is invalid");
        }
    }

    /// <summary>Loads a PEM certificate bundle into the list of parseable DER certificates.</summary>
    public static IReadOnlyList<byte[]> LoadRootStorePem(byte[] data)
    {
        var certs = LoadCertificatesPem(data);
        var valid = new List<byte[]>();
        foreach (var cert in certs)
        {
            try
            {
                ParseCertificate(cert);
            }
            catch (DerException)
            {
                continue;
            }

            valid.Add(cert);
        }

        if (valid.Count == 0)
        {
            throw new DerException("root certificate PEM has no valid certificates");
        }

        return valid;
    }

    /// <summary>Verifies that the PEM private key matches the first PEM certificate.</summary>
    public static void AssertCertKeyMatch(byte[] certPem, byte[] keyPem)
    {
        ArgumentNullException.ThrowIfNull(certPem);
        ArgumentNullException.ThrowIfNull(keyPem);
        DerException Mismatch() => new("private key does not match certificate");
        IReadOnlyList<byte[]> certs;
        TlsCertificateInfo info;
        TlsPrivateKey key;
        try
        {
            certs = LoadCertificatesPem(certPem);
            info = ParseCertificate(certs[0]);
            key = LoadPrivateKeyPem(keyPem);
        }
        catch (DerException)
        {
            throw Mismatch();
        }
        catch (Exception)
        {
            throw Mismatch();
        }

        if (!info.SpkiDer.AsSpan().SequenceEqual(key.SpkiDer))
        {
            throw Mismatch();
        }
    }

    /// <summary>Returns the internal EC curve parameters for a supported curve.</summary>
    internal static X9ECParameters CurveParameters(EcCurve curve) => curve switch
    {
        EcCurve.P256 => SecNamedCurves.GetByName("secp256r1"),
        EcCurve.P384 => SecNamedCurves.GetByName("secp384r1"),
        EcCurve.P521 => SecNamedCurves.GetByName("secp521r1"),
        _ => throw new DerException("unsupported public key"),
    };

    private static TlsPublicKey ParseRsaPublicKey(byte[] keyBytes)
    {
        DerException Malformed() => new("malformed public key");
        try
        {
            var root = ReadNode(keyBytes, 0, keyBytes.Length);
            if (root.Tag != 0x30 || root.End != keyBytes.Length)
            {
                throw Malformed();
            }

            var fields = Children(keyBytes, root);
            if (fields.Count != 2 || fields[0].Tag != 0x02 || fields[1].Tag != 0x02)
            {
                throw Malformed();
            }

            var modulus = DecodeInteger(keyBytes, fields[0]);
            var exponent = DecodeInteger(keyBytes, fields[1]);
            if (modulus.IsZero || exponent.IsZero)
            {
                throw Malformed();
            }

            return TlsPublicKey.Rsa(modulus, exponent);
        }
        catch (DerException)
        {
            throw Malformed();
        }
    }

    private static void ValidateEcPoint(EcCurve curve, byte[] point)
    {
        try
        {
            var parameters = CurveParameters(curve);
            var decoded = parameters.Curve.DecodePoint(point);
            if (decoded.IsInfinity || !decoded.IsValid())
            {
                throw new DerException("malformed public key");
            }
        }
        catch (DerException)
        {
            throw;
        }
        catch (Exception)
        {
            throw new DerException("malformed public key");
        }
    }

    private static bool IsAsciiDigit(char value) => value is >= '0' and <= '9';

    private static bool IsAsciiDigit(byte value) => value is >= (byte)'0' and <= (byte)'9';

    private static long? ParseDigits(byte[] text, int start, int width)
    {
        if (start + width > text.Length)
        {
            return null;
        }

        long value = 0;
        for (var index = 0; index < width; index++)
        {
            var octet = text[start + index];
            if (!IsAsciiDigit(octet))
            {
                return null;
            }

            value = (value * 10) + (octet - (byte)'0');
        }

        return value;
    }

    private static bool IsLeapYear(long year) =>
        (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;

    private static long DaysInMonth(long year, long month) => month switch
    {
        1 or 3 or 5 or 7 or 8 or 10 or 12 => 31,
        4 or 6 or 9 or 11 => 30,
        2 when IsLeapYear(year) => 29,
        2 => 28,
        _ => 0,
    };

    private static long DaysFromCivil(long year, long month, long day)
    {
        var adjustedYear = month <= 2 ? year - 1 : year;
        var era = (adjustedYear >= 0 ? adjustedYear : adjustedYear - 399) / 400;
        var yoe = adjustedYear - (era * 400);
        var mp = month + (month > 2 ? -3 : 9);
        var doy = ((153 * mp) + 2) / 5 + day - 1;
        var doe = (yoe * 365) + (yoe / 4) - (yoe / 100) + doy;
        return (era * 146_097) + doe - 719_468;
    }

    internal static int FindSubslice(byte[] haystack, byte[] needle, int start)
    {
        if (needle.Length == 0)
        {
            return start;
        }

        var limit = haystack.Length - needle.Length;
        for (var index = Math.Max(0, start); index <= limit; index++)
        {
            if (haystack.AsSpan(index, needle.Length).SequenceEqual(needle))
            {
                return index;
            }
        }

        return -1;
    }
}
