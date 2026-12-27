using System.Security.Cryptography;
using System.Text;

namespace AlgoVoi.BubbleProduction.Core;

/// <summary>Raised when a strict byte/hex/base64 helper refuses its input.</summary>
public sealed class BytesException : Exception
{
    public BytesException(string message) : base(message)
    {
    }
}

/// <summary>
/// Byte helpers shared by the frozen Bubble v1.0.1 core primitives.
/// </summary>
public static class Bytes
{
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>Returns the strict UTF-8 bytes of <paramref name="text"/>.</summary>
    public static byte[] Utf8(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        return StrictUtf8.GetBytes(text);
    }

    /// <summary>Returns lower-case hexadecimal.</summary>
    public static string BytesToHex(byte[] bytes)
    {
        ArgumentNullException.ThrowIfNull(bytes);
        const string hex = "0123456789abcdef";
        var chars = new char[bytes.Length * 2];
        for (var i = 0; i < bytes.Length; i++)
        {
            var b = bytes[i];
            chars[i * 2] = hex[b >> 4];
            chars[i * 2 + 1] = hex[b & 0x0f];
        }

        return new string(chars);
    }

    /// <summary>Decodes a strictly hexadecimal string (even length, no whitespace).</summary>
    public static byte[] HexToBytes(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        if (text.Length % 2 != 0)
        {
            throw new BytesException("hex string must have even length");
        }

        var output = new byte[text.Length / 2];
        for (var i = 0; i < output.Length; i++)
        {
            var hi = HexNibble(text[i * 2]);
            var lo = HexNibble(text[i * 2 + 1]);
            if (hi < 0 || lo < 0)
            {
                throw new BytesException("invalid hex");
            }

            output[i] = (byte)((hi << 4) | lo);
        }

        return output;
    }

    /// <summary>Decodes a fixed fixture constant; refuses invalid hexadecimal.</summary>
    public static byte[] MustHexToBytes(string text)
    {
        try
        {
            return HexToBytes(text);
        }
        catch (BytesException ex)
        {
            throw new BytesException($"invalid hex fixture constant: {ex.Message}");
        }
    }

    private static int HexNibble(char c)
    {
        if (c >= '0' && c <= '9')
        {
            return c - '0';
        }

        if (c >= 'a' && c <= 'f')
        {
            return c - 'a' + 10;
        }

        if (c >= 'A' && c <= 'F')
        {
            return c - 'A' + 10;
        }

        return -1;
    }

    /// <summary>Concatenates byte arrays without mutating the inputs.</summary>
    public static byte[] ConcatBytes(params byte[][] parts)
    {
        ArgumentNullException.ThrowIfNull(parts);
        var total = 0;
        foreach (var part in parts)
        {
            if (part is null)
            {
                throw new ArgumentNullException(nameof(parts));
            }

            total += part.Length;
        }

        var output = new byte[total];
        var offset = 0;
        foreach (var part in parts)
        {
            Buffer.BlockCopy(part, 0, output, offset, part.Length);
            offset += part.Length;
        }

        return output;
    }

    /// <summary>Encodes a 32-bit unsigned integer big-endian.</summary>
    public static byte[] UInt32BE(uint value)
    {
        return
        [
            (byte)(value >> 24),
            (byte)(value >> 16),
            (byte)(value >> 8),
            (byte)value,
        ];
    }

    /// <summary>Encodes a 64-bit unsigned integer big-endian.</summary>
    public static byte[] UInt64BE(ulong value)
    {
        return
        [
            (byte)(value >> 56),
            (byte)(value >> 48),
            (byte)(value >> 40),
            (byte)(value >> 32),
            (byte)(value >> 24),
            (byte)(value >> 16),
            (byte)(value >> 8),
            (byte)value,
        ];
    }

    /// <summary>Returns <paramref name="length"/> cryptographically random bytes.</summary>
    public static byte[] RandomBytes(int length)
    {
        if (length < 0)
        {
            throw new BytesException($"invalid random length {length}");
        }

        return RandomNumberGenerator.GetBytes(length);
    }

    /// <summary>Compares equal-length byte arrays without early exit.</summary>
    public static bool ConstantTimeEqual(byte[]? a, byte[]? b)
    {
        if (a is null || b is null)
        {
            return false;
        }

        if (a.Length != b.Length)
        {
            return false;
        }

        return CryptographicOperations.FixedTimeEquals(a, b);
    }

    /// <summary>Wipes a secret buffer.</summary>
    public static void Zeroize(byte[] buffer)
    {
        ArgumentNullException.ThrowIfNull(buffer);
        CryptographicOperations.ZeroMemory(buffer);
    }

    /// <summary>Encodes bytes as standard base64 with padding.</summary>
    public static string Base64Encode(byte[] bytes)
    {
        ArgumentNullException.ThrowIfNull(bytes);
        return Convert.ToBase64String(bytes);
    }

    /// <summary>
    /// Decodes standard base64 strictly, matching Python
    /// <c>base64.b64decode(value, validate=True)</c>: alphabet and padding are
    /// enforced and whitespace is refused.
    /// </summary>
    public static byte[] Base64Decode(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        if (text.Length == 0)
        {
            return [];
        }

        if (text.Length % 4 != 0)
        {
            throw new BytesException("invalid base64: incorrect padding");
        }

        var padding = 0;
        if (text[^1] == '=')
        {
            padding = 1;
            if (text[^2] == '=')
            {
                padding = 2;
            }
        }

        var dataLength = text.Length - padding;
        for (var i = 0; i < dataLength; i++)
        {
            if (Base64Value(text[i]) < 0)
            {
                throw new BytesException("invalid base64: only base64 data is allowed");
            }
        }

        var output = new byte[(dataLength * 6) / 8];
        var outIndex = 0;
        var inIndex = 0;
        while (inIndex < text.Length)
        {
            var c0 = text[inIndex];
            var c1 = inIndex + 1 < text.Length ? text[inIndex + 1] : '=';
            var c2 = inIndex + 2 < text.Length ? text[inIndex + 2] : '=';
            var c3 = inIndex + 3 < text.Length ? text[inIndex + 3] : '=';
            var v0 = Base64ValueRequired(c0);
            var v1 = Base64ValueRequired(c1);
            var v2 = c2 == '=' ? 0 : Base64ValueRequired(c2);
            var v3 = c3 == '=' ? 0 : Base64ValueRequired(c3);
            var block = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
            if (outIndex < output.Length)
            {
                output[outIndex++] = (byte)((block >> 16) & 0xff);
            }

            if (outIndex < output.Length)
            {
                output[outIndex++] = (byte)((block >> 8) & 0xff);
            }

            if (outIndex < output.Length)
            {
                output[outIndex++] = (byte)(block & 0xff);
            }

            inIndex += 4;
        }

        return output;
    }

    /// <summary>Encodes bytes as unpadded base64url (RFC 4648 section 5).</summary>
    public static string Base64UrlEncode(byte[] bytes)
    {
        ArgumentNullException.ThrowIfNull(bytes);
        return Convert.ToBase64String(bytes)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
    }

    /// <summary>
    /// Decodes base64url strictly (optional padding accepted). Non-alphabet
    /// characters and malformed padding are refused.
    /// </summary>
    public static byte[] Base64UrlDecode(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        if (text.Length == 0)
        {
            return [];
        }

        var padding = 0;
        if (text[^1] == '=')
        {
            padding = 1;
            if (text.Length > 1 && text[^2] == '=')
            {
                padding = 2;
            }
        }

        var dataLength = text.Length - padding;
        for (var i = 0; i < dataLength; i++)
        {
            if (Base64UrlValue(text[i]) < 0)
            {
                throw new BytesException("invalid base64url: illegal character");
            }
        }

        var unpaddedLength = dataLength;
        if (unpaddedLength % 4 == 1)
        {
            throw new BytesException("invalid base64url: incorrect length");
        }

        var padded = new StringBuilder(dataLength);
        for (var i = 0; i < dataLength; i++)
        {
            var c = text[i];
            padded.Append(c == '-' ? '+' : c == '_' ? '/' : c);
        }

        while (padded.Length % 4 != 0)
        {
            padded.Append('=');
        }

        if (padding > 0 && text.Length % 4 != 0)
        {
            throw new BytesException("invalid base64url: malformed padding");
        }

        return Base64Decode(padded.ToString());
    }

    private static int Base64Value(char c)
    {
        if (c >= 'A' && c <= 'Z')
        {
            return c - 'A';
        }

        if (c >= 'a' && c <= 'z')
        {
            return c - 'a' + 26;
        }

        if (c >= '0' && c <= '9')
        {
            return c - '0' + 52;
        }

        if (c == '+')
        {
            return 62;
        }

        if (c == '/')
        {
            return 63;
        }

        return -1;
    }

    private static byte Base64ValueRequired(char c)
    {
        var value = Base64Value(c);
        if (value < 0)
        {
            throw new BytesException("invalid base64: illegal character");
        }

        return (byte)value;
    }

    private static int Base64UrlValue(char c)
    {
        if (c == '-')
        {
            return 62;
        }

        if (c == '_')
        {
            return 63;
        }

        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'))
        {
            return Base64Value(c);
        }

        return -1;
    }
}
