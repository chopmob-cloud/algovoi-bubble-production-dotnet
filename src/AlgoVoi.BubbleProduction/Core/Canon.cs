using System.Globalization;
using System.Numerics;
using System.Text;

namespace AlgoVoi.BubbleProduction.Core;

/// <summary>Raised when canonical JSON input or output violates strict rules.</summary>
public sealed class CanonException : Exception
{
    public CanonException(string message) : base(message)
    {
    }
}

/// <summary>Kinds of value in the canonical JSON model.</summary>
public enum CanonKind
{
    Null,
    Bool,
    Int,
    BigInt,
    Float,
    String,
    Array,
    Object,
}

/// <summary>
/// Canonical JSON value model with Python's int/float distinction.
/// </summary>
public sealed class CanonValue : IEquatable<CanonValue>
{
    private readonly bool _bool;
    private readonly long _long;
    private readonly BigInteger _big;
    private readonly double _double;
    private readonly string? _string;
    private readonly CanonValue[]? _array;
    private readonly SortedDictionary<string, CanonValue>? _object;

    /// <summary>The canonical JSON <c>null</c> value.</summary>
    public static readonly CanonValue Null = new(CanonKind.Null);

    private CanonValue(CanonKind kind)
    {
        Kind = kind;
    }

    private CanonValue(bool value)
    {
        Kind = CanonKind.Bool;
        _bool = value;
    }

    private CanonValue(long value)
    {
        Kind = CanonKind.Int;
        _long = value;
    }

    private CanonValue(BigInteger value)
    {
        Kind = CanonKind.BigInt;
        _big = value;
    }

    private CanonValue(double value)
    {
        Kind = CanonKind.Float;
        _double = value;
    }

    private CanonValue(string value)
    {
        Kind = CanonKind.String;
        _string = value;
    }

    private CanonValue(CanonValue[] value)
    {
        Kind = CanonKind.Array;
        _array = value;
    }

    private CanonValue(SortedDictionary<string, CanonValue> value)
    {
        Kind = CanonKind.Object;
        _object = value;
    }

    /// <summary>The kind of this value.</summary>
    public CanonKind Kind { get; }

    /// <summary>The boolean value; valid only for <see cref="CanonKind.Bool"/>.</summary>
    public bool BoolValue => Kind == CanonKind.Bool ? _bool : throw WrongKind("Bool");

    /// <summary>The 64-bit integer value; valid only for <see cref="CanonKind.Int"/>.</summary>
    public long IntValue => Kind == CanonKind.Int ? _long : throw WrongKind("Int");

    /// <summary>The arbitrary precision integer value; valid only for <see cref="CanonKind.BigInt"/>.</summary>
    public BigInteger BigIntValue => Kind == CanonKind.BigInt ? _big : throw WrongKind("BigInt");

    /// <summary>The IEEE-754 float value; valid only for <see cref="CanonKind.Float"/>.</summary>
    public double FloatValue => Kind == CanonKind.Float ? _double : throw WrongKind("Float");

    /// <summary>The string value; valid only for <see cref="CanonKind.String"/>.</summary>
    public string StringValue => Kind == CanonKind.String ? _string! : throw WrongKind("String");

    /// <summary>The array items; valid only for <see cref="CanonKind.Array"/>.</summary>
    public IReadOnlyList<CanonValue> ArrayValue =>
        Kind == CanonKind.Array ? _array! : throw WrongKind("Array");

    /// <summary>The object entries in Unicode code point order; valid only for <see cref="CanonKind.Object"/>.</summary>
    public IReadOnlyDictionary<string, CanonValue> ObjectValue =>
        Kind == CanonKind.Object ? _object! : throw WrongKind("Object");

    /// <summary>Gets an object member by key.</summary>
    public CanonValue Get(string key) => ObjectValue[key];

    /// <summary>Reports whether an object contains the given key.</summary>
    public bool ContainsKey(string key) => Kind == CanonKind.Object && _object!.ContainsKey(key);

    /// <summary>Number of items for arrays and objects.</summary>
    public int Count => Kind switch
    {
        CanonKind.Array => _array!.Length,
        CanonKind.Object => _object!.Count,
        _ => throw WrongKind("Array or Object"),
    };

    /// <summary>Constructs a boolean value.</summary>
    public static CanonValue Bool(bool value) => new(value);

    /// <summary>Constructs a 64-bit integer value.</summary>
    public static CanonValue Int(long value) => new(value);

    /// <summary>Constructs a 64-bit integer value.</summary>
    public static CanonValue Int(int value) => new((long)value);

    /// <summary>Constructs an arbitrary precision integer value.</summary>
    public static CanonValue BigInt(BigInteger value) => new(value);

    /// <summary>Constructs an explicit IEEE-754 float value.</summary>
    public static CanonValue Float(double value) => new(value);

    /// <summary>Constructs a string value.</summary>
    public static CanonValue String(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return new CanonValue(value);
    }

    /// <summary>Constructs an array value.</summary>
    public static CanonValue Array(params CanonValue[] items)
    {
        ArgumentNullException.ThrowIfNull(items);
        foreach (var item in items)
        {
            ArgumentNullException.ThrowIfNull(item, nameof(items));
        }

        return new CanonValue((CanonValue[])items.Clone());
    }

    /// <summary>Constructs an array value.</summary>
    public static CanonValue Array(IEnumerable<CanonValue> items)
    {
        ArgumentNullException.ThrowIfNull(items);
        var list = new List<CanonValue>();
        foreach (var item in items)
        {
            if (item is null)
            {
                throw new ArgumentNullException(nameof(items));
            }

            list.Add(item);
        }

        return new CanonValue(list.ToArray());
    }

    /// <summary>Constructs an object value; duplicate keys are refused.</summary>
    public static CanonValue Object(params (string Key, CanonValue Value)[] pairs)
    {
        ArgumentNullException.ThrowIfNull(pairs);
        var map = new SortedDictionary<string, CanonValue>(CanonicalStringComparer.Instance);
        foreach (var (key, value) in pairs)
        {
            if (key is null)
            {
                throw new ArgumentNullException(nameof(pairs));
            }

            if (value is null)
            {
                throw new ArgumentNullException(nameof(pairs));
            }

            if (map.ContainsKey(key))
            {
                throw new CanonException($"duplicate key: {key}");
            }

            map.Add(key, value);
        }

        return new CanonValue(map);
    }

    /// <summary>Constructs an object value; duplicate keys are refused.</summary>
    public static CanonValue Object(IEnumerable<KeyValuePair<string, CanonValue>> pairs)
    {
        ArgumentNullException.ThrowIfNull(pairs);
        var map = new SortedDictionary<string, CanonValue>(CanonicalStringComparer.Instance);
        foreach (var pair in pairs)
        {
            if (pair.Key is null || pair.Value is null)
            {
                throw new ArgumentNullException(nameof(pairs));
            }

            if (map.ContainsKey(pair.Key))
            {
                throw new CanonException($"duplicate key: {pair.Key}");
            }

            map.Add(pair.Key, pair.Value);
        }

        return new CanonValue(map);
    }

    internal static CanonValue FromSortedObject(SortedDictionary<string, CanonValue> map) => new(map);

    private InvalidOperationException WrongKind(string expected) =>
        new($"canonical value kind is {Kind}, not {expected}");

    public bool Equals(CanonValue? other)
    {
        if (ReferenceEquals(this, other))
        {
            return true;
        }

        if (other is null || Kind != other.Kind)
        {
            return false;
        }

        switch (Kind)
        {
            case CanonKind.Null:
                return true;
            case CanonKind.Bool:
                return _bool == other._bool;
            case CanonKind.Int:
                return _long == other._long;
            case CanonKind.BigInt:
                return _big == other._big;
            case CanonKind.Float:
                return _double == other._double;
            case CanonKind.String:
                return string.Equals(_string, other._string, StringComparison.Ordinal);
            case CanonKind.Array:
                if (_array!.Length != other._array!.Length)
                {
                    return false;
                }

                for (var i = 0; i < _array.Length; i++)
                {
                    if (!_array[i].Equals(other._array[i]))
                    {
                        return false;
                    }
                }

                return true;
            case CanonKind.Object:
                if (_object!.Count != other._object!.Count)
                {
                    return false;
                }

                foreach (var pair in _object)
                {
                    if (!other._object.TryGetValue(pair.Key, out var otherValue) || !pair.Value.Equals(otherValue))
                    {
                        return false;
                    }
                }

                return true;
            default:
                return false;
        }
    }

    public override bool Equals(object? obj) => Equals(obj as CanonValue);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add((int)Kind);
        switch (Kind)
        {
            case CanonKind.Bool:
                hash.Add(_bool);
                break;
            case CanonKind.Int:
                hash.Add(_long);
                break;
            case CanonKind.BigInt:
                hash.Add(_big);
                break;
            case CanonKind.Float:
                hash.Add(_double == 0.0 ? 0.0 : _double);
                break;
            case CanonKind.String:
                hash.Add(_string, StringComparer.Ordinal);
                break;
            case CanonKind.Array:
                foreach (var item in _array!)
                {
                    hash.Add(item);
                }

                break;
            case CanonKind.Object:
                foreach (var pair in _object!)
                {
                    hash.Add(pair.Key, StringComparer.Ordinal);
                    hash.Add(pair.Value);
                }

                break;
        }

        return hash.ToHashCode();
    }
}

/// <summary>
/// Canonical JSON matching Python
/// <c>json.dumps(obj, sort_keys=True, ensure_ascii=True, allow_nan=False)</c>
/// byte for byte, plus the strict <c>loads()</c> parser from <c>sats_canon.py</c>.
/// </summary>
public static class Canon
{
    /// <summary>Maximum canonical JSON nesting depth.</summary>
    public const int MaxCanonDepth = 2000;

    /// <summary>Returns the canonical JSON encoding of <paramref name="value"/>.</summary>
    public static string Dumps(CanonValue value)
    {
        ArgumentNullException.ThrowIfNull(value);
        var output = new StringBuilder();
        Serialize(value, output, 0);
        return output.ToString();
    }

    /// <summary>Returns the UTF-8 bytes of <see cref="Dumps"/>.</summary>
    public static byte[] CanonicalBytes(CanonValue value) => Bytes.Utf8(Dumps(value));

    /// <summary>
    /// Parses one strict JSON object. Duplicate keys, lone surrogates,
    /// non-finite constants and non-object top levels are refused.
    /// </summary>
    public static CanonValue Loads(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        var parser = new Parser(text);
        var value = parser.ParseDocument();
        if (value.Kind != CanonKind.Object)
        {
            throw new CanonException("top level JSON value must be an object");
        }

        return value;
    }

    /// <summary>Reports whether text parses strictly and re-serialises identically.</summary>
    public static bool Roundtrips(string text)
    {
        try
        {
            var parsed = Loads(text);
            return string.Equals(Dumps(parsed), text, StringComparison.Ordinal);
        }
        catch (CanonException)
        {
            return false;
        }
    }

    private static void Serialize(CanonValue value, StringBuilder output, int depth)
    {
        if (depth > MaxCanonDepth)
        {
            throw new CanonException("JSON nesting too deep");
        }

        switch (value.Kind)
        {
            case CanonKind.Null:
                output.Append("null");
                break;
            case CanonKind.Bool:
                output.Append(value.BoolValue ? "true" : "false");
                break;
            case CanonKind.Int:
                output.Append(value.IntValue.ToString(CultureInfo.InvariantCulture));
                break;
            case CanonKind.BigInt:
                output.Append(value.BigIntValue.ToString(CultureInfo.InvariantCulture));
                break;
            case CanonKind.Float:
                output.Append(PythonFloatRepr(value.FloatValue));
                break;
            case CanonKind.String:
                EncodeJsonString(value.StringValue, output);
                break;
            case CanonKind.Array:
                output.Append('[');
                var items = value.ArrayValue;
                for (var i = 0; i < items.Count; i++)
                {
                    if (i > 0)
                    {
                        output.Append(", ");
                    }

                    Serialize(items[i], output, depth + 1);
                }

                output.Append(']');
                break;
            case CanonKind.Object:
                output.Append('{');
                var first = true;
                foreach (var pair in value.ObjectValue)
                {
                    if (!first)
                    {
                        output.Append(", ");
                    }

                    first = false;
                    EncodeJsonString(pair.Key, output);
                    output.Append(": ");
                    Serialize(pair.Value, output, depth + 1);
                }

                output.Append('}');
                break;
            default:
                throw new CanonException($"unsupported canonical value kind: {value.Kind}");
        }
    }

    private static void EncodeJsonString(string value, StringBuilder output)
    {
        output.Append('"');
        for (var i = 0; i < value.Length; i++)
        {
            var c = value[i];
            switch (c)
            {
                case '"':
                    output.Append("\\\"");
                    break;
                case '\\':
                    output.Append("\\\\");
                    break;
                case '\b':
                    output.Append("\\b");
                    break;
                case '\f':
                    output.Append("\\f");
                    break;
                case '\n':
                    output.Append("\\n");
                    break;
                case '\r':
                    output.Append("\\r");
                    break;
                case '\t':
                    output.Append("\\t");
                    break;
                default:
                    if (c < 0x20)
                    {
                        AppendUnicodeEscape(output, c);
                    }
                    else if (char.IsHighSurrogate(c))
                    {
                        if (i + 1 >= value.Length || !char.IsLowSurrogate(value[i + 1]))
                        {
                            throw new CanonException("invalid string encoding: lone surrogate");
                        }

                        AppendUnicodeEscape(output, c);
                        AppendUnicodeEscape(output, value[i + 1]);
                        i++;
                    }
                    else if (char.IsLowSurrogate(c))
                    {
                        throw new CanonException("invalid string encoding: lone surrogate");
                    }
                    else if (c >= 0x7f)
                    {
                        AppendUnicodeEscape(output, c);
                    }
                    else
                    {
                        output.Append(c);
                    }

                    break;
            }
        }

        output.Append('"');
    }

    private static void AppendUnicodeEscape(StringBuilder output, char c)
    {
        output.Append("\\u");
        output.Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
    }

    private static string PythonFloatRepr(double value)
    {
        if (double.IsNaN(value) || double.IsInfinity(value))
        {
            throw new CanonException("Out of range float values are not JSON compliant");
        }

        if (value == 0.0)
        {
            return BitConverter.DoubleToInt64Bits(value) < 0 ? "-0.0" : "0.0";
        }

        var negative = value < 0;
        var abs = Math.Abs(value);
        var text = abs.ToString("R", CultureInfo.InvariantCulture);
        var exponentPart = 0;
        var mantissa = text;
        var ePos = text.IndexOfAny(['E', 'e']);
        if (ePos >= 0)
        {
            mantissa = text[..ePos];
            exponentPart = int.Parse(text[(ePos + 1)..], NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture);
        }

        var dotPos = mantissa.IndexOf('.');
        string digits;
        int integerDigits;
        if (dotPos >= 0)
        {
            digits = mantissa.Remove(dotPos, 1);
            integerDigits = dotPos;
        }
        else
        {
            digits = mantissa;
            integerDigits = mantissa.Length;
        }

        var firstNonZero = 0;
        while (firstNonZero < digits.Length && digits[firstNonZero] == '0')
        {
            firstNonZero++;
        }

        if (firstNonZero >= digits.Length)
        {
            return negative ? "-0.0" : "0.0";
        }

        digits = digits[firstNonZero..];
        var exponent = integerDigits - firstNonZero - 1 + exponentPart;
        digits = digits.TrimEnd('0');

        string rendered;
        if (exponent < -4 || exponent >= 16)
        {
            var lead = digits.Length > 1 ? $"{digits[0]}.{digits[1..]}" : digits[..1];
            var sign = exponent < 0 ? "-" : "+";
            var magnitude = Math.Abs(exponent).ToString(CultureInfo.InvariantCulture).PadLeft(2, '0');
            rendered = $"{lead}e{sign}{magnitude}";
        }
        else if (exponent >= 0)
        {
            if (digits.Length <= exponent + 1)
            {
                rendered = digits + new string('0', exponent + 1 - digits.Length) + ".0";
            }
            else
            {
                rendered = $"{digits[..(exponent + 1)]}.{digits[(exponent + 1)..]}";
            }
        }
        else
        {
            rendered = "0." + new string('0', -exponent - 1) + digits;
        }

        return negative ? "-" + rendered : rendered;
    }

    private sealed class Parser
    {
        private readonly string _text;
        private int _pos;

        public Parser(string text)
        {
            _text = text;
        }

        public CanonValue ParseDocument()
        {
            SkipWhitespace();
            var value = ParseValue(0);
            SkipWhitespace();
            if (_pos != _text.Length)
            {
                throw new CanonException($"Extra data at position {_pos}");
            }

            return value;
        }

        private void SkipWhitespace()
        {
            while (_pos < _text.Length)
            {
                var c = _text[_pos];
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r')
                {
                    _pos++;
                }
                else
                {
                    return;
                }
            }
        }

        private CanonException Error(string message) => new($"{message} at position {_pos}");

        private CanonValue ParseValue(int depth)
        {
            if (depth > MaxCanonDepth)
            {
                throw new CanonException("JSON nesting too deep");
            }

            SkipWhitespace();
            if (_pos >= _text.Length)
            {
                throw Error("Expecting value");
            }

            var c = _text[_pos];
            switch (c)
            {
                case '{':
                    return ParseObject(depth);
                case '[':
                    return ParseArray(depth);
                case '"':
                    return CanonValue.String(ParseString());
                case 't':
                    ExpectLiteral("true");
                    return CanonValue.Bool(true);
                case 'f':
                    ExpectLiteral("false");
                    return CanonValue.Bool(false);
                case 'n':
                    ExpectLiteral("null");
                    return CanonValue.Null;
                case 'N' when StartsWith("NaN"):
                    throw new CanonException("invalid constant: NaN");
                case 'I' when StartsWith("Infinity"):
                    throw new CanonException("invalid constant: Infinity");
                case '-' when StartsWith("-Infinity"):
                    throw new CanonException("invalid constant: -Infinity");
                case '-' or >= '0' and <= '9':
                    return ParseNumber();
                default:
                    throw Error("Expecting value");
            }
        }

        private bool StartsWith(string literal) =>
            _pos + literal.Length <= _text.Length &&
            string.CompareOrdinal(_text, _pos, literal, 0, literal.Length) == 0;

        private void ExpectLiteral(string literal)
        {
            if (!StartsWith(literal))
            {
                throw Error("Expecting value");
            }

            _pos += literal.Length;
        }

        private CanonValue ParseObject(int depth)
        {
            _pos++;
            SkipWhitespace();
            var map = new SortedDictionary<string, CanonValue>(CanonicalStringComparer.Instance);
            if (_pos < _text.Length && _text[_pos] == '}')
            {
                _pos++;
                return CanonValue.FromSortedObject(map);
            }

            while (true)
            {
                SkipWhitespace();
                if (_pos >= _text.Length || _text[_pos] != '"')
                {
                    throw Error("Expecting property name enclosed in double quotes");
                }

                var key = ParseString();
                if (map.ContainsKey(key))
                {
                    throw new CanonException($"duplicate key: {key}");
                }

                SkipWhitespace();
                if (_pos >= _text.Length || _text[_pos] != ':')
                {
                    throw Error("Expecting ':' delimiter");
                }

                _pos++;
                var value = ParseValue(depth + 1);
                map.Add(key, value);
                SkipWhitespace();
                if (_pos >= _text.Length)
                {
                    throw Error("Expecting ',' delimiter");
                }

                var c = _text[_pos];
                if (c == ',')
                {
                    _pos++;
                    continue;
                }

                if (c == '}')
                {
                    _pos++;
                    return CanonValue.FromSortedObject(map);
                }

                throw Error("Expecting ',' delimiter");
            }
        }

        private CanonValue ParseArray(int depth)
        {
            _pos++;
            SkipWhitespace();
            var items = new List<CanonValue>();
            if (_pos < _text.Length && _text[_pos] == ']')
            {
                _pos++;
                return CanonValue.Array(items);
            }

            while (true)
            {
                items.Add(ParseValue(depth + 1));
                SkipWhitespace();
                if (_pos >= _text.Length)
                {
                    throw Error("Expecting ',' delimiter");
                }

                var c = _text[_pos];
                if (c == ',')
                {
                    _pos++;
                    continue;
                }

                if (c == ']')
                {
                    _pos++;
                    return CanonValue.Array(items);
                }

                throw Error("Expecting ',' delimiter");
            }
        }

        private string ParseString()
        {
            _pos++;
            var output = new StringBuilder();
            while (true)
            {
                if (_pos >= _text.Length)
                {
                    throw Error("Unterminated string starting at");
                }

                var c = _text[_pos];
                if (c == '"')
                {
                    _pos++;
                    return output.ToString();
                }

                if (c == '\\')
                {
                    _pos++;
                    if (_pos >= _text.Length)
                    {
                        throw Error("Invalid \\escape");
                    }

                    var esc = _text[_pos];
                    switch (esc)
                    {
                        case '"':
                            output.Append('"');
                            break;
                        case '\\':
                            output.Append('\\');
                            break;
                        case '/':
                            output.Append('/');
                            break;
                        case 'b':
                            output.Append('\b');
                            break;
                        case 'f':
                            output.Append('\f');
                            break;
                        case 'n':
                            output.Append('\n');
                            break;
                        case 'r':
                            output.Append('\r');
                            break;
                        case 't':
                            output.Append('\t');
                            break;
                        case 'u':
                            output.Append(ParseUnicodeEscape());
                            break;
                        default:
                            throw Error("Invalid \\escape");
                    }

                    _pos++;
                    continue;
                }

                if (c < 0x20)
                {
                    throw Error("Invalid control character");
                }

                if (char.IsHighSurrogate(c))
                {
                    if (_pos + 1 >= _text.Length || !char.IsLowSurrogate(_text[_pos + 1]))
                    {
                        throw new CanonException("invalid string encoding: lone surrogate");
                    }

                    output.Append(c);
                    output.Append(_text[_pos + 1]);
                    _pos += 2;
                    continue;
                }

                if (char.IsLowSurrogate(c))
                {
                    throw new CanonException("invalid string encoding: lone surrogate");
                }

                output.Append(c);
                _pos++;
            }
        }

        private string ParseUnicodeEscape()
        {
            // _pos points at 'u'.
            if (_pos + 4 >= _text.Length)
            {
                throw Error("Invalid \\uXXXX escape");
            }

            var value = ParseHex4(_pos + 1);
            if (value < 0)
            {
                throw Error("Invalid \\uXXXX escape");
            }

            _pos += 4;
            var code = value;
            if (code >= 0xd800 && code <= 0xdbff)
            {
                if (_pos + 6 >= _text.Length || _text[_pos + 1] != '\\' || _text[_pos + 2] != 'u')
                {
                    throw new CanonException("invalid string encoding: lone surrogate");
                }

                var low = ParseHex4(_pos + 3);
                if (low < 0 || low < 0xdc00 || low > 0xdfff)
                {
                    throw new CanonException("invalid string encoding: lone surrogate");
                }

                _pos += 6;
                code = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
            }
            else if (code >= 0xdc00 && code <= 0xdfff)
            {
                throw new CanonException("invalid string encoding: lone surrogate");
            }

            return char.ConvertFromUtf32(code);
        }

        private int ParseHex4(int start)
        {
            var value = 0;
            for (var i = 0; i < 4; i++)
            {
                var c = _text[start + i];
                int nibble;
                if (c >= '0' && c <= '9')
                {
                    nibble = c - '0';
                }
                else if (c >= 'a' && c <= 'f')
                {
                    nibble = c - 'a' + 10;
                }
                else if (c >= 'A' && c <= 'F')
                {
                    nibble = c - 'A' + 10;
                }
                else
                {
                    return -1;
                }

                value = (value << 4) | nibble;
            }

            return value;
        }

        private CanonValue ParseNumber()
        {
            var start = _pos;
            if (_text[_pos] == '-')
            {
                _pos++;
            }

            if (_pos >= _text.Length)
            {
                throw Error("Expecting value");
            }

            if (_text[_pos] == '0')
            {
                _pos++;
            }
            else if (_text[_pos] >= '1' && _text[_pos] <= '9')
            {
                _pos++;
                while (_pos < _text.Length && char.IsAsciiDigit(_text[_pos]))
                {
                    _pos++;
                }
            }
            else
            {
                throw Error("Expecting value");
            }

            var isFloat = false;
            if (_pos < _text.Length && _text[_pos] == '.')
            {
                isFloat = true;
                _pos++;
                var digitsStart = _pos;
                while (_pos < _text.Length && char.IsAsciiDigit(_text[_pos]))
                {
                    _pos++;
                }

                if (_pos == digitsStart)
                {
                    throw Error("Expecting value");
                }
            }

            if (_pos < _text.Length && (_text[_pos] == 'e' || _text[_pos] == 'E'))
            {
                isFloat = true;
                _pos++;
                if (_pos < _text.Length && (_text[_pos] == '+' || _text[_pos] == '-'))
                {
                    _pos++;
                }

                var expStart = _pos;
                while (_pos < _text.Length && char.IsAsciiDigit(_text[_pos]))
                {
                    _pos++;
                }

                if (_pos == expStart)
                {
                    throw Error("Expecting value");
                }
            }

            var literal = _text[start.._pos];
            if (!isFloat)
            {
                if (long.TryParse(literal, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var integerValue))
                {
                    return CanonValue.Int(integerValue);
                }

                try
                {
                    return CanonValue.BigInt(BigInteger.Parse(literal, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture));
                }
                catch (FormatException)
                {
                    throw Error("Expecting value");
                }
            }

            double floatValue;
            try
            {
                floatValue = double.Parse(literal, NumberStyles.Float, CultureInfo.InvariantCulture);
            }
            catch (FormatException)
            {
                throw Error("Expecting value");
            }
            catch (OverflowException)
            {
                throw new CanonException($"non-finite number: {literal}");
            }

            if (!double.IsFinite(floatValue))
            {
                throw new CanonException($"non-finite number: {literal}");
            }

            return CanonValue.Float(floatValue);
        }
    }
}

internal sealed class CanonicalStringComparer : IComparer<string>
{
    public static readonly CanonicalStringComparer Instance = new();

    public int Compare(string? x, string? y)
    {
        if (ReferenceEquals(x, y))
        {
            return 0;
        }

        if (x is null)
        {
            return -1;
        }

        if (y is null)
        {
            return 1;
        }

        var i = 0;
        var j = 0;
        while (i < x.Length && j < y.Length)
        {
            var cx = NextCodePoint(x, ref i);
            var cy = NextCodePoint(y, ref j);
            if (cx != cy)
            {
                return cx < cy ? -1 : 1;
            }
        }

        if (i < x.Length)
        {
            return 1;
        }

        if (j < y.Length)
        {
            return -1;
        }

        return 0;
    }

    private static int NextCodePoint(string text, ref int index)
    {
        var c = text[index++];
        if (char.IsHighSurrogate(c) && index < text.Length && char.IsLowSurrogate(text[index]))
        {
            var low = text[index++];
            return char.ConvertToUtf32(c, low);
        }

        return c;
    }
}
