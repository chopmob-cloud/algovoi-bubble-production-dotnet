using AlgoVoi.BubbleProduction.Core;
using AlgoVoi.BubbleProduction.Tests.Core;

namespace AlgoVoi.BubbleProduction.Tests.Production;

internal static class ProductionFixtures
{
    public static CanonValue Section(string name) =>
        Fixtures.ToCanon(Fixtures.Root.GetProperty(name));

    public static CanonValue Clone(CanonValue value) =>
        Canon.Loads(Canon.Dumps(value));

    public static CanonValue Field(CanonValue value, string key) =>
        value.ObjectValue[key];

    public static string Str(CanonValue value, string key) =>
        value.ObjectValue[key].StringValue;

    public static bool Bool(CanonValue value, string key) =>
        value.ObjectValue[key].BoolValue;

    public static string[] Strings(CanonValue value) =>
        value.ArrayValue.Select(item => item.StringValue).ToArray();

    public static CanonValue Obj(params (string Key, CanonValue Value)[] pairs) =>
        CanonValue.Object(pairs);

    public static CanonValue StrValue(string value) => CanonValue.String(value);

    public static CanonValue Int(long value) => CanonValue.Int(value);

    public static CanonValue BoolValue(bool value) => CanonValue.Bool(value);

    public static CanonValue Arr(params CanonValue[] items) => CanonValue.Array(items);

    public static CanonValue ObjWith(CanonValue obj, string key, CanonValue value)
    {
        var fields = obj.ObjectValue.ToDictionary(
            pair => pair.Key,
            pair => pair.Value,
            StringComparer.Ordinal);
        fields[key] = value;
        return CanonValue.Object(fields.Select(pair =>
            new KeyValuePair<string, CanonValue>(pair.Key, pair.Value)));
    }

    public static CanonValue ObjWithout(CanonValue obj, string key)
    {
        var fields = obj.ObjectValue
            .Where(pair => pair.Key != key)
            .Select(pair => new KeyValuePair<string, CanonValue>(pair.Key, pair.Value));
        return CanonValue.Object(fields);
    }

    public static CanonValue WithNested(
        CanonValue obj,
        string key,
        Func<CanonValue, CanonValue> mutate) =>
        ObjWith(obj, key, mutate(Field(obj, key)));

    public static CanonValue ArraySet(CanonValue array, int index, CanonValue value)
    {
        var items = array.ArrayValue.Select(item => item).ToList();
        items[index] = value;
        return CanonValue.Array(items);
    }

    public static CanonValue ArrayAppend(CanonValue array, CanonValue value)
    {
        var items = array.ArrayValue.Select(item => item).ToList();
        items.Add(value);
        return CanonValue.Array(items);
    }

    public static CanonValue WithFirstEnvelope(
        CanonValue topology,
        Func<CanonValue, CanonValue> mutate)
    {
        var shares = Field(topology, "shares");
        var first = ArraySet(shares, 0, WithNested(shares.ArrayValue[0], "envelope", mutate));
        return ObjWith(topology, "shares", first);
    }

    public static bool Contains(IReadOnlyList<string> list, string needle) =>
        list.Any(item => item == needle);
}
