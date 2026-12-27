using System.Text.Json;
using AlgoVoi.BubbleProduction.Core;

namespace AlgoVoi.BubbleProduction.Tests.Core;

internal static class Fixtures
{
    private static readonly Lazy<JsonElement> RootValue = new(Load);

    public static JsonElement Root => RootValue.Value;

    public static string Hex(JsonElement parent, string name) => parent.GetProperty(name).GetString()!;

    public static byte[] HexBytes(JsonElement parent, string name) => Bytes.HexToBytes(Hex(parent, name));

    public static byte[][] HexBytesList(JsonElement element) =>
        element.EnumerateArray().Select(item => Bytes.HexToBytes(item.GetString()!)).ToArray();

    public static string FixtureDir(params string[] parts) =>
        Path.Combine([AppContext.BaseDirectory, "test", "fixtures", .. parts]);

    public static CanonValue ToCanon(JsonElement element)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Null:
                return CanonValue.Null;
            case JsonValueKind.True:
                return CanonValue.Bool(true);
            case JsonValueKind.False:
                return CanonValue.Bool(false);
            case JsonValueKind.String:
                return CanonValue.String(element.GetString()!);
            case JsonValueKind.Number:
                if (element.TryGetInt64(out var integer))
                {
                    return CanonValue.Int(integer);
                }

                return CanonValue.Float(element.GetDouble());
            case JsonValueKind.Array:
                return CanonValue.Array(element.EnumerateArray().Select(ToCanon));
            case JsonValueKind.Object:
                return CanonValue.Object(element.EnumerateObject()
                    .Select(property => new KeyValuePair<string, CanonValue>(property.Name, ToCanon(property.Value))));
            default:
                throw new InvalidOperationException($"unsupported JSON kind {element.ValueKind}");
        }
    }

    public static void CopyDirAll(string source, string destination)
    {
        Directory.CreateDirectory(destination);
        foreach (var entry in Directory.EnumerateFileSystemEntries(source))
        {
            var target = Path.Combine(destination, Path.GetFileName(entry));
            if (Directory.Exists(entry))
            {
                CopyDirAll(entry, target);
            }
            else
            {
                File.Copy(entry, target, overwrite: true);
            }
        }
    }

    private static JsonElement Load()
    {
        var path = Path.Combine(AppContext.BaseDirectory, "test", "fixtures", "core_vectors.json");
        using var stream = File.OpenRead(path);
        using var document = JsonDocument.Parse(stream);
        return document.RootElement.Clone();
    }

    public sealed class TempDirectory : IDisposable
    {
        public TempDirectory()
        {
            Path = System.IO.Path.Combine(
                System.IO.Path.GetTempPath(),
                $"algovoi-bp-dotnet-{Environment.ProcessId}-{Guid.NewGuid():N}");
            Directory.CreateDirectory(Path);
        }

        public string Path { get; }

        public string Join(string name) => System.IO.Path.Combine(Path, name);

        public void Dispose()
        {
            try
            {
                if (Directory.Exists(Path))
                {
                    Directory.Delete(Path, recursive: true);
                }
            }
            catch (Exception)
            {
                // Best-effort cleanup.
            }
        }
    }
}
