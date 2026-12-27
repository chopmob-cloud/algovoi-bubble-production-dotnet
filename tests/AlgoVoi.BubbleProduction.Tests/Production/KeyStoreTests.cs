using System.Text;
using AlgoVoi.BubbleProduction.Core;
using AlgoVoi.BubbleProduction.Production;
using AlgoVoi.BubbleProduction.Tests.Core;
using Xunit;
using static AlgoVoi.BubbleProduction.Tests.Production.ProductionFixtures;

namespace AlgoVoi.BubbleProduction.Tests.Production;

public sealed class KeyStoreTests
{
    private const UnixFileMode OwnerOnly = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private const UnixFileMode GroupAndOther =
        UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute |
        UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;

    private static void WritePrivate(string path, string text)
    {
        var parent = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(parent))
        {
            Directory.CreateDirectory(parent);
        }

        File.WriteAllText(path, text, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, OwnerOnly);
        }
    }

    private static string KeyJson(string classical, string pqc) => Canon.Dumps(
        CanonValue.Object(
            ("classical_seed", CanonValue.String(classical)),
            ("pqc_seed", CanonValue.String(pqc)),
            ("schema", CanonValue.String(KeyStore.Schema))));

    [Fact]
    public void FixtureRoundtrip()
    {
        using var temp = new Fixtures.TempDirectory();
        var k = Section("key_store");
        var fixturePath = Fixtures.FixtureDir(Str(k, "file"));
        var pythonCopy = temp.Join("from-python-key.json");
        File.WriteAllBytes(pythonCopy, File.ReadAllBytes(fixturePath));
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(pythonCopy, OwnerOnly);
        }

        var loaded = KeyStore.LoadHybridKeypair(pythonCopy);
        Assert.Equal(
            Canon.Dumps(Field(k, "public")),
            Canon.Dumps(loaded.Public.ToCanon()));
        Assert.Equal(
            Str(k, "classical_seed"),
            Bytes.BytesToHex(loaded.ClassicalKey.PrivateBytesRaw()));
        Assert.Equal(
            Str(k, "pqc_seed"),
            Bytes.BytesToHex(loaded.PqcKey.PrivateBytesRaw()));
        Assert.Equal(KeyStore.KeyReprConstant, KeyStore.KeyRepr(loaded));
        Assert.Equal("<hybrid key pair: private material hidden>", KeyStore.KeyRepr(loaded));

        var fresh = temp.Join("fresh-key.json");
        KeyStore.SaveHybridKeypair(loaded, fresh);
        var saved = File.ReadAllText(fresh).Replace("\r\n", "\n", StringComparison.Ordinal);
        var expected = Str(k, "bytes").Replace("\r\n", "\n", StringComparison.Ordinal);
        Assert.Equal(expected, saved);
        if (!OperatingSystem.IsWindows())
        {
            var mode = File.GetUnixFileMode(fresh);
            Assert.True((mode & (OwnerOnly | GroupAndOther)) == OwnerOnly, $"unexpected mode {mode}");
            Assert.True((mode & GroupAndOther) == 0, $"mode not owner-only: {mode}");
        }

        var overwrite = Assert.Throws<KeyStoreException>(() =>
            KeyStore.SaveHybridKeypair(loaded, fresh));
        Assert.Contains("refusing to overwrite existing key file", overwrite.Message);

        var inside = Path.Combine(
            KeyStore.ProjectRoot,
            "test",
            $"should-not-write-{Environment.ProcessId}.json");
        var insideError = Assert.Throws<KeyStoreException>(() =>
            KeyStore.SaveHybridKeypair(loaded, inside));
        Assert.Contains("outside the project tree", insideError.Message);
        Assert.False(File.Exists(inside));
        var insideLoad = Assert.Throws<KeyStoreException>(() =>
            KeyStore.LoadHybridKeypair(inside));
        Assert.Contains("outside the project tree", insideLoad.Message);
        Assert.True(KeyStore.IsInsideProject(Path.Combine(KeyStore.ProjectRoot, "README.md")));
    }

    [Fact]
    public void RoundTripGeneratedKey()
    {
        using var temp = new Fixtures.TempDirectory();
        var keypair = HybridKeyPair.Generate();
        var path = temp.Join("witness.key");
        KeyStore.SaveHybridKeypair(keypair, path);
        var loaded = KeyStore.LoadHybridKeypair(path);
        Assert.Equal(
            Canon.Dumps(keypair.Public.ToCanon()),
            Canon.Dumps(loaded.Public.ToCanon()));
        Assert.Contains("hidden", KeyStore.KeyRepr(keypair));
    }

    [Fact]
    public void RefusesMalformedKeyFiles()
    {
        using var temp = new Fixtures.TempDirectory();
        var classical = new string('0', 64);
        var pqc = new string('1', 64);
        var cases = new (string Name, string Content, string Needle)[]
        {
            ("bad-json", "{not json", "unreadable or malformed"),
            ("top-level-array", "[]", "unexpected fields"),
            (
                "wrong-schema",
                Canon.Dumps(CanonValue.Object(
                    ("classical_seed", CanonValue.String(classical)),
                    ("pqc_seed", CanonValue.String(pqc)),
                    ("schema", CanonValue.String("wrong")))),
                "schema is not supported"),
            (
                "missing-field",
                Canon.Dumps(CanonValue.Object(
                    ("classical_seed", CanonValue.String(classical)),
                    ("pqc_seed", CanonValue.String(pqc)))),
                "unexpected fields"),
            (
                "extra-field",
                Canon.Dumps(CanonValue.Object(
                    ("classical_seed", CanonValue.String(classical)),
                    ("pqc_seed", CanonValue.String(pqc)),
                    ("schema", CanonValue.String(KeyStore.Schema)),
                    ("extra", CanonValue.String("x")))),
                "unexpected fields"),
            ("bad-hex", KeyJson("zz", pqc), "must be hex"),
            ("short-seed", KeyJson(new string('0', 32), pqc), "32 bytes each"),
            ("too-large", KeyJson(classical, pqc) + new string(' ', 70000), "too large"),
        };

        foreach (var (name, content, needle) in cases)
        {
            var path = temp.Join($"{name}.json");
            WritePrivate(path, content);
            var error = Assert.Throws<KeyStoreException>(() =>
                KeyStore.LoadHybridKeypair(path));
            Assert.Contains(needle, error.Message);
        }

        var missing = temp.Join("does-not-exist.json");
        var missingError = Assert.Throws<KeyStoreException>(() =>
            KeyStore.LoadHybridKeypair(missing));
        Assert.Contains("missing or unsafe", missingError.Message);
        var directoryError = Assert.Throws<KeyStoreException>(() =>
            KeyStore.LoadHybridKeypair(temp.Path));
        Assert.Contains("regular single-link", directoryError.Message);
    }

    [Fact]
    public void RefusesProjectRootPrefixedDoubleDotName()
    {
        var keypair = HybridKeyPair.Generate();
        var target = Path.Combine(
            KeyStore.ProjectRoot,
            $"..test-key-{Environment.ProcessId}.json");
        if (File.Exists(target))
        {
            File.Delete(target);
        }

        var error = Assert.Throws<KeyStoreException>(() =>
            KeyStore.SaveHybridKeypair(keypair, target));
        Assert.Contains("outside the project tree", error.Message);
        Assert.False(File.Exists(target));
    }

    [Fact]
    public void RealResolveKeepsMissingTail()
    {
        using var temp = new Fixtures.TempDirectory();
        var resolved = KeyStore.RealResolve(
            Path.Combine(temp.Path, "missing", "child.json"));
        var expected = Path.Combine(
            KeyStore.RealResolve(temp.Path),
            "missing",
            "child.json");
        Assert.Equal(expected, resolved);
    }

    [Fact]
    public void RefusesLoosePermissions()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        using var temp = new Fixtures.TempDirectory();
        var keypair = HybridKeyPair.Generate();
        var loose = temp.Join("loose-key.json");
        KeyStore.SaveHybridKeypair(keypair, loose);
        File.SetUnixFileMode(
            loose,
            UnixFileMode.UserRead | UnixFileMode.UserWrite |
            UnixFileMode.GroupRead | UnixFileMode.OtherRead);
        var error = Assert.Throws<KeyStoreException>(() =>
            KeyStore.LoadHybridKeypair(loose));
        Assert.Contains("owner-only", error.Message);
    }

    [Fact]
    public void RefusesFileAndDirectorySymlinks()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        using var temp = new Fixtures.TempDirectory();
        var keypair = HybridKeyPair.Generate();
        var valid = temp.Join("valid-key.json");
        KeyStore.SaveHybridKeypair(keypair, valid);
        var link = temp.Join("link-key.json");
        File.CreateSymbolicLink(link, valid);
        var linkError = Assert.Throws<KeyStoreException>(() =>
            KeyStore.LoadHybridKeypair(link));
        Assert.Contains("outside the project tree", linkError.Message);

        var linkDir = temp.Join("project-link");
        var targetDir = Path.Combine(KeyStore.ProjectRoot, "test");
        Directory.CreateSymbolicLink(linkDir, targetDir);
        var writtenInside = Path.Combine(
            targetDir,
            $"rt-written-key-{Environment.ProcessId}.json");
        if (File.Exists(writtenInside))
        {
            File.Delete(writtenInside);
        }

        var escaped = Path.Combine(linkDir, Path.GetFileName(writtenInside));
        var escapedError = Assert.Throws<KeyStoreException>(() =>
            KeyStore.SaveHybridKeypair(keypair, escaped));
        Assert.Contains("outside the project tree", escapedError.Message);
        Assert.False(File.Exists(writtenInside));
    }

    [Fact]
    public void SymlinkedProjectRootIsStillInside()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        using var temp = new Fixtures.TempDirectory();
        var realRoot = temp.Join("real-project");
        Directory.CreateDirectory(Path.Combine(realRoot, "keys"));
        var link = temp.Join("linked-project");
        Directory.CreateSymbolicLink(link, realRoot);
        var oldRoot = KeyStore.ProjectRoot;
        try
        {
            KeyStore.SetProjectRoot(link);
            var inside = Path.Combine(realRoot, "keys", "secret.json");
            WritePrivate(inside, KeyJson(new string('0', 64), new string('1', 64)));
            Assert.True(KeyStore.IsInsideProject(inside));
            var loadError = Assert.Throws<KeyStoreException>(() =>
                KeyStore.LoadHybridKeypair(inside));
            Assert.Contains("outside the project tree", loadError.Message);
            var keypair = HybridKeyPair.Generate();
            var saveTarget = Path.Combine(realRoot, "keys", "save.json");
            var saveError = Assert.Throws<KeyStoreException>(() =>
                KeyStore.SaveHybridKeypair(keypair, saveTarget));
            Assert.Contains("outside the project tree", saveError.Message);
            Assert.False(File.Exists(saveTarget));
            Assert.False(KeyStore.IsInsideProject(temp.Join("outside.json")));
        }
        finally
        {
            KeyStore.SetProjectRoot(oldRoot);
        }
    }

    [Fact]
    public void RefusesWhenProjectRootIsCwd()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        var originalCwd = Directory.GetCurrentDirectory();
        var originalRoot = KeyStore.ProjectRoot;
        try
        {
            Directory.SetCurrentDirectory("/");
            using var temp = new Fixtures.TempDirectory();
            var target = temp.Join("root-cwd.json");
            var keypair = HybridKeyPair.Generate();
            var error = Assert.Throws<KeyStoreException>(() =>
                KeyStore.SaveHybridKeypair(keypair, target));
            Assert.Contains("outside the project tree", error.Message);
            Assert.False(File.Exists(target));
        }
        finally
        {
            Directory.SetCurrentDirectory(originalCwd);
            KeyStore.SetProjectRoot(originalRoot);
        }
    }
}
