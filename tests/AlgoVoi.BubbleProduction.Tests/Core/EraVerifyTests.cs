using AlgoVoi.BubbleProduction.Core;
using Xunit;

namespace AlgoVoi.BubbleProduction.Tests.Core;

public sealed class EraVerifyTests
{
    private static CanonValue WithMember(CanonValue obj, string name, CanonValue value)
    {
        var pairs = obj.ObjectValue.Select(pair =>
            new KeyValuePair<string, CanonValue>(pair.Key, pair.Key == name ? value : pair.Value));
        return CanonValue.Object(pairs);
    }

    [Fact]
    public void FixtureAndDemo()
    {
        var fixture = Fixtures.Root.GetProperty("era_verify");
        using var temp = new Fixtures.TempDirectory();
        var work = temp.Join("store");
        Fixtures.CopyDirAll(Fixtures.FixtureDir("era_verify_store"), work);
        var record = Fixtures.ToCanon(fixture.GetProperty("record"));
        var before = EraVerify.VerifySeal(record, work, null, 0);
        Assert.Equal("OPENED", before.Status);
        Assert.Equal(
            fixture.GetProperty("demo_habitat").GetString()!,
            Bytes.BytesToHex(EraVerify.DemoHabitat()));
        Assert.Equal(
            fixture.GetProperty("demo_vault_key").GetString()!,
            Bytes.BytesToHex(EraVerify.DemoVaultKey()));
        var wrong = EraVerify.VerifySeal(record, work, new byte[32], 0);
        Assert.Equal("REFUSED", wrong.Status);
        var era = record.Get("era").IntValue;
        var destroyed = EraVerify.ShredEra(work, era, null, 0);
        Assert.Equal(new long[] { era }, destroyed);
        var after = EraVerify.VerifySeal(record, work, null, 0);
        Assert.Equal("REFUSED", after.Status);
        Assert.Contains("destroyed", after.Reason.ToLowerInvariant());

        using var demoTemp = new Fixtures.TempDirectory();
        var demo = EraVerify.RunDemo(demoTemp.Path);
        Assert.Equal(4, demo.Checks.Count);
        foreach (var check in demo.Checks)
        {
            Assert.True(check.Ok, $"demo check failed: {check.Label}");
        }

        Assert.Equal("OPENED", demo.Before.Status);
        Assert.Equal("REFUSED", demo.After.Status);
    }

    [Fact]
    public void RecordAndKeyRefusals()
    {
        var fixture = Fixtures.Root.GetProperty("era_verify");
        var record = Fixtures.ToCanon(fixture.GetProperty("record"));
        var noFormat = CanonValue.Object(record.ObjectValue
            .Where(pair => pair.Key != "format")
            .Select(pair => new KeyValuePair<string, CanonValue>(pair.Key, pair.Value)));
        Assert.Equal(
            "unsupported seal format: <nil>",
            Assert.Throws<EraVerifyException>(() => EraVerify.ParseRecord(noFormat)).Message);
        Assert.Equal(
            "unsupported seal format: other",
            Assert.Throws<EraVerifyException>(() =>
                EraVerify.ParseRecord(WithMember(record, "format", CanonValue.String("other")))).Message);
        Assert.Equal(
            "era must be in [1, 100000]",
            Assert.Throws<EraVerifyException>(() =>
                EraVerify.ParseRecord(WithMember(record, "era", CanonValue.Int(0)))).Message);
        Assert.Equal(
            "epoch must be an integer",
            Assert.Throws<EraVerifyException>(() =>
                EraVerify.ParseRecord(WithMember(record, "epoch", CanonValue.String("7")))).Message);
        Assert.Equal(
            "habitat must be an even-length hex string",
            Assert.Throws<EraVerifyException>(() =>
                EraVerify.ParseRecord(WithMember(record, "habitat", CanonValue.String("zz")))).Message);
        Assert.Equal(
            "habitat must be an even-length hex string",
            Assert.Throws<EraVerifyException>(() =>
                EraVerify.ParseRecord(WithMember(record, "habitat", CanonValue.String(string.Empty)))).Message);
        Assert.Equal(
            "blob must be valid base64",
            Assert.Throws<EraVerifyException>(() =>
                EraVerify.ParseRecord(WithMember(record, "blob", CanonValue.String("!!!")))).Message);
        Assert.Equal(
            "blob must be a non-empty base64 string",
            Assert.Throws<EraVerifyException>(() =>
                EraVerify.ParseRecord(WithMember(record, "blob", CanonValue.String(string.Empty)))).Message);
        Assert.Equal(
            "plaintext_sha256 must be 64 hex characters",
            Assert.Throws<EraVerifyException>(() =>
                EraVerify.ParseRecord(WithMember(record, "plaintext_sha256", CanonValue.String("00")))).Message);
        Assert.Equal(
            "seal record must be a JSON object",
            Assert.Throws<EraVerifyException>(() =>
                EraVerify.ParseRecordValue(CanonValue.Array())).Message);
        var shortBlob = WithMember(record, "blob", CanonValue.String("AAAAAAAAAAAAAAAAAAAAAA=="));
        Assert.Equal(
            "blob is too short",
            Assert.Throws<EraVerifyException>(() => EraVerify.ParseRecord(shortBlob)).Message);

        var badKey = Assert.Throws<EraVerifyException>(() =>
            EraVerify.LoadVaultKey(Fixtures.FixtureDir("core_vectors.json")));
        Assert.Equal("vault key file must contain exactly 64 hex characters", badKey.Message);
        using var temp = new Fixtures.TempDirectory();
        var keyPath = temp.Join("vault.key");
        var hex = string.Concat(Enumerable.Repeat("ab", 32));
        File.WriteAllText(keyPath, hex + "\n");
        Assert.Equal(Enumerable.Repeat((byte)0xab, 32).ToArray(), EraVerify.LoadVaultKey(keyPath));
        File.WriteAllText(keyPath, "zz");
        Assert.Throws<EraVerifyException>(() => EraVerify.LoadVaultKey(keyPath));

        var vaultError = Assert.Throws<EraVerifyException>(() =>
            EraVerify.VerifySeal(record, temp.Path, new byte[31], 0));
        Assert.Equal("vault key must be exactly 32 bytes", vaultError.Message);
        var eraError = Assert.Throws<EraVerifyException>(() =>
            EraVerify.ShredEra(temp.Path, 0, null, 0));
        Assert.Contains("era must be in [1, 100000]", eraError.Message);
        var shredKeyError = Assert.Throws<EraVerifyException>(() =>
            EraVerify.ShredEra(temp.Path, 1, new byte[5], 0));
        Assert.Contains("vault key must be exactly 32 bytes", shredKeyError.Message);
    }

    [Fact]
    public void MakeDemoSealRefusalsAndCustomMessage()
    {
        using var temp = new Fixtures.TempDirectory();
        var root = temp.Path;
        Assert.NotEmpty(EraVerify.DemoMessage);
        Assert.Equal(
            "era must be in [1, 100000]",
            Assert.Throws<EraVerifyException>(() => EraVerify.MakeDemoSeal(root, -1, null, null)).Message);
        Assert.Equal(
            "message must be non-empty bytes",
            Assert.Throws<EraVerifyException>(() => EraVerify.MakeDemoSeal(root, 1, [], null)).Message);
        Assert.Equal(
            "vault key must be exactly 32 bytes",
            Assert.Throws<EraVerifyException>(() => EraVerify.MakeDemoSeal(root, 1, Bytes.Utf8("x"), new byte[31])).Message);
        var record = EraVerify.MakeDemoSeal(root, 0, Bytes.Utf8("custom"), null);
        var parsed = EraVerify.ParseRecord(record);
        Assert.Equal(7, parsed.Era);
        Assert.Equal(7, parsed.Epoch);
        Assert.Equal("bubble-era-seal-v1", record.Get("format").StringValue);
        var dumped = Canon.Dumps(record);
        Assert.Contains("\"era\": 7", dumped);
        var verified = EraVerify.VerifySeal(record, root, null, 0);
        Assert.Equal("OPENED", verified.Status);
        var wrongDigest = WithMember(
            record,
            "plaintext_sha256",
            CanonValue.String(new string('0', 64)));
        var mismatch = EraVerify.VerifySeal(wrongDigest, root, null, 0);
        Assert.Equal("REFUSED", mismatch.Status);
        Assert.Equal("plaintext digest mismatch", mismatch.Reason);
    }
}
