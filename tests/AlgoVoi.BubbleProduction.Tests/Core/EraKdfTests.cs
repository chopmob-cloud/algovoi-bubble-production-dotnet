using AlgoVoi.BubbleProduction.Core;
using Xunit;

namespace AlgoVoi.BubbleProduction.Tests.Core;

public sealed class EraKdfTests
{
    private static readonly byte[] Secret =
        Bytes.HexToBytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");

    [Fact]
    public void MatchesPythonFixture()
    {
        var kdf = Fixtures.Root.GetProperty("era_kdf");
        var secret = Fixtures.HexBytes(kdf, "secret");
        var habitat = Fixtures.HexBytes(kdf, "habitat_digest");
        var mlkem = Fixtures.HexBytes(kdf, "mlkem_ct_digest");

        var derive = kdf.GetProperty("derive");
        var derived = EraKdf.DeriveEraKey(
            secret,
            Fixtures.Hex(derive, "suite_id"),
            derive.GetProperty("era").GetInt64(),
            habitat,
            mlkem,
            Fixtures.Hex(derive, "purpose"));
        Assert.Equal(Fixtures.Hex(derive, "out"), Bytes.BytesToHex(derived));
        Assert.Equal(EraKdf.KeyLen, derived.Length);

        var ratchet = kdf.GetProperty("ratchet_step");
        var step = EraKdf.RatchetStep(
            Fixtures.HexBytes(ratchet, "prev"),
            ratchet.GetProperty("era").GetInt64(),
            Fixtures.Hex(ratchet, "purpose"));
        Assert.Equal(Fixtures.Hex(ratchet, "out"), Bytes.BytesToHex(step));
    }

    [Fact]
    public void GoldenVectorsAndFieldBindingMatchPython()
    {
        var habitat = Bytes.HexToBytes(string.Concat(Enumerable.Repeat("deadbeef", 8)));
        var mlkem = Bytes.HexToBytes(string.Concat(Enumerable.Repeat("cafebabe", 8)));
        byte[] Derive(string suite, long era, byte[] hab, byte[] ct, string purpose) =>
            EraKdf.DeriveEraKey(Secret, suite, era, hab, ct, purpose);

        var baseline = Derive("bubble-hybrid-2026", 7, habitat, mlkem, "era-key");
        Assert.Equal("7520700bbf2130a2336dbfe78d09bfb0bd3f2f8c00cdbcd1214aa6edd7d3295c", Bytes.BytesToHex(baseline));
        Assert.Equal(baseline, Derive("bubble-hybrid-2026", 7, habitat, mlkem, "era-key"));

        Assert.NotEqual(baseline, Derive("bubble-hybrid-2027", 7, habitat, mlkem, "era-key"));
        Assert.NotEqual(baseline, Derive("bubble-hybrid-2026", 8, habitat, mlkem, "era-key"));
        Assert.NotEqual(
            baseline,
            Derive("bubble-hybrid-2026", 7, Bytes.HexToBytes(string.Concat(Enumerable.Repeat("beef", 8))), mlkem, "era-key"));
        Assert.NotEqual(
            baseline,
            Derive("bubble-hybrid-2026", 7, habitat, Bytes.HexToBytes(string.Concat(Enumerable.Repeat("beef", 8))), "era-key"));
        Assert.NotEqual(baseline, Derive("bubble-hybrid-2026", 7, habitat, mlkem, "era-key-v2"));

        var flipped = (byte[])Secret.Clone();
        flipped[0] ^= 1;
        Assert.NotEqual(baseline, EraKdf.DeriveEraKey(flipped, "bubble-hybrid-2026", 7, habitat, mlkem, "era-key"));

        var chain = EraKdf.EraKeyChain(Secret, [0, 1, 2], "bubble-hybrid-2026", habitat, mlkem, "era");
        Assert.Equal(
            [
                "699d2018520ad7f1ac7a8a909e9561392661b7034daa976e3d45743f4741644f",
                "8dd78b6d0f44a11a231231e17712bf941019f29206d053b77c66be8cfb35cc55",
                "43bd5c701270bcfc86cac803da8e30fa012f508d3e9d22af6b5195795a789407",
            ],
            new[] { 0L, 1L, 2L }.Select(era => Bytes.BytesToHex(chain[era])).ToArray());
        var defaultChain = EraKdf.EraKeyChain(Secret, [0, 1, 2], "bubble-hybrid-2026", habitat, mlkem);
        Assert.Equal(chain[0], defaultChain[0]);
        Assert.Equal(chain[1], defaultChain[1]);
        Assert.Equal(chain[2], defaultChain[2]);
    }

    [Fact]
    public void ValidationAndRatchetBehaviourMatchReference()
    {
        var habitat = new byte[32];
        Array.Fill(habitat, (byte)1);
        var mlkem = new byte[32];
        Array.Fill(mlkem, (byte)2);

        var negative = Assert.Throws<KdfException>(() =>
            EraKdf.DeriveEraKey(Secret, "suite", -1, habitat, mlkem, "p"));
        Assert.Equal("era must be non-negative, got -1", negative.Message);

        var tooLarge = Assert.Throws<KdfException>(() =>
            EraKdf.DeriveEraKey(Secret, "suite", 1_000_000, habitat, mlkem, "p"));
        Assert.Equal("era must be <= 1024, got 1000000", tooLarge.Message);

        Assert.Equal(EraKdf.KeyLen, EraKdf.DeriveEraKey(Secret, "suite", EraKdf.MaxEra, habitat, mlkem, "p").Length);

        Assert.Equal(
            "habitat_digest must be non-empty",
            Assert.Throws<KdfException>(() => EraKdf.DeriveEraKey(Secret, "suite", 1, [], mlkem, "p")).Message);
        Assert.Equal(
            "mlkem_ct_digest must be non-empty",
            Assert.Throws<KdfException>(() => EraKdf.DeriveEraKey(Secret, "suite", 1, habitat, [], "p")).Message);

        var atLimit = new string('x', EraKdf.MaxFieldLen);
        Assert.Equal(EraKdf.KeyLen, EraKdf.DeriveEraKey(Secret, "suite", 1, habitat, mlkem, atLimit).Length);
        var oversized = new string('x', EraKdf.MaxFieldLen + 1);
        var tooBig = Assert.Throws<KdfException>(() =>
            EraKdf.DeriveEraKey(Secret, "suite", 1, habitat, mlkem, oversized));
        Assert.Equal($"KDF info field too large: 65537 bytes (max {EraKdf.MaxFieldLen})", tooBig.Message);
        Assert.Equal(
            EraKdf.KeyLen,
            EraKdf.RatchetStep(Secret, 9, new string('x', EraKdf.MaxFieldLen - 2)).Length);
        Assert.Throws<KdfException>(() =>
            EraKdf.RatchetStep(Secret, 9, new string('x', EraKdf.MaxFieldLen - 1)));

        // Length-prefixed info prevents cross-field collisions.
        var key1 = EraKdf.DeriveEraKey(Secret, "a|b", 7, "c"u8.ToArray(), "d"u8.ToArray(), "p");
        var key2 = EraKdf.DeriveEraKey(Secret, "a", 7, "b|c"u8.ToArray(), "d"u8.ToArray(), "p");
        Assert.NotEqual(key1, key2);

        var forward = EraKdf.RatchetStep(EraKdf.RatchetStep(Secret, 1, "era"), 2, "era");
        var reverse = EraKdf.RatchetStep(EraKdf.RatchetStep(Secret, 2, "era"), 1, "era");
        Assert.NotEqual(forward, reverse);
        Assert.NotEqual(EraKdf.RatchetStep(Secret, 1, "era"), EraKdf.RatchetStep(Secret, 2, "era"));
        Assert.Equal(EraKdf.RatchetStep(Secret, 9, "era"), EraKdf.RatchetStep(Secret, 9));
        Assert.Throws<KdfException>(() => EraKdf.RatchetStep(Secret, -1, "era"));
        Assert.Throws<KdfException>(() => EraKdf.RatchetStep(Secret, 1025, "era"));

        var chain = EraKdf.EraKeyChain(Secret, [3, 7], "suite", habitat, mlkem, "p");
        var key3 = EraKdf.DeriveEraKey(Secret, "suite", 3, habitat, mlkem, "p");
        Assert.Equal(key3, chain[3]);
        Assert.Equal(EraKdf.RatchetStep(key3, 7, "p"), chain[7]);

        Assert.Equal(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            EraKdf.Sha256Hex([]));
    }
}
