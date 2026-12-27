using AlgoVoi.BubbleProduction.Core;
using Xunit;

namespace AlgoVoi.BubbleProduction.Tests.Core;

public sealed class SignBindingTests
{
    private const string Suite = "bubble-production-v1";

    private static (Ed25519PrivateKey Classical, MLDSA65PrivateKey Pqc) FixtureKeys()
    {
        var signBinding = Fixtures.Root.GetProperty("sign_binding");
        var classical = Ed25519PrivateKey.FromPrivateBytes(Fixtures.HexBytes(signBinding, "classical_seed"));
        var pqc = SignBinding.PqcKeyFromSeed(Fixtures.HexBytes(signBinding, "pqc_seed"));
        return (classical, pqc);
    }

    [Fact]
    public void FixtureKeysAndContextMatchPython()
    {
        var signBinding = Fixtures.Root.GetProperty("sign_binding");
        var (classical, pqc) = FixtureKeys();

        Assert.Equal(Fixtures.Hex(signBinding, "classical_public"), Bytes.BytesToHex(classical.PublicKey().PublicBytesRaw()));
        Assert.Equal(32, classical.PublicKey().PublicBytesRaw().Length);
        Assert.Equal(Fixtures.Hex(signBinding, "pqc_public"), Bytes.BytesToHex(pqc.PublicKey().PublicBytesRaw()));
        Assert.Equal(SignBinding.MlDsa65PublicKeyLen, pqc.PublicKey().PublicBytesRaw().Length);
        Assert.Equal(Fixtures.Hex(signBinding, "classical_seed"), Bytes.BytesToHex(classical.PrivateBytesRaw()));
        Assert.Equal(Fixtures.Hex(signBinding, "pqc_seed"), Bytes.BytesToHex(pqc.PrivateBytesRaw()));
        Assert.Equal(Fixtures.Hex(signBinding, "context"), SignBinding.ContextString(Suite, 7));

        var payload = "payload"u8.ToArray();
        var message = SignBinding.ContextMessage("bubble-suite-A", 3, payload);
        var expected = Bytes.Utf8("bubble-sig-v1|bubble-suite-A|era=3")
            .Concat(Bytes.HexToBytes(EraKdf.Sha256Hex(payload)))
            .ToArray();
        Assert.Equal(expected, message);
        var fixtureMessage = SignBinding.ContextMessage(Suite, 7, payload);
        var fixtureExpectedHex = Bytes.BytesToHex(Bytes.Utf8(Fixtures.Hex(signBinding, "context"))) + EraKdf.Sha256Hex(payload);
        Assert.Equal(fixtureExpectedHex, Bytes.BytesToHex(fixtureMessage));
    }

    [Fact]
    public void ContextValidationMatchesPython()
    {
        Assert.Equal("bubble-sig-v1|bubble-suite-A|era=3", SignBinding.ContextString("bubble-suite-A", 3));
        foreach (var bad in new[]
                 {
                     "a|era=9", "a=b", "bubble-suite-A\n", string.Empty, ".leading-dot",
                     new string('a', 65), "a b", "é",
                 })
        {
            var error = Assert.Throws<SignBindingException>(() => SignBinding.ContextString(bad, 7));
            Assert.Equal(
                "suite_id is not a valid token (allowed: [A-Za-z0-9._-], 1-64 chars; separators are not permitted inside fields)",
                error.Message);
        }

        Assert.Equal("bubble-sig-v1|a|era=7", SignBinding.ContextString("a", 7));
        Assert.Equal("bubble-sig-v1|" + new string('a', 64) + "|era=7", SignBinding.ContextString(new string('a', 64), 7));
        var negative = Assert.Throws<SignBindingException>(() => SignBinding.ContextString("bubble-suite-A", -1));
        Assert.Equal("era must be a non-negative int", negative.Message);
        Assert.Throws<SignBindingException>(() => SignBinding.ContextMessage("bad|suite", 0, "payload"u8.ToArray()));
    }

    [Fact]
    public void BundleSigningVerifiesAndRejectsFailClosed()
    {
        var (classical, pqc) = FixtureKeys();
        var payload = "hello payload"u8.ToArray();
        var bundle = SignBinding.BundleFor(classical, pqc, Suite, 7, payload);

        Assert.Equal(SignBinding.Ed25519SignatureLen, bundle.ClassicalSig!.Length);
        Assert.Equal(SignBinding.MlDsa65SignatureLen, bundle.PqcSig!.Length);
        Assert.True(bundle.Verify(classical.PublicKey(), pqc.PublicKey(), Suite, 7, payload));
        Assert.False(bundle.Verify(classical.PublicKey(), pqc.PublicKey(), Suite, 8, payload));
        Assert.False(bundle.Verify(classical.PublicKey(), pqc.PublicKey(), "bubble-suite-B", 7, payload));
        Assert.False(bundle.Verify(classical.PublicKey(), pqc.PublicKey(), Suite, 7, "different record"u8.ToArray()));

        Assert.False(new SignatureBundle(null, bundle.PqcSig).Verify(classical.PublicKey(), pqc.PublicKey(), Suite, 7, payload));
        Assert.False(new SignatureBundle(bundle.ClassicalSig, null).Verify(classical.PublicKey(), pqc.PublicKey(), Suite, 7, payload));

        var tamperedPqc = (byte[])bundle.PqcSig.Clone();
        tamperedPqc[0] ^= 0xff;
        Assert.False(new SignatureBundle(bundle.ClassicalSig, tamperedPqc).Verify(classical.PublicKey(), pqc.PublicKey(), Suite, 7, payload));

        var tamperedClassical = (byte[])bundle.ClassicalSig.Clone();
        tamperedClassical[0] ^= 0xff;
        Assert.False(new SignatureBundle(tamperedClassical, bundle.PqcSig).Verify(classical.PublicKey(), pqc.PublicKey(), Suite, 7, payload));

        // A classical-only forgery over another payload fails while PQC still gates.
        var forged = SignBinding.Sign(classical, Suite, 7, "attacker-chosen payload"u8.ToArray());
        Assert.False(new SignatureBundle(forged, bundle.PqcSig).Verify(classical.PublicKey(), pqc.PublicKey(), Suite, 7, payload));
        Assert.False(SignBinding.Verify(pqc.PublicKey(), bundle.PqcSig, Suite, 7, "attacker-chosen payload"u8.ToArray()));

        // Signatures are context-bound and scheme-bound.
        Assert.False(SignBinding.Verify(classical.PublicKey(), bundle.ClassicalSig, Suite, 8, payload));
        Assert.False(SignBinding.Verify(classical.PublicKey(), bundle.ClassicalSig, "bubble-suite-B", 7, payload));
        Assert.False(SignBinding.Verify(classical.PublicKey(), bundle.ClassicalSig, Suite, 7, "different record"u8.ToArray()));
        Assert.False(SignBinding.Verify(classical.PublicKey(), bundle.PqcSig, Suite, 7, payload));
        Assert.False(SignBinding.Verify(pqc.PublicKey(), bundle.ClassicalSig, Suite, 7, payload));
        Assert.False(SignBinding.Verify(pqc.PublicKey(), bundle.PqcSig, "bad|suite", 7, payload));

        // Same key in both roles is refused at signing and at verification.
        var duplicate = Assert.Throws<SignBindingException>(() => SignBinding.BundleFor(classical, classical, Suite, 7, payload));
        Assert.Contains("distinct", duplicate.Message);
        var message = SignBinding.ContextMessage(Suite, 7, payload);
        var sameSig = classical.Sign(message);
        Assert.False(new SignatureBundle(sameSig, sameSig).Verify(classical.PublicKey(), classical.PublicKey(), Suite, 7, payload));
        Assert.False(bundle.Verify(null, pqc.PublicKey(), Suite, 7, payload));
        Assert.False(bundle.Verify(classical.PublicKey(), null, Suite, 7, payload));
    }

    [Fact]
    public void SoftwareAndHsmHalvesMatchDirectBundle()
    {
        var (classical, pqc) = FixtureKeys();
        var payload = "era-3 checkpoint record"u8.ToArray();
        var direct = SignBinding.BundleFor(classical, pqc, "bubble-suite-A", 3, payload);

        var viaSoftware = SignBinding.BundleFromHalves(
            new SoftwareSigningHalf(classical),
            new SoftwareSigningHalf(pqc),
            "bubble-suite-A",
            3,
            payload);
        Assert.Equal(direct.ClassicalSig, viaSoftware.ClassicalSig);
        Assert.True(direct.Verify(classical.PublicKey(), pqc.PublicKey(), "bubble-suite-A", 3, payload));
        Assert.True(viaSoftware.Verify(classical.PublicKey(), pqc.PublicKey(), "bubble-suite-A", 3, payload));

        var viaHsm = SignBinding.BundleFromHalves(
            new HsmSigningHalf(new SoftwareSigningHalf(classical)),
            new HsmSigningHalf(new SoftwareSigningHalf(pqc)),
            "bubble-suite-A",
            3,
            payload);
        Assert.Equal(direct.ClassicalSig, viaHsm.ClassicalSig);
        Assert.True(viaHsm.Verify(classical.PublicKey(), pqc.PublicKey(), "bubble-suite-A", 3, payload));

        var sameKeys = Assert.Throws<SignBindingException>(() => SignBinding.BundleFromHalves(
            new SoftwareSigningHalf(classical),
            new SoftwareSigningHalf(classical),
            "bubble-suite-A",
            3,
            payload));
        Assert.Contains("distinct", sameKeys.Message);

        var error = Assert.Throws<SignBindingException>(() => HsmSigningHalf.FromOption(null));
        Assert.Equal("hsm_key must expose publicKeyBytes() and sign()", error.Message);
        Assert.Throws<SignBindingException>(() => new HsmSigningHalf(null));

        Assert.True(SignBinding.IsSigningHalf(new SoftwareSigningHalf(classical)));
        Assert.True(SignBinding.IsSigningHalf(new HsmSigningHalf(new SoftwareSigningHalf(pqc))));
        Assert.False(SignBinding.IsSigningHalf(null));
        Assert.False(SignBinding.IsSigningHalf(new byte[32]));
        Assert.False(SignBinding.IsSigningHalf(classical));
    }

    [Fact]
    public void KeyConstructorsAndLengthsMatchReference()
    {
        var (classical, pqc) = FixtureKeys();
        Assert.Equal(32, classical.PrivateBytesRaw().Length);
        Assert.Equal(32, pqc.PrivateBytesRaw().Length);
        Assert.Equal(classical.PublicKey().PublicBytesRaw(), Ed25519PublicKey.FromBytes(classical.PublicKey().PublicBytesRaw()).PublicBytesRaw());
        Assert.Equal(pqc.PublicKey().PublicBytesRaw(), MLDSA65PublicKey.FromBytes(pqc.PublicKey().PublicBytesRaw()).PublicBytesRaw());

        Assert.Equal(
            "Ed25519 public key must be 32 bytes",
            Assert.Throws<SignBindingException>(() => Ed25519PublicKey.FromBytes(new byte[31])).Message);
        Assert.Equal(
            "Ed25519 public key must be 32 bytes",
            Assert.Throws<SignBindingException>(() => Ed25519PublicKey.FromBytes(new byte[33])).Message);
        Assert.Equal(
            "Ed25519 private key must be 32 bytes",
            Assert.Throws<SignBindingException>(() => Ed25519PrivateKey.FromPrivateBytes(new byte[31])).Message);
        Assert.Equal(
            "ML-DSA-65 public key must be 1952 bytes",
            Assert.Throws<SignBindingException>(() => MLDSA65PublicKey.FromBytes(new byte[1951])).Message);
        Assert.Equal(
            "ML-DSA-65 public key must be 1952 bytes",
            Assert.Throws<SignBindingException>(() => MLDSA65PublicKey.FromBytes(new byte[1953])).Message);
        Assert.Equal(
            "ML-DSA-65 seed must be exactly 32 bytes",
            Assert.Throws<SignBindingException>(() => MLDSA65PrivateKey.FromSeed(new byte[31])).Message);
        Assert.Equal(
            "ML-DSA-65 seed must be exactly 32 bytes",
            Assert.Throws<SignBindingException>(() => SignBinding.MlDsa65FromSeed(new byte[33])).Message);
        Assert.Equal(
            "ML-DSA-65 seed must be exactly 32 bytes",
            Assert.Throws<SignBindingException>(() => SignBinding.PqcKeyFromSeed([])).Message);
    }

    [Fact]
    public void IndividualMlDsa65AndEd25519SignVerifyMatchReference()
    {
        var (_, pqc) = FixtureKeys();
        var message = SignBinding.ContextMessage(Suite, 7, "hello payload"u8.ToArray());
        var signature = pqc.Sign(message);
        Assert.Equal(SignBinding.MlDsa65SignatureLen, signature.Length);
        Assert.True(pqc.PublicKey().Verify(signature, message));

        var tampered = (byte[])signature.Clone();
        tampered[0] ^= 0x01;
        Assert.False(pqc.PublicKey().Verify(tampered, message));
        Assert.False(pqc.PublicKey().Verify(message, message));
        Assert.False(pqc.PublicKey().Verify(signature[..^1], message));

        var ed = SignBinding.NewKey();
        var edMessage = SignBinding.ContextMessage("suite", 0, "payload"u8.ToArray());
        var edSignature = ed.Sign(edMessage);
        Assert.Equal(64, edSignature.Length);
        Assert.True(ed.PublicKey().Verify(edSignature, edMessage));
        Assert.False(ed.PublicKey().Verify(edSignature[..63], edMessage));
        var edTampered = (byte[])edSignature.Clone();
        edTampered[0] ^= 0x01;
        Assert.False(ed.PublicKey().Verify(edTampered, edMessage));

        var freshPqc = SignBinding.NewPqcKey();
        var freshSignature = freshPqc.Sign(message);
        Assert.Equal(SignBinding.MlDsa65SignatureLen, freshSignature.Length);
        Assert.True(freshPqc.PublicKey().Verify(freshSignature, message));
        Assert.False(pqc.PublicKey().Verify(freshSignature, message));
    }

    [Fact]
    public void VerifiesFrozenPythonProductionCommonStatement()
    {
        var common = Fixtures.Root.GetProperty("production_common");
        var statement = common.GetProperty("statement");
        var payloadRaw = statement.GetProperty("payload").GetRawText();
        var payload = Canon.CanonicalBytes(Canon.Loads(payloadRaw));
        var classical = Ed25519PrivateKey.FromPrivateBytes(Fixtures.HexBytes(common, "classical_seed"));
        var pqc = SignBinding.PqcKeyFromSeed(Fixtures.HexBytes(common, "pqc_seed"));
        var bundle = new SignatureBundle(
            Bytes.HexToBytes(Fixtures.Hex(statement, "classical_signature")),
            Bytes.HexToBytes(Fixtures.Hex(statement, "pqc_signature")));

        Assert.True(bundle.Verify(
            classical.PublicKey(),
            pqc.PublicKey(),
            Fixtures.Hex(common, "suite_id"),
            statement.GetProperty("era").GetInt64(),
            payload));
    }
}
