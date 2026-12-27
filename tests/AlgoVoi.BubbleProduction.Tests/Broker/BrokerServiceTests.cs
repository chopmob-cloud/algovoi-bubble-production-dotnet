using System.Globalization;
using System.Net.Sockets;
using AlgoVoi.BubbleProduction.Broker;
using AlgoVoi.BubbleProduction.Core;
using AlgoVoi.BubbleProduction.Production;
using AlgoVoi.BubbleProduction.Tests.Core;
using Xunit;

namespace AlgoVoi.BubbleProduction.Tests.Broker;

public sealed class BrokerServiceTests
{
    private const long Now = BrokerFixtures.Now;
    private const string Caller = "app-a";
    private const string Key = "key-1";
    private static readonly string SignAlgorithm = BrokerService.SignAlgorithm;

    private static string Nonce(int value) =>
        string.Concat(Enumerable.Repeat(value.ToString("x2", CultureInfo.InvariantCulture), 32));

    private static string StrOf(CanonValue obj, string key) => obj.ObjectValue[key].StringValue;

    private static CanonValue PayloadObject(
        string callerId,
        string operation,
        string keyId,
        string algorithm,
        string nonce,
        CanonValue createdAt,
        CanonValue body,
        string bodyDigest) =>
        CanonValue.Object(
            ("protocol", CanonValue.String(BrokerService.ProtocolId)),
            ("caller_id", CanonValue.String(callerId)),
            ("operation", CanonValue.String(operation)),
            ("key_id", CanonValue.String(keyId)),
            ("algorithm", CanonValue.String(algorithm)),
            ("nonce", CanonValue.String(nonce)),
            ("created_at", createdAt),
            ("body", body),
            ("body_digest", CanonValue.String(bodyDigest)));

    private static CanonValue SignRequest(HybridKeyPair caller, CanonValue payload) =>
        ProductionCommon.SignPayload(caller, payload, 0);

    private static string BodyDigest(CanonValue body) =>
        EraKdf.Sha256Hex(Canon.CanonicalBytes(body));

    private static CanonValue RequestWithTimestamp(
        HybridKeyPair caller,
        string callerId,
        string operation,
        string keyId,
        string nonce,
        CanonValue createdAt,
        CanonValue body,
        string? algorithm = null)
    {
        var payload = PayloadObject(
            callerId,
            operation,
            keyId,
            algorithm ?? SignAlgorithm,
            nonce,
            createdAt,
            body,
            BodyDigest(body));
        return SignRequest(caller, payload);
    }

    private static CanonValue Request(
        HybridKeyPair caller,
        string callerId,
        string operation,
        string keyId,
        string nonce,
        long createdAt,
        CanonValue body) =>
        RequestWithTimestamp(caller, callerId, operation, keyId, nonce, CanonValue.Int(createdAt), body);

    private static CanonValue ResponsePayload(CanonValue statement, HybridKeyPair broker)
    {
        Assert.True(
            ProductionCommon.VerifySignedStatement(statement, broker.Public, 0),
            "broker response signature must verify");
        return statement.ObjectValue["payload"];
    }

    private static CanonValue ResponseResult(CanonValue payload) => payload.ObjectValue["result"];

    private static string RequestDigestOf(CanonValue request) =>
        ProductionCommon.PayloadDigest(request.ObjectValue["payload"]);

    private static List<CallerPolicy> DefaultCallers(HybridKeyPair caller) =>
    [
        new CallerPolicy(
            Caller,
            caller.Public,
            ["health", "public_key", "sign", "ceremony"],
            [SignAlgorithm],
            [Key]),
    ];

    private static Dictionary<string, SignerProvider> DefaultSigners(HybridKeyPair signer) =>
        new(StringComparer.Ordinal)
        {
            [Key] = new SoftwareSigner(Key, signer),
        };

    private static BrokerEngine BuildEngine(
        string statePath,
        MemoryAuditSink audit,
        IEnumerable<CallerPolicy> callers,
        IDictionary<string, SignerProvider> signers,
        long? rateLimit = null,
        IBrokerCeremonyHandler? ceremonyHandler = null)
    {
        var broker = BrokerFixtures.DeterministicKeyPair(1, 2);
        return new BrokerEngine(broker, callers, new BrokerEngineOptions
        {
            Audit = audit,
            StatePath = statePath,
            Signers = signers,
            CeremonyHandler = ceremonyHandler,
            RateLimit = rateLimit,
            Clock = () => Now,
        });
    }

    private sealed class Fixture : IDisposable
    {
        public Fixture(long? rateLimit = null, IBrokerCeremonyHandler? ceremonyHandler = null)
        {
            Broker = BrokerFixtures.DeterministicKeyPair(1, 2);
            CallerPair = BrokerFixtures.DeterministicKeyPair(3, 4);
            Signer = BrokerFixtures.DeterministicKeyPair(5, 6);
            Engine = BuildEngine(
                Path.Combine(Temp.Path, "state.json"),
                Audit,
                DefaultCallers(CallerPair),
                DefaultSigners(Signer),
                rateLimit,
                ceremonyHandler);
        }

        public Fixtures.TempDirectory Temp { get; } = new();

        public HybridKeyPair Broker { get; }

        public HybridKeyPair CallerPair { get; }

        public HybridKeyPair Signer { get; }

        public MemoryAuditSink Audit { get; } = new();

        public BrokerEngine Engine { get; }

        public void Dispose() => Temp.Dispose();
    }

    private static void ExpectRefusal(Fixture fixture, CanonValue statement, string reason)
    {
        var payload = ResponsePayload(statement, fixture.Broker);
        Assert.False(payload.ObjectValue["ok"].BoolValue);
        Assert.Equal(reason, payload.ObjectValue["error"].StringValue);
        Assert.Equal(BrokerService.ProtocolId, StrOf(payload, "protocol"));
        Assert.Equal(BrokerService.Version, StrOf(payload, "broker_version"));
        var result = payload.ObjectValue["result"];
        Assert.Equal(CanonKind.Object, result.Kind);
        Assert.Empty(result.ObjectValue);
        var audit = fixture.Audit.Entries;
        var last = audit[^1];
        Assert.Equal("policy_refusal", last.RecordType);
        Assert.Equal("refused", last.Outcome);
    }

    private static string RequireMessage(Action action)
    {
        var error = Assert.Throws<BrokerException>(action);
        return error.Message;
    }

    private sealed class TestSigner : SignerProvider
    {
        private readonly SoftwareSigner _inner;
        private readonly string _algorithm;
        private readonly string? _keyIdOverride;

        public TestSigner(string keyId, HybridKeyPair keypair, string algorithm, string? overrideKeyId = null)
        {
            _inner = new SoftwareSigner(keyId, keypair);
            _algorithm = algorithm;
            _keyIdOverride = overrideKeyId;
        }

        public bool Healthy { get; set; } = true;

        public bool FailSign { get; set; }

        public bool BadStatement { get; set; }

        public override string AlgorithmId => _algorithm;

        public override string KeyId => _keyIdOverride ?? _inner.KeyId;

        public override KeyRef KeyRef => _inner.KeyRef;

        public override HybridPublicKey Public => _inner.Public;

        public override bool Health() => Healthy;

        public override CanonValue Sign(byte[]? message)
        {
            if (FailSign)
            {
                throw new SignerAdapterException("signer failed");
            }

            if (BadStatement)
            {
                return _inner.Sign(Bytes.Utf8("different-message"));
            }

            return _inner.Sign(message);
        }
    }

    private sealed class CeremonyHandler : IBrokerCeremonyHandler
    {
        private readonly Func<string, CanonValue, CanonValue> _handler;

        public CeremonyHandler(Func<string, CanonValue, CanonValue> handler)
        {
            _handler = handler;
        }

        public CanonValue Handle(string callerId, CanonValue body) => _handler(callerId, body);
    }

    [Fact]
    public void TokenAndHexHelpers()
    {
        Assert.True(BrokerService.IsValidToken("key-1"));
        Assert.True(BrokerService.IsValidToken("app_a.b:c-1"));
        Assert.False(BrokerService.IsValidToken(""));
        Assert.False(BrokerService.IsValidToken("-key"));
        Assert.False(BrokerService.IsValidToken(new string('a', 65)));
        Assert.True(BrokerService.IsHex64(Nonce(0xab)));
        Assert.False(BrokerService.IsHex64(string.Concat(Enumerable.Repeat("AB", 32))));
        Assert.False(BrokerService.IsHex64("abc"));
        Assert.Null(BrokerService.ParseAllowedUids(CanonValue.Null));
        var allowed = BrokerService.ParseAllowedUids(
            BrokerService.ParseJsonValue("{\"1001\":true,\"1002\":false}"));
        Assert.NotNull(allowed);
        Assert.Equal(new long[] { 1001 }, allowed!.ToArray());
        var list = BrokerService.ParseAllowedUids(BrokerService.ParseJsonValue("[7, 8]"));
        Assert.NotNull(list);
        Assert.Equal(new long[] { 7, 8 }, list!.OrderBy(item => item).ToArray());
        var error = Assert.Throws<BrokerException>(
            () => BrokerService.ParseAllowedUids(CanonValue.String("1000")));
        Assert.Equal(BrokerErrorKind.Policy, error.Kind);
    }

    [Fact]
    public void PeerCredentialUidIsUnsigned()
    {
        var raw = new byte[12];
        BitConverter.GetBytes(0x80000000u).CopyTo(raw, 4);
        Assert.Equal(2147483648L, BrokerPlatform.DecodePeerUid(raw));
        BitConverter.GetBytes(uint.MaxValue).CopyTo(raw, 4);
        Assert.Equal(4294967295L, BrokerPlatform.DecodePeerUid(raw));
        BitConverter.GetBytes(1000u).CopyTo(raw, 4);
        Assert.Equal(1000L, BrokerPlatform.DecodePeerUid(raw));
    }

    [Fact]
    public void CallerPolicyValidationMessages()
    {
        var caller = BrokerFixtures.DeterministicKeyPair(3, 4);
        var publicKey = caller.Public;
        string[] okOps = ["health"];
        string[] okAlgs = [SignAlgorithm];

        string Err(Func<CallerPolicy> action) => Assert.Throws<BrokerException>(action).Message;

        Assert.Equal(
            "caller_id must be a bounded token",
            Err(() => new CallerPolicy("bad caller", publicKey, okOps, okAlgs, [])));
        Assert.Equal(
            "operations must be a non-empty tuple",
            Err(() => new CallerPolicy(Caller, publicKey, [], okAlgs, [])));
        Assert.Equal(
            "operations must be a bounded token",
            Err(() => new CallerPolicy(Caller, publicKey, ["bad op"], okAlgs, [])));
        Assert.Equal(
            "operations must be unique",
            Err(() => new CallerPolicy(Caller, publicKey, ["health", "health"], okAlgs, [])));
        Assert.Equal(
            "unsupported caller operation: rotate",
            Err(() => new CallerPolicy(Caller, publicKey, ["rotate"], okAlgs, [])));
        Assert.Equal(
            "algorithms must be a non-empty tuple",
            Err(() => new CallerPolicy(Caller, publicKey, okOps, [], [])));
        Assert.Equal(
            "algorithms must be unique",
            Err(() => new CallerPolicy(Caller, publicKey, okOps, [SignAlgorithm, SignAlgorithm], [])));
        Assert.Equal(
            "key_ids must be a bounded token",
            Err(() => new CallerPolicy(Caller, publicKey, okOps, okAlgs, ["bad key"])));
        Assert.Equal(
            "key_ids must be unique",
            Err(() => new CallerPolicy(Caller, publicKey, okOps, okAlgs, [Key, Key])));
        var policy = new CallerPolicy(Caller, publicKey, okOps, okAlgs, []);
        Assert.Empty(policy.KeyIds);
    }

    [Fact]
    public void EngineConstructionValidation()
    {
        using var temp = new Fixtures.TempDirectory();
        var broker = BrokerFixtures.DeterministicKeyPair(1, 2);
        var caller = BrokerFixtures.DeterministicKeyPair(3, 4);
        var callers = DefaultCallers(caller);
        var audit = new MemoryAuditSink();
        var statePath = Path.Combine(temp.Path, "state.json");

        string PolicyError(BrokerEngineOptions options) =>
            Assert.Throws<BrokerException>(() => new BrokerEngine(broker, callers, options)).Message;

        Assert.Equal(
            "audit must be an AuditLog",
            PolicyError(new BrokerEngineOptions { StatePath = statePath }));

        BrokerEngineOptions Base() => new()
        {
            Audit = audit,
            StatePath = statePath,
        };

        var options = Base();
        options.RateLimit = 0;
        Assert.Equal("rate_limit must be a positive int", PolicyError(options));
        options = Base();
        options.RateWindow = -1;
        Assert.Equal("rate_window must be a positive int", PolicyError(options));
        options = Base();
        options.MaxClockSkew = 0;
        Assert.Equal("max_clock_skew must be a positive int", PolicyError(options));
        options = Base();
        options.NonceTtl = 0;
        Assert.Equal("nonce_ttl must be a positive int", PolicyError(options));
        options = Base();
        options.StatePath = string.Empty;
        Assert.Equal("state_path is required", PolicyError(options));
        options = Base();
        options.Signers = new Dictionary<string, SignerProvider>(StringComparer.Ordinal)
        {
            ["bad key"] = new SoftwareSigner(Key, BrokerFixtures.DeterministicKeyPair(5, 6)),
        };
        Assert.Equal("signer key_id is invalid", PolicyError(options));

        // Duplicate caller ids.
        var duplicate = new List<CallerPolicy>(callers) { callers[0] };
        var duplicateError = Assert.Throws<BrokerException>(
            () => new BrokerEngine(broker, duplicate, new BrokerEngineOptions
            {
                Audit = audit,
                StatePath = statePath,
            }));
        Assert.Equal("duplicate caller_id", duplicateError.Message);

        // Signer bound to a different key id.
        var wrongKeyId = new Dictionary<string, SignerProvider>(StringComparer.Ordinal)
        {
            [Key] = new SoftwareSigner("key-2", BrokerFixtures.DeterministicKeyPair(5, 6)),
        };
        var wrongKeyError = Assert.Throws<BrokerException>(
            () => new BrokerEngine(broker, callers, new BrokerEngineOptions
            {
                Audit = audit,
                StatePath = statePath,
                Signers = wrongKeyId,
            }));
        Assert.Equal("signer key reference key_id does not match", wrongKeyError.Message);

        // Signer algorithm mismatch.
        var mismatchedAlgorithm = new TestSigner(Key, BrokerFixtures.DeterministicKeyPair(5, 6), "bubble-production-v1");
        var algorithmError = Assert.Throws<BrokerException>(
            () => new BrokerEngine(broker, callers, new BrokerEngineOptions
            {
                Audit = audit,
                StatePath = statePath,
                Signers = new Dictionary<string, SignerProvider>(StringComparer.Ordinal) { [Key] = mismatchedAlgorithm },
            }));
        Assert.Equal("signer algorithm is not supported", algorithmError.Message);

        // Signer trait key_id mismatch.
        var mismatchedKeyId = new TestSigner(
            Key,
            BrokerFixtures.DeterministicKeyPair(5, 6),
            SignAlgorithm,
            overrideKeyId: "other");
        var traitError = Assert.Throws<BrokerException>(
            () => new BrokerEngine(broker, callers, new BrokerEngineOptions
            {
                Audit = audit,
                StatePath = statePath,
                Signers = new Dictionary<string, SignerProvider>(StringComparer.Ordinal) { [Key] = mismatchedKeyId },
            }));
        Assert.Equal("signer must match its key_id", traitError.Message);
    }

    [Fact]
    public void AuthorizedOperationsAppendAuditAndBindResponses()
    {
        using var fixture = new Fixture();
        var health = Request(fixture.CallerPair, Caller, "health", Key, Nonce(0x01), Now, CanonValue.Object());
        var digest = RequestDigestOf(health);
        var statement = fixture.Engine.HandleRequest(health);
        var payload = ResponsePayload(statement, fixture.Broker);
        Assert.True(payload.ObjectValue["ok"].BoolValue);
        Assert.Equal(string.Empty, payload.ObjectValue["error"].StringValue);
        Assert.Equal(digest, StrOf(payload, "request_digest"));
        var result = ResponseResult(payload);
        Assert.Equal("ok", StrOf(result, "status"));
        Assert.Equal(BrokerService.Version, StrOf(result, "broker_version"));
        var audit = fixture.Audit.Entries;
        Assert.Single(audit);
        Assert.Equal("capability_request", audit[0].RecordType);
        Assert.Equal(Caller, audit[0].Caller);
        Assert.Equal("health", audit[0].Operation);
        Assert.Equal(Key, audit[0].KeyId);
        Assert.Equal(SignAlgorithm, audit[0].Algorithm);
        Assert.Equal(digest, audit[0].RequestDigest);
        Assert.Equal("authorized", audit[0].Outcome);
        Assert.Equal(string.Empty, audit[0].MessageDigest);

        var keyRequest = Request(fixture.CallerPair, Caller, "public_key", Key, Nonce(0x02), Now, CanonValue.Object());
        var keyStatement = fixture.Engine.HandleRequest(keyRequest);
        var keyPayload = ResponsePayload(keyStatement, fixture.Broker);
        Assert.True(keyPayload.ObjectValue["ok"].BoolValue);
        var keyResult = ResponseResult(keyPayload);
        Assert.Equal(Key, StrOf(keyResult, "key_id"));
        Assert.Equal(SignAlgorithm, StrOf(keyResult, "algorithm"));
        Assert.Equal(
            Canon.Dumps(fixture.Signer.Public.ToCanon()),
            Canon.Dumps(keyResult.ObjectValue["public_key"]));
        Assert.Equal("public_key", fixture.Audit.Entries[^1].RecordType);

        var signBody = CanonValue.Object(("message_hex", CanonValue.String("0102")));
        var signRequest = Request(fixture.CallerPair, Caller, "sign", Key, Nonce(0x03), Now, signBody);
        var signDigest = RequestDigestOf(signRequest);
        var signStatement = fixture.Engine.HandleRequest(signRequest);
        var signPayload = ResponsePayload(signStatement, fixture.Broker);
        Assert.True(signPayload.ObjectValue["ok"].BoolValue);
        var signResult = ResponseResult(signPayload);
        Assert.Equal(Key, StrOf(signResult, "key_id"));
        var signed = signResult.ObjectValue["statement"];
        Assert.True(ProductionCommon.VerifySignedStatement(signed, fixture.Signer.Public, 0));
        var signedPayload = signed.ObjectValue["payload"];
        Assert.Equal("0102", StrOf(signedPayload, "message_hex"));
        var last = fixture.Audit.Entries[^1];
        Assert.Equal("sign", last.RecordType);
        Assert.Equal("authorized", last.Outcome);
        Assert.Equal(EraKdf.Sha256Hex([1, 2]), last.MessageDigest);
        Assert.Equal(signDigest, last.RequestDigest);
    }

    [Fact]
    public void MalformedAndBadAuthRefusals()
    {
        using var fixture = new Fixture();

        ExpectRefusal(fixture, fixture.Engine.HandleRequest(CanonValue.Int(1)), "malformed request");
        ExpectRefusal(fixture, fixture.Engine.HandleRequest(CanonValue.Object()), "malformed request");
        var extraKey = CanonValue.Object(
            ("payload", CanonValue.Object()),
            ("extra", CanonValue.Int(1)));
        ExpectRefusal(fixture, fixture.Engine.HandleRequest(extraKey), "malformed request");

        var missingPayload = CanonValue.Object(
            ("suite_id", CanonValue.String(string.Empty)),
            ("era", CanonValue.Int(0)),
            ("classical_signature", CanonValue.String(string.Empty)),
            ("pqc_signature", CanonValue.String(string.Empty)));
        ExpectRefusal(fixture, fixture.Engine.HandleRequest(missingPayload), "malformed request");

        // Payload not an object.
        var notObject = CanonValue.Object(
            ("payload", CanonValue.String("x")),
            ("suite_id", CanonValue.String(string.Empty)),
            ("era", CanonValue.Int(0)),
            ("classical_signature", CanonValue.String(string.Empty)),
            ("pqc_signature", CanonValue.String(string.Empty)));
        ExpectRefusal(fixture, fixture.Engine.HandleRequest(notObject), "malformed request payload");

        var body = CanonValue.Object();

        // Invalid caller token.
        var badCallerPayload = PayloadObject(
            "bad caller", "health", Key, SignAlgorithm, Nonce(0x11), CanonValue.Int(Now), body, BodyDigest(body));
        ExpectRefusal(
            fixture,
            fixture.Engine.HandleRequest(SignRequest(fixture.CallerPair, badCallerPayload)),
            "malformed request payload");

        // Unknown caller (signed by that key).
        var unknownCallerPayload = PayloadObject(
            "app-b", "health", Key, SignAlgorithm, Nonce(0x12), CanonValue.Int(Now), body, BodyDigest(body));
        ExpectRefusal(
            fixture,
            fixture.Engine.HandleRequest(SignRequest(fixture.CallerPair, unknownCallerPayload)),
            "unknown caller");

        // Invalid signature (signed by another key).
        var impostor = BrokerFixtures.DeterministicKeyPair(9, 10);
        var badSignaturePayload = PayloadObject(
            Caller, "health", Key, SignAlgorithm, Nonce(0x13), CanonValue.Int(Now), body, BodyDigest(body));
        ExpectRefusal(
            fixture,
            fixture.Engine.HandleRequest(SignRequest(impostor, badSignaturePayload)),
            "invalid request signature");

        // Extra payload key after a valid signature.
        var payloadExtra = CanonValue.Object(
            ("protocol", CanonValue.String(BrokerService.ProtocolId)),
            ("caller_id", CanonValue.String(Caller)),
            ("operation", CanonValue.String("health")),
            ("key_id", CanonValue.String(Key)),
            ("algorithm", CanonValue.String(SignAlgorithm)),
            ("nonce", CanonValue.String(Nonce(0x14))),
            ("created_at", CanonValue.Int(Now)),
            ("body", body),
            ("body_digest", CanonValue.String(BodyDigest(body))),
            ("extra", CanonValue.Int(1)));
        ExpectRefusal(
            fixture,
            fixture.Engine.HandleRequest(SignRequest(fixture.CallerPair, payloadExtra)),
            "malformed request payload");

        // Protocol mismatch.
        var payloadProtocol = CanonValue.Object(
            ("protocol", CanonValue.String("bubble-production-broker-v0")),
            ("caller_id", CanonValue.String(Caller)),
            ("operation", CanonValue.String("health")),
            ("key_id", CanonValue.String(Key)),
            ("algorithm", CanonValue.String(SignAlgorithm)),
            ("nonce", CanonValue.String(Nonce(0x15))),
            ("created_at", CanonValue.Int(Now)),
            ("body", body),
            ("body_digest", CanonValue.String(BodyDigest(body))));
        ExpectRefusal(
            fixture,
            fixture.Engine.HandleRequest(SignRequest(fixture.CallerPair, payloadProtocol)),
            "protocol mismatch");

        // Operation not allowed by policy.
        var payloadOp = PayloadObject(
            Caller, "rotate", Key, SignAlgorithm, Nonce(0x16), CanonValue.Int(Now), body, BodyDigest(body));
        ExpectRefusal(
            fixture,
            fixture.Engine.HandleRequest(SignRequest(fixture.CallerPair, payloadOp)),
            "operation not allowed");

        // Algorithm not allowed.
        var payloadAlg = PayloadObject(
            Caller, "health", Key, "bubble-production-v1", Nonce(0x17), CanonValue.Int(Now), body, BodyDigest(body));
        ExpectRefusal(
            fixture,
            fixture.Engine.HandleRequest(SignRequest(fixture.CallerPair, payloadAlg)),
            "algorithm not allowed");

        // Invalid key id token.
        var payloadKey = PayloadObject(
            Caller, "health", "bad key", SignAlgorithm, Nonce(0x18), CanonValue.Int(Now), body, BodyDigest(body));
        ExpectRefusal(
            fixture,
            fixture.Engine.HandleRequest(SignRequest(fixture.CallerPair, payloadKey)),
            "invalid key id");

        // Nonce shape.
        var payloadNonce = PayloadObject(
            Caller, "health", Key, SignAlgorithm, "not-a-nonce", CanonValue.Int(Now), body, BodyDigest(body));
        ExpectRefusal(
            fixture,
            fixture.Engine.HandleRequest(SignRequest(fixture.CallerPair, payloadNonce)),
            "nonce must be 64 lowercase hex characters");
    }

    [Fact]
    public void TimestampBodyDigestAndBodySizeRefusals()
    {
        using var fixture = new Fixture();
        var body = CanonValue.Object();

        // Invalid timestamp type.
        var payload = PayloadObject(
            Caller, "health", Key, SignAlgorithm, Nonce(0x21), CanonValue.String("1700000000"), body, BodyDigest(body));
        ExpectRefusal(
            fixture,
            fixture.Engine.HandleRequest(SignRequest(fixture.CallerPair, payload)),
            "invalid request timestamp");

        // Stale timestamp one second past skew.
        var stale = Request(fixture.CallerPair, Caller, "health", Key, Nonce(0x22), Now - 61, body);
        ExpectRefusal(fixture, fixture.Engine.HandleRequest(stale), "stale request");

        // Boundary skew is accepted (nonce consumed).
        var boundary = Request(fixture.CallerPair, Caller, "health", Key, Nonce(0x23), Now - 60, body);
        var statement = fixture.Engine.HandleRequest(boundary);
        Assert.True(ResponsePayload(statement, fixture.Broker).ObjectValue["ok"].BoolValue);

        // Future skew also enforced.
        var future = Request(fixture.CallerPair, Caller, "health", Key, Nonce(0x24), Now + 61, body);
        ExpectRefusal(fixture, fixture.Engine.HandleRequest(future), "stale request");

        // Body not an object.
        var arrayBody = CanonValue.Array(CanonValue.Int(1));
        var nonObjectBody = PayloadObject(
            Caller,
            "health",
            Key,
            SignAlgorithm,
            Nonce(0x25),
            CanonValue.Int(Now),
            arrayBody,
            EraKdf.Sha256Hex(Bytes.Utf8("[1]")));
        ExpectRefusal(
            fixture,
            fixture.Engine.HandleRequest(SignRequest(fixture.CallerPair, nonObjectBody)),
            "request body must be an object");

        // Body digest mismatch.
        var mismatchPayload = PayloadObject(
            Caller, "health", Key, SignAlgorithm, Nonce(0x26), CanonValue.Int(Now), body, Nonce(0x00));
        ExpectRefusal(
            fixture,
            fixture.Engine.HandleRequest(SignRequest(fixture.CallerPair, mismatchPayload)),
            "body digest mismatch");

        // Non-string body digest is refused before comparison.
        var nonStringDigest = CanonValue.Object(
            ("protocol", CanonValue.String(BrokerService.ProtocolId)),
            ("caller_id", CanonValue.String(Caller)),
            ("operation", CanonValue.String("health")),
            ("key_id", CanonValue.String(Key)),
            ("algorithm", CanonValue.String(SignAlgorithm)),
            ("nonce", CanonValue.String(Nonce(0x28))),
            ("created_at", CanonValue.Int(Now)),
            ("body", body),
            ("body_digest", CanonValue.Int(1)));
        ExpectRefusal(
            fixture,
            fixture.Engine.HandleRequest(SignRequest(fixture.CallerPair, nonStringDigest)),
            "body digest mismatch");

        // Body too large.
        var bigBody = CanonValue.Object(("blob", CanonValue.String(new string('a', 33_000))));
        var big = Request(fixture.CallerPair, Caller, "health", Key, Nonce(0x27), Now, bigBody);
        ExpectRefusal(fixture, fixture.Engine.HandleRequest(big), "request body too large");
    }

    [Fact]
    public void KeyOperationAndSignBodyRefusals()
    {
        using var fixture = new Fixture();
        var body = CanonValue.Object();

        // Unknown key.
        var unknown = Request(fixture.CallerPair, Caller, "public_key", "missing", Nonce(0x31), Now, body);
        ExpectRefusal(fixture, fixture.Engine.HandleRequest(unknown), "unknown key");

        // Key not allowed by policy.
        using var temp = new Fixtures.TempDirectory();
        var caller = BrokerFixtures.DeterministicKeyPair(3, 4);
        var signer = BrokerFixtures.DeterministicKeyPair(5, 6);
        var audit = new MemoryAuditSink();
        var policy = new CallerPolicy(
            Caller,
            caller.Public,
            ["health", "public_key", "sign"],
            [SignAlgorithm],
            []);
        var engine = BuildEngine(
            Path.Combine(temp.Path, "state.json"),
            audit,
            [policy],
            DefaultSigners(signer));
        var keyRequest = Request(caller, Caller, "public_key", Key, Nonce(0x32), Now, body);
        var statement = engine.HandleRequest(keyRequest);
        var payload = ResponsePayload(statement, BrokerFixtures.DeterministicKeyPair(1, 2));
        Assert.False(payload.ObjectValue["ok"].BoolValue);
        Assert.Equal("key not allowed", payload.ObjectValue["error"].StringValue);

        // Sign body validation.
        CanonValue[] badBodies =
        [
            CanonValue.Object(),
            CanonValue.Object(("message_hex", CanonValue.String(string.Empty))),
            CanonValue.Object(("message_hex", CanonValue.String("a"))),
            CanonValue.Object(("message_hex", CanonValue.String("AB"))),
            CanonValue.Object(("message_hex", CanonValue.String("zz"))),
            CanonValue.Object(
                ("message_hex", CanonValue.String("01")),
                ("extra", CanonValue.Int(1))),
        ];
        foreach (var badBody in badBodies)
        {
            var signRequest = Request(fixture.CallerPair, Caller, "sign", Key, Nonce(0x33), Now, badBody);
            ExpectRefusal(fixture, fixture.Engine.HandleRequest(signRequest), "invalid sign body");
        }

        // Ceremony unavailable.
        var ceremony = Request(fixture.CallerPair, Caller, "ceremony", Key, Nonce(0x34), Now, body);
        ExpectRefusal(fixture, fixture.Engine.HandleRequest(ceremony), "ceremony unavailable");
    }

    [Fact]
    public void SignerFailuresAndCeremonyHandlers()
    {
        using var temp = new Fixtures.TempDirectory();
        var broker = BrokerFixtures.DeterministicKeyPair(1, 2);
        var caller = BrokerFixtures.DeterministicKeyPair(3, 4);
        var signerPair = BrokerFixtures.DeterministicKeyPair(5, 6);
        var audit = new MemoryAuditSink();
        var stateIndex = 0;

        CanonValue RunWithSigner(TestSigner signer, string operation, CanonValue body)
        {
            var signers = new Dictionary<string, SignerProvider>(StringComparer.Ordinal) { [Key] = signer };
            var index = stateIndex;
            stateIndex++;
            var engine = new BrokerEngine(broker, DefaultCallers(caller), new BrokerEngineOptions
            {
                Audit = audit,
                StatePath = Path.Combine(temp.Path, $"state-{index}.json"),
                Signers = signers,
                Clock = () => Now,
            });
            var request = Request(caller, Caller, operation, Key, Nonce(0x41), Now, body);
            return ResponsePayload(engine.HandleRequest(request), broker);
        }

        var unhealthy = new TestSigner(Key, signerPair, SignAlgorithm) { Healthy = false };
        var payload = RunWithSigner(unhealthy, "public_key", CanonValue.Object());
        Assert.Equal("sign provider unavailable", payload.ObjectValue["error"].StringValue);

        var failing = new TestSigner(Key, signerPair, SignAlgorithm) { FailSign = true };
        var signBody = CanonValue.Object(("message_hex", CanonValue.String("0102")));
        payload = RunWithSigner(failing, "sign", signBody);
        Assert.Equal("sign provider failed", payload.ObjectValue["error"].StringValue);

        var invalid = new TestSigner(Key, signerPair, SignAlgorithm) { BadStatement = true };
        payload = RunWithSigner(invalid, "sign", signBody);
        Assert.Equal("sign provider returned invalid statement", payload.ObjectValue["error"].StringValue);

        // Ceremony handlers.
        var handlerOk = new CeremonyHandler((callerId, body) => CanonValue.Object(
            ("caller", CanonValue.String(callerId)),
            ("body", body)));
        using (var fixtureOk = new Fixture(ceremonyHandler: handlerOk))
        {
            var ceremonyBody = CanonValue.Object(("step", CanonValue.String("begin")));
            var ceremony = Request(fixtureOk.CallerPair, Caller, "ceremony", Key, Nonce(0x42), Now, ceremonyBody);
            var statement = fixtureOk.Engine.HandleRequest(ceremony);
            var response = ResponsePayload(statement, fixtureOk.Broker);
            Assert.True(response.ObjectValue["ok"].BoolValue);
            var result = ResponseResult(response);
            Assert.Equal(Caller, StrOf(result, "caller"));
            Assert.Equal(Canon.Dumps(ceremonyBody), Canon.Dumps(result.ObjectValue["body"]));
            Assert.Equal("ceremony_request", fixtureOk.Audit.Entries[0].RecordType);
        }

        var handlerInvalid = new CeremonyHandler((_, _) => CanonValue.String("bad"));
        using (var fixtureInvalid = new Fixture(ceremonyHandler: handlerInvalid))
        {
            var ceremonyBody = CanonValue.Object(("step", CanonValue.String("begin")));
            var ceremony = Request(fixtureInvalid.CallerPair, Caller, "ceremony", Key, Nonce(0x43), Now, ceremonyBody);
            ExpectRefusal(fixtureInvalid, fixtureInvalid.Engine.HandleRequest(ceremony), "ceremony result is invalid");
        }

        var handlerErr = new CeremonyHandler((_, _) => throw new InvalidOperationException("nope"));
        using (var fixtureErr = new Fixture(ceremonyHandler: handlerErr))
        {
            var ceremonyBody = CanonValue.Object(("step", CanonValue.String("begin")));
            var ceremony = Request(fixtureErr.CallerPair, Caller, "ceremony", Key, Nonce(0x44), Now, ceremonyBody);
            ExpectRefusal(fixtureErr, fixtureErr.Engine.HandleRequest(ceremony), "ceremony refused");
        }
    }

    [Fact]
    public void AuditFailureBlocksAuthorityAndRefusals()
    {
        using var fixture = new Fixture();
        fixture.Audit.Failure = BrokerException.Base("audit sink unavailable");
        var health = Request(fixture.CallerPair, Caller, "health", Key, Nonce(0x51), Now, CanonValue.Object());
        var error = Assert.Throws<BrokerException>(() => fixture.Engine.HandleRequest(health));
        Assert.Equal(BrokerErrorKind.Base, error.Kind);
        Assert.Equal("audit sink unavailable", error.Message);
        var refusalError = Assert.Throws<BrokerException>(() => fixture.Engine.HandleRequest(CanonValue.Int(1)));
        Assert.Equal(BrokerErrorKind.Base, refusalError.Kind);
        Assert.Equal("audit sink unavailable", refusalError.Message);
    }

    [Fact]
    public void ReplayNonceAndRateLimitRefusals()
    {
        using var fixture = new Fixture(rateLimit: 2);
        var first = Request(fixture.CallerPair, Caller, "health", Key, Nonce(0x61), Now, CanonValue.Object());
        var statement = fixture.Engine.HandleRequest(first);
        Assert.True(ResponsePayload(statement, fixture.Broker).ObjectValue["ok"].BoolValue);
        ExpectRefusal(fixture, fixture.Engine.HandleRequest(first), "replayed nonce");
        Assert.Equal(Caller, fixture.Audit.Entries[^1].Caller);

        var second = Request(fixture.CallerPair, Caller, "health", Key, Nonce(0x62), Now, CanonValue.Object());
        var secondStatement = fixture.Engine.HandleRequest(second);
        Assert.True(ResponsePayload(secondStatement, fixture.Broker).ObjectValue["ok"].BoolValue);
        var third = Request(fixture.CallerPair, Caller, "health", Key, Nonce(0x63), Now, CanonValue.Object());
        ExpectRefusal(fixture, fixture.Engine.HandleRequest(third), "rate limit exceeded");
        var audit = fixture.Audit.Entries;
        Assert.Equal(4, audit.Count);
        Assert.Equal("policy_refusal", audit[1].RecordType);
        Assert.Equal(Caller, audit[1].Caller);
        Assert.Equal("authorized", audit[2].Outcome);
        Assert.Equal("policy_refusal", audit[3].RecordType);
        Assert.Equal("refused", audit[3].Outcome);
    }

    [Fact]
    public void EngineRestartPreservesReplayAndRateState()
    {
        using var temp = new Fixtures.TempDirectory();
        var broker = BrokerFixtures.DeterministicKeyPair(1, 2);
        var caller = BrokerFixtures.DeterministicKeyPair(3, 4);
        var signerPair = BrokerFixtures.DeterministicKeyPair(5, 6);
        var audit = new MemoryAuditSink();
        var statePath = Path.Combine(temp.Path, "state.json");

        BrokerEngine MakeEngine(long rateLimit) => new(broker, DefaultCallers(caller), new BrokerEngineOptions
        {
            Audit = audit,
            StatePath = statePath,
            Signers = DefaultSigners(signerPair),
            RateLimit = rateLimit,
            Clock = () => Now,
        });

        var engine = MakeEngine(2);
        var first = Request(caller, Caller, "health", Key, Nonce(0x11), Now, CanonValue.Object());
        var firstResponse = engine.HandleRequest(first);
        Assert.True(ResponsePayload(firstResponse, broker).ObjectValue["ok"].BoolValue);
        var replay = engine.HandleRequest(first);
        Assert.Equal("replayed nonce", ResponsePayload(replay, broker).ObjectValue["error"].StringValue);
        var second = Request(caller, Caller, "health", Key, Nonce(0x22), Now, CanonValue.Object());
        var secondResponse = engine.HandleRequest(second);
        Assert.True(ResponsePayload(secondResponse, broker).ObjectValue["ok"].BoolValue);
        var third = Request(caller, Caller, "health", Key, Nonce(0x33), Now, CanonValue.Object());
        var limited = engine.HandleRequest(third);
        Assert.Equal("rate limit exceeded", ResponsePayload(limited, broker).ObjectValue["error"].StringValue);

        var engine2 = MakeEngine(10);
        var replayAfter = engine2.HandleRequest(first);
        Assert.Equal("replayed nonce", ResponsePayload(replayAfter, broker).ObjectValue["error"].StringValue);

        var engine3 = MakeEngine(2);
        var fourth = Request(caller, Caller, "health", Key, Nonce(0x44), Now, CanonValue.Object());
        var limitedAfter = engine3.HandleRequest(fourth);
        Assert.Equal("rate limit exceeded", ResponsePayload(limitedAfter, broker).ObjectValue["error"].StringValue);
    }

    [Fact]
    public void RefusalsIncrementMetrics()
    {
        using var temp = new Fixtures.TempDirectory();
        var broker = BrokerFixtures.DeterministicKeyPair(1, 2);
        var caller = BrokerFixtures.DeterministicKeyPair(3, 4);
        var signerPair = BrokerFixtures.DeterministicKeyPair(5, 6);
        var audit = new MemoryAuditSink();
        var metrics = new ProductionMetrics();
        var engine = new BrokerEngine(broker, DefaultCallers(caller), new BrokerEngineOptions
        {
            Audit = audit,
            StatePath = Path.Combine(temp.Path, "state.json"),
            Signers = DefaultSigners(signerPair),
            RateLimit = 1,
            Clock = () => Now,
            Metrics = metrics,
        });
        var malformed = engine.HandleRequest(CanonValue.String("not-an-object"));
        Assert.Equal("malformed request", ResponsePayload(malformed, broker).ObjectValue["error"].StringValue);
        var rendered = metrics.RenderPrometheus();
        Assert.Contains("broker_refusals_total{reason=\"bad_policy\"} 1", rendered);

        var stale = Request(caller, Caller, "health", Key, Nonce(0x51), Now - 61, CanonValue.Object());
        var staleResponse = engine.HandleRequest(stale);
        Assert.Equal("stale request", ResponsePayload(staleResponse, broker).ObjectValue["error"].StringValue);
        rendered = metrics.RenderPrometheus();
        Assert.Contains("broker_refusals_total{reason=\"bad_auth\"} 1", rendered);
        Assert.Contains("clock_skew_seconds 61", rendered);

        var first = Request(caller, Caller, "health", Key, Nonce(0x52), Now, CanonValue.Object());
        var firstResponse = engine.HandleRequest(first);
        Assert.True(ResponsePayload(firstResponse, broker).ObjectValue["ok"].BoolValue);
        var second = Request(caller, Caller, "health", Key, Nonce(0x53), Now, CanonValue.Object());
        var limited = engine.HandleRequest(second);
        Assert.Equal("rate limit exceeded", ResponsePayload(limited, broker).ObjectValue["error"].StringValue);
        rendered = metrics.RenderPrometheus();
        Assert.Contains("broker_refusals_total{reason=\"rate_limit\"} 1", rendered);
        Assert.Contains("broker_rate_limit_hits_total{reason=\"rate_limit\"} 1", rendered);
    }

    [Fact]
    public void StatePersistenceAndValidation()
    {
        using var temp = new Fixtures.TempDirectory();
        var path = Path.Combine(temp.Path, "state.json");
        var state = new BrokerState(path);

        BrokerStateCheckArgs Args(int value, long now, long limit) => new()
        {
            CallerId = Caller,
            Nonce = Nonce(value),
            Now = now,
            Limit = limit,
            Window = 60,
            NonceTtl = 100,
        };

        Assert.Equal(string.Empty, state.CheckAndRecord(Args(0x71, Now, 2)));
        var snapshot = state.Snapshot();
        Assert.Equal("bubble-production-broker-state-v1", StrOf(snapshot, "schema"));
        var nonces = snapshot.ObjectValue["nonces"];
        Assert.Equal(CanonValue.Int(Now + 100), nonces.ObjectValue[Nonce(0x71)]);
        Assert.Equal("replayed nonce", state.CheckAndRecord(Args(0x71, Now + 1, 2)));
        Assert.Equal(string.Empty, state.CheckAndRecord(Args(0x72, Now + 1, 2)));
        Assert.Equal("rate limit exceeded", state.CheckAndRecord(Args(0x73, Now + 1, 2)));

        // Rejections are persisted as well.
        var reloaded = new BrokerState(path);
        Assert.Equal("replayed nonce", reloaded.CheckAndRecord(Args(0x71, Now + 2, 2)));
        // Rate window expired, nonce still live.
        Assert.Equal(string.Empty, reloaded.CheckAndRecord(Args(0x73, Now + 62, 2)));
        // Nonce TTL expired too.
        Assert.Equal(string.Empty, reloaded.CheckAndRecord(Args(0x71, Now + 102, 2)));

        // Malformed state files.
        var badJson = Path.Combine(temp.Path, "bad.json");
        File.WriteAllText(badJson, "{not json");
        var error = Assert.Throws<BrokerException>(() => new BrokerState(badJson));
        Assert.Equal("broker state is unreadable", error.Message);
        var wrongSchema = Path.Combine(temp.Path, "schema.json");
        File.WriteAllText(wrongSchema, "{\"schema\":\"wrong\",\"nonces\":{},\"rate\":{}}");
        error = Assert.Throws<BrokerException>(() => new BrokerState(wrongSchema));
        Assert.Equal("broker state is malformed", error.Message);
        var topLevelList = Path.Combine(temp.Path, "list.json");
        File.WriteAllText(topLevelList, "[]");
        error = Assert.Throws<BrokerException>(() => new BrokerState(topLevelList));
        Assert.Equal("broker state is malformed", error.Message);
        var badNonce = Path.Combine(temp.Path, "nonce.json");
        File.WriteAllText(
            badNonce,
            "{\"schema\":\"bubble-production-broker-state-v1\",\"nonces\":{\"zz\":1},\"rate\":{}}");
        error = Assert.Throws<BrokerException>(() => new BrokerState(badNonce));
        Assert.Equal("broker state nonce entry is malformed", error.Message);
        var badRate = Path.Combine(temp.Path, "rate.json");
        File.WriteAllText(
            badRate,
            "{\"schema\":\"bubble-production-broker-state-v1\",\"nonces\":{},\"rate\":{\"app-a\":[1,\"x\"]}}");
        error = Assert.Throws<BrokerException>(() => new BrokerState(badRate));
        Assert.Equal("broker state rate entry is malformed", error.Message);
        var extraField = Path.Combine(temp.Path, "extra.json");
        File.WriteAllText(
            extraField,
            "{\"schema\":\"bubble-production-broker-state-v1\",\"nonces\":{},\"rate\":{},\"extra\":1}");
        error = Assert.Throws<BrokerException>(() => new BrokerState(extraField));
        Assert.Equal("broker state is malformed", error.Message);

        // State that cannot be persisted returns a State error.
        var blockedDir = Path.Combine(temp.Path, "blocked");
        Directory.CreateDirectory(blockedDir);
        var blocked = new BrokerState(Path.Combine(blockedDir, "state.json"));
        Directory.Delete(blockedDir, recursive: true);
        File.WriteAllText(blockedDir, "x");
        error = Assert.Throws<BrokerException>(() => blocked.CheckAndRecord(Args(0x74, Now, 2)));
        Assert.Equal(BrokerErrorKind.State, error.Kind);
        Assert.Equal("broker state could not be persisted", error.Message);
    }

    [Fact]
    public void TlsHandlerTraitSeamMatchesEngine()
    {
        using var fixture = new Fixture();
        var handler = (AlgoVoi.BubbleProduction.Transport.IBrokerTlsRequestHandler)fixture.Engine;
        var requestValue = Request(fixture.CallerPair, Caller, "health", Key, Nonce(0x81), Now, CanonValue.Object());
        var statement = handler.HandleRequest(requestValue);
        var response = ResponsePayload(statement, fixture.Broker);
        Assert.True(response.ObjectValue["ok"].BoolValue);
        Assert.Equal(BrokerService.KeyFingerprint(fixture.Broker.Public), fixture.Engine.Fingerprint);
        Assert.Equal(
            Canon.Dumps(fixture.Broker.Public.ToCanon()),
            Canon.Dumps(fixture.Engine.BrokerPublic.ToCanon()));
        Assert.Equal(64, fixture.Engine.Fingerprint.Length);
    }

    [Fact]
    public void PlatformSocketHelpersMatchReference()
    {
        Assert.True(BrokerService.IsValidToken("health"));
        Assert.Equal(OperatingSystem.IsLinux(), BrokerPlatform.PeerCredentialsSupported());
        Assert.Null(BrokerPlatform.SocketPlatformError());
        if (OperatingSystem.IsWindows())
        {
            Assert.Null(BrokerPlatform.CurrentUid());
            Assert.True(BrokerPlatform.PathOwnedByCurrentUser(null));
        }
        else if (OperatingSystem.IsLinux())
        {
            Assert.NotNull(BrokerPlatform.CurrentUid());
            Assert.False(BrokerPlatform.PathOwnedByCurrentUser(null));
        }
        else
        {
            Assert.Null(BrokerPlatform.CurrentUid());
            Assert.False(BrokerPlatform.PathOwnedByCurrentUser(null));
        }

        Assert.True(BrokerService.HasExactKeys(CanonValue.Object()));
        Assert.False(BrokerService.HasExactKeys(CanonValue.Object(), "allowed_uids"));
        var extraKeyObject = CanonValue.Object(("extra", CanonValue.Int(1)));
        Assert.False(BrokerService.HasExactKeys(extraKeyObject));
    }

    [Fact]
    public void AfUnixAvailableOnPortPlatformSemantics()
    {
        using var temp = new Fixtures.TempDirectory();
        var engine = BuildEngine(
            Path.Combine(temp.Path, "state.json"),
            new MemoryAuditSink(),
            DefaultCallers(BrokerFixtures.DeterministicKeyPair(3, 4)),
            DefaultSigners(BrokerFixtures.DeterministicKeyPair(5, 6)));
        Assert.Null(BrokerPlatform.SocketPlatformError());

        // The C# port supports AF_UNIX on Windows through the managed Socket
        // API, so server and transport construct instead of refusing.
        var socketPath = Path.Combine(temp.Path, "broker.sock");
        using var server = new BrokerUnixServer(engine, socketPath);
        server.Start();
        Assert.True(File.Exists(socketPath));
        var transport = new UnixTransport(socketPath);
        using (var probe = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified))
        {
            probe.Connect(new UnixDomainSocketEndPoint(socketPath));
            Assert.True(probe.Connected);
        }
        server.Stop();
        Assert.False(File.Exists(socketPath));

        var statement = engine.HandleRequest(CanonValue.Int(0));
        var payload = ResponsePayload(statement, BrokerFixtures.DeterministicKeyPair(1, 2));
        Assert.False(payload.ObjectValue["ok"].BoolValue);
        Assert.Equal("malformed request", payload.ObjectValue["error"].StringValue);
    }
}
