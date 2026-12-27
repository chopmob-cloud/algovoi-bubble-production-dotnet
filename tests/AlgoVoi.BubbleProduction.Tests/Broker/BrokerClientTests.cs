using System.Globalization;
using AlgoVoi.BubbleProduction.Broker;
using AlgoVoi.BubbleProduction.Core;
using AlgoVoi.BubbleProduction.Production;
using AlgoVoi.BubbleProduction.Tests.Core;
using Xunit;

namespace AlgoVoi.BubbleProduction.Tests.Broker;

public sealed class BrokerClientTests
{
    private const long Now = BrokerFixtures.Now;

    private static string FixedNonce(int value) =>
        string.Concat(Enumerable.Repeat(value.ToString("x2", CultureInfo.InvariantCulture), 32));

    private static Func<string> NonceGenerator()
    {
        var counter = 1;
        return () =>
        {
            var value = counter;
            counter = (counter + 1) & 0xff;
            return FixedNonce(value);
        };
    }

    private sealed class BrokerFixture : IDisposable
    {
        public BrokerFixture()
        {
            Broker = BrokerFixtures.DeterministicKeyPair(1, 2);
            Caller = BrokerFixtures.DeterministicKeyPair(3, 4);
            Signer = BrokerFixtures.DeterministicKeyPair(5, 6);
            var audit = new MemoryAuditSink();
            var policy = new CallerPolicy(
                "app-a",
                Caller.Public,
                ["health", "public_key", "sign", "ceremony"],
                [BrokerService.SignAlgorithm],
                ["key-1"]);
            var signers = new Dictionary<string, SignerProvider>(StringComparer.Ordinal)
            {
                ["key-1"] = new SoftwareSigner("key-1", Signer),
            };
            Engine = new BrokerEngine(Broker, [policy], new BrokerEngineOptions
            {
                Audit = audit,
                StatePath = Path.Combine(Temp.Path, "state.json"),
                Signers = signers,
                Clock = () => Now,
            });
        }

        public Fixtures.TempDirectory Temp { get; } = new();

        public HybridKeyPair Broker { get; }

        public HybridKeyPair Caller { get; }

        public HybridKeyPair Signer { get; }

        public BrokerEngine Engine { get; }

        public void Dispose() => Temp.Dispose();
    }

    private static BrokerClientOptions BaseOptions(BrokerFixture fixture) => new()
    {
        CallerId = "app-a",
        CallerKeypair = fixture.Caller,
        BrokerPublic = fixture.Broker.Public,
        PinnedFingerprint = BrokerService.KeyFingerprint(fixture.Broker.Public),
        Transport = new DirectTransport(fixture.Engine),
        Endpoint = null,
        Clock = () => Now,
        NonceFactory = NonceGenerator(),
    };

    private static BrokerClient DirectClient(BrokerFixture fixture) =>
        new(BaseOptions(fixture));

    private static BrokerClient ClientWithTransport(BrokerFixture fixture, IBrokerTransport transport)
    {
        var options = BaseOptions(fixture);
        options.Transport = transport;
        return new BrokerClient(options);
    }

    private static BrokerRequestOptions HealthOptions() => new()
    {
        KeyId = "key-1",
        Body = CanonValue.Object(),
    };

    private static BrokerException RequireClientError(Func<BrokerClient> create, string want)
    {
        var error = Assert.Throws<BrokerException>(() => create());
        Assert.Equal(BrokerErrorKind.Client, error.Kind);
        Assert.Equal(want, error.Message);
        return error;
    }

    private sealed class StaticTransport : IBrokerTransport
    {
        private readonly CanonValue _response;

        public StaticTransport(CanonValue response)
        {
            _response = response;
        }

        public CanonValue Exchange(CanonValue request) => _response;
    }

    private sealed class ResponderTransport : IBrokerTransport
    {
        private readonly HybridKeyPair _key;
        private readonly Action<Dictionary<string, CanonValue>>? _mutate;

        public ResponderTransport(HybridKeyPair key, Action<Dictionary<string, CanonValue>>? mutate = null)
        {
            _key = key;
            _mutate = mutate;
        }

        public CanonValue Exchange(CanonValue request)
        {
            var requestPayload = request.ObjectValue["payload"];
            var digest = ProductionCommon.PayloadDigest(requestPayload);
            var payload = new Dictionary<string, CanonValue>(StringComparer.Ordinal)
            {
                ["protocol"] = CanonValue.String(BrokerService.ProtocolId),
                ["broker_version"] = CanonValue.String("0.1.0"),
                ["request_digest"] = CanonValue.String(digest),
                ["ok"] = CanonValue.Bool(true),
                ["result"] = CanonValue.Object(),
                ["error"] = CanonValue.String(string.Empty),
                ["created_at"] = CanonValue.Int(Now),
            };
            _mutate?.Invoke(payload);
            try
            {
                return ProductionCommon.SignPayload(_key, CanonValue.Object(payload), 0);
            }
            catch (Exception)
            {
                throw BrokerException.Client("responder signing failed");
            }
        }
    }

    private sealed class ErrorTransport : IBrokerTransport
    {
        private readonly BrokerException _error;

        public ErrorTransport(BrokerException error)
        {
            _error = error;
        }

        public CanonValue Exchange(CanonValue request) => throw _error;
    }

    private static string AuthMessage(BrokerFixture fixture, IBrokerTransport transport)
    {
        var client = ClientWithTransport(fixture, transport);
        var error = Assert.Throws<BrokerException>(() => client.Request("health", HealthOptions()));
        Assert.Equal(BrokerErrorKind.Auth, error.Kind);
        return error.Message;
    }

    [Fact]
    public void FingerprintIsStableAndKeyBound()
    {
        var broker = BrokerFixtures.DeterministicKeyPair(1, 2);
        var other = BrokerFixtures.DeterministicKeyPair(7, 8);
        var fingerprint = BrokerService.KeyFingerprint(broker.Public);
        Assert.Equal(BrokerService.KeyFingerprint(broker.Public), fingerprint);
        Assert.Equal(64, fingerprint.Length);
        Assert.All(
            fingerprint,
            c => Assert.True((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')));
        Assert.NotEqual(BrokerService.KeyFingerprint(other.Public), fingerprint);
    }

    [Fact]
    public void ClientConstructionValidation()
    {
        using var fixture = new BrokerFixture();

        string Error(BrokerClientOptions options) => Assert.Throws<BrokerException>(() => new BrokerClient(options)).Message;

        var options = BaseOptions(fixture);
        options.CallerId = "bad caller";
        Assert.Equal("caller_id must be a bounded token", Error(options));

        options = BaseOptions(fixture);
        options.PinnedFingerprint = "xyz";
        Assert.Equal("pinned fingerprint must be 64 lowercase hex", Error(options));

        options = BaseOptions(fixture);
        options.PinnedFingerprint = FixedNonce(0xab).ToUpperInvariant();
        Assert.Equal("pinned fingerprint must be 64 lowercase hex", Error(options));

        options = BaseOptions(fixture);
        options.PinnedFingerprint = BrokerService.KeyFingerprint(BrokerFixtures.DeterministicKeyPair(9, 10).Public);
        Assert.Equal("pinned broker key fingerprint mismatch", Error(options));

        options = BaseOptions(fixture);
        options.Transport = null;
        Assert.Equal("a unix:// endpoint or transport is required", Error(options));

        options = BaseOptions(fixture);
        options.Transport = null;
        options.Endpoint = "http://localhost/broker";
        Assert.Equal("a unix:// endpoint or transport is required", Error(options));

        // A transport takes precedence over any endpoint.
        options = BaseOptions(fixture);
        options.Endpoint = "not-a-unix-endpoint";
        var client = new BrokerClient(options);
        Assert.Equal("app-a", client.CallerId);
        Assert.Equal(BrokerService.KeyFingerprint(fixture.Broker.Public), client.PinnedFingerprint);

        // A unix:// endpoint builds a transport; AF_UNIX is available in this port.
        options = BaseOptions(fixture);
        options.Transport = null;
        options.Endpoint = "unix://" + Path.Combine(fixture.Temp.Path, "broker.sock");
        var endpointClient = new BrokerClient(options);
        Assert.Equal("app-a", endpointClient.CallerId);
    }

    [Fact]
    public void DirectTransportRoundTripsAllOperations()
    {
        using var fixture = new BrokerFixture();
        var client = DirectClient(fixture);

        var health = client.Request("health", HealthOptions());
        Assert.True(health.ObjectValue["ok"].BoolValue);
        Assert.Equal("ok", health.ObjectValue["result"].ObjectValue["status"].StringValue);
        Assert.Equal("0.1.0", health.ObjectValue["broker_version"].StringValue);

        var publicKey = client.Request("public_key", HealthOptions());
        Assert.True(publicKey.ObjectValue["ok"].BoolValue);
        var result = publicKey.ObjectValue["result"];
        Assert.Equal("key-1", result.ObjectValue["key_id"].StringValue);
        Assert.Equal(
            Canon.Dumps(fixture.Signer.Public.ToCanon()),
            Canon.Dumps(result.ObjectValue["public_key"]));

        var signBody = CanonValue.Object(("message_hex", CanonValue.String("0102")));
        var signedResponse = client.Request("sign", new BrokerRequestOptions
        {
            KeyId = "key-1",
            Body = signBody,
        });
        Assert.True(signedResponse.ObjectValue["ok"].BoolValue);
        var statement = signedResponse.ObjectValue["result"].ObjectValue["statement"];
        Assert.True(ProductionCommon.VerifySignedStatement(statement, fixture.Signer.Public, 0));

        // A broker refusal is a signed payload with ok=false, not a transport error.
        var refused = client.Request("sign", new BrokerRequestOptions
        {
            KeyId = "key-1",
            Body = CanonValue.Object(("message_hex", CanonValue.String("zz"))),
        });
        Assert.False(refused.ObjectValue["ok"].BoolValue);
        Assert.Equal("invalid sign body", refused.ObjectValue["error"].StringValue);

        var unknownKey = client.Request("public_key", new BrokerRequestOptions
        {
            KeyId = "missing",
            Body = CanonValue.Object(),
        });
        Assert.False(unknownKey.ObjectValue["ok"].BoolValue);
        Assert.Equal("unknown key", unknownKey.ObjectValue["error"].StringValue);
    }

    [Fact]
    public void ClientRequestArgumentValidation()
    {
        using var fixture = new BrokerFixture();
        var client = DirectClient(fixture);

        string Error(Action action) => Assert.Throws<BrokerException>(action).Message;

        Assert.Equal(
            "operation must be a bounded token",
            Error(() => client.Request("bad op", HealthOptions())));
        Assert.Equal(
            "key_id must be a bounded token",
            Error(() => client.Request("health", new BrokerRequestOptions
            {
                KeyId = "bad key",
                Body = CanonValue.Object(),
            })));
        Assert.Equal(
            "algorithm must be a bounded token",
            Error(() => client.Request("health", new BrokerRequestOptions
            {
                KeyId = "key-1",
                Body = CanonValue.Object(),
                Algorithm = "bad alg",
            })));
        var bigBody = CanonValue.Object(("blob", CanonValue.String(new string('a', 33_000))));
        Assert.Equal(
            "body is too large",
            Error(() => client.Request("health", new BrokerRequestOptions
            {
                KeyId = "key-1",
                Body = bigBody,
            })));

        var options = BaseOptions(fixture);
        options.NonceFactory = () => "not-a-nonce";
        var badNonce = new BrokerClient(options);
        Assert.Equal("nonce must be 64 lowercase hex", Error(() => badNonce.Request("health", HealthOptions())));

        options = BaseOptions(fixture);
        options.NonceFactory = () => FixedNonce(0xab).ToUpperInvariant();
        var upperNonce = new BrokerClient(options);
        Assert.Equal("nonce must be 64 lowercase hex", Error(() => upperNonce.Request("health", HealthOptions())));
    }

    [Fact]
    public void ClientAcceptsValidSignedResponseFromCustomTransport()
    {
        using var fixture = new BrokerFixture();
        var transport = new ResponderTransport(fixture.Broker);
        var client = ClientWithTransport(fixture, transport);
        var response = client.Request("health", HealthOptions());
        Assert.True(response.ObjectValue["ok"].BoolValue);
        Assert.Equal(BrokerService.ProtocolId, response.ObjectValue["protocol"].StringValue);
    }

    [Fact]
    public void ClientRejectsRogueMisdirectingAndMalformedResponses()
    {
        using var fixture = new BrokerFixture();

        // Signed by a key other than the pinned broker key.
        var rogue = new ResponderTransport(BrokerFixtures.DeterministicKeyPair(9, 10));
        Assert.Equal("broker response signature is invalid", AuthMessage(fixture, rogue));

        // Missing statement keys fails before signature verification.
        var shape = new StaticTransport(CanonValue.Object());
        Assert.Equal("broker response has an unexpected shape", AuthMessage(fixture, shape));

        var cases = new (Action<Dictionary<string, CanonValue>>? Mutate, string Expected)[]
        {
            (payload => payload["request_digest"] = CanonValue.String(FixedNonce(0)), "broker response does not bind this request"),
            (payload => payload["protocol"] = CanonValue.String("other-protocol"), "broker response protocol mismatch"),
            (payload => payload["ok"] = CanonValue.String("yes"), "broker response ok is not boolean"),
            (payload => payload["result"] = CanonValue.String("not an object"), "broker response result is not an object"),
            (payload => payload["error"] = CanonValue.Int(1), "broker response error is not a string"),
            (payload => payload["created_at"] = CanonValue.String("now"), "broker response timestamp is invalid"),
            (payload => payload.Remove("created_at"), "broker response payload has an unexpected shape"),
            (payload => payload["extra"] = CanonValue.Int(1), "broker response payload has an unexpected shape"),
        };
        foreach (var (mutate, expected) in cases)
        {
            var transport = new ResponderTransport(fixture.Broker, mutate);
            Assert.Equal(expected, AuthMessage(fixture, transport));
        }
    }

    [Fact]
    public void ClientTransportErrorMapping()
    {
        using var fixture = new BrokerFixture();

        BrokerException Error(BrokerException transportError)
        {
            var client = ClientWithTransport(fixture, new ErrorTransport(transportError));
            return Assert.Throws<BrokerException>(() => client.Request("health", HealthOptions()));
        }

        var clientError = Error(BrokerException.Client("custom client failure"));
        Assert.Equal(BrokerErrorKind.Client, clientError.Kind);
        Assert.Equal("custom client failure", clientError.Message);

        var authError = Error(BrokerException.Auth("custom auth failure"));
        Assert.Equal(BrokerErrorKind.Auth, authError.Kind);
        Assert.Equal("custom auth failure", authError.Message);

        foreach (var transportError in new[]
        {
            BrokerException.Base("broker failure"),
            BrokerException.State("state failure"),
            BrokerException.Policy("policy failure"),
        })
        {
            var mapped = Error(transportError);
            Assert.Equal(BrokerErrorKind.Client, mapped.Kind);
            Assert.Equal("broker transport failed", mapped.Message);
        }
    }

    [Fact]
    public void ResponseDecoderMessages()
    {
        string DecodeError(byte[] raw)
        {
            var error = Assert.Throws<BrokerException>(() => BrokerClientCodec.DecodeClientResponse(raw));
            Assert.Equal(BrokerErrorKind.Auth, error.Kind);
            return error.Message;
        }

        Assert.Equal(
            "broker response is too large",
            DecodeError(Enumerable.Repeat((byte)'a', BrokerClientLimits.MaxBrokerResponseBytes + 1).ToArray()));
        Assert.Equal("broker returned no response", DecodeError([]));
        Assert.Equal("broker returned no response", DecodeError([0x0a]));
        Assert.Equal("broker response is not JSON", DecodeError([0xff, 0x0a]));
        Assert.Equal("broker response is not JSON", DecodeError("not json\n"u8.ToArray()));
        Assert.Equal("broker response is not an object", DecodeError("[]\n"u8.ToArray()));
        Assert.Equal("broker response is not JSON", DecodeError("{\"a\":1} trailing\n"u8.ToArray()));
        var parsed = BrokerClientCodec.DecodeClientResponse("{\"a\":1}\ntrailing"u8.ToArray());
        Assert.Equal(1, parsed.ObjectValue["a"].IntValue);
        parsed = BrokerClientCodec.DecodeClientResponse("{\"a\":1}"u8.ToArray());
        Assert.Equal(1, parsed.ObjectValue["a"].IntValue);
        var empty = BrokerClientCodec.DecodeClientResponse("{}\n"u8.ToArray());
        Assert.Empty(empty.ObjectValue);
    }

    [Fact]
    public void UnixTransportTimeoutValidation()
    {
        using var temp = new Fixtures.TempDirectory();
        var path = Path.Combine(temp.Path, "broker.sock");
        foreach (var bad in new[] { 0.0, -1.0, double.NaN, double.PositiveInfinity, double.NegativeInfinity })
        {
            var error = Assert.Throws<BrokerException>(
                () => new UnixTransport(path, new UnixTransportOptions { Timeout = bad }));
            Assert.Equal(BrokerErrorKind.Client, error.Kind);
            Assert.Equal("timeout must be a positive finite number", error.Message);
        }

        Assert.NotNull(new UnixTransport(path, new UnixTransportOptions { Timeout = 1.5 }));
        var huge = Assert.Throws<BrokerException>(
            () => new UnixTransport(path, new UnixTransportOptions { Timeout = 1e30 }));
        Assert.Equal(BrokerErrorKind.Client, huge.Kind);
        Assert.Equal("timeout must not exceed 31536000 seconds", huge.Message);
        Assert.NotNull(new UnixTransport(path));

        // Connecting to a missing socket maps to the generic client transport error.
        var transport = new UnixTransport(path);
        using var fixture = new BrokerFixture();
        var client = ClientWithTransport(fixture, transport);
        var errorMissing = Assert.Throws<BrokerException>(() => client.Request("health", HealthOptions()));
        Assert.Equal(BrokerErrorKind.Client, errorMissing.Kind);
        Assert.Equal("broker transport failed", errorMissing.Message);
    }
}
