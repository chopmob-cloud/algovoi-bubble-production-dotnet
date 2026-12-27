using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using AlgoVoi.BubbleProduction.Core;
using AlgoVoi.BubbleProduction.Production;
using AlgoVoi.BubbleProduction.Services;
using AlgoVoi.BubbleProduction.Tests.Core;
using AlgoVoi.BubbleProduction.Tests.Transport;
using AlgoVoi.BubbleProduction.Transport;
using Xunit;
using static AlgoVoi.BubbleProduction.Tests.Production.ProductionFixtures;

namespace AlgoVoi.BubbleProduction.Tests.Services;

/// <summary>Shared witnesses transport fixtures ported from the Rust support module.</summary>
internal static class WitnessFixtures
{
    public const string D1 =
        "1111111111111111111111111111111111111111111111111111111111111111";

    public const string D2 =
        "2222222222222222222222222222222222222222222222222222222222222222";

    public static string FixturePath(string name) => Fixtures.FixtureDir("tls", name);

    public static byte[] FixtureBytes(string name) => File.ReadAllBytes(FixturePath(name));

    public static HybridKeyPair WitnessKeypair()
    {
        var witness = Section("witness");
        return HybridKeyPair.FromPrivateSeeds(
            Bytes.MustHexToBytes(Str(witness, "classical_seed")),
            Bytes.MustHexToBytes(Str(witness, "pqc_seed")));
    }

    public static WitnessOptions WitnessOptions() => new()
    {
        Host = "witness.test",
        BrokerHost = "broker.test",
    };

    public static Witness NewWitness(string dir) =>
        new(WitnessKeypair(), Path.Combine(dir, "witness.json"), WitnessOptions());

    public static Dictionary<string, List<string>> Grants() => new(StringComparer.Ordinal)
    {
        ["app-a"] = new List<string>
        {
            "broker-audit",
            "stream-" + new string('a', 40),
            "other-stream",
        },
    };

    public static ITlsRevocationChecker AllowAll() => new AllowAllRevocationChecker();

    public static TlsRevocationPolicy TlsPolicy(
        string crlName,
        Action<TlsRevocationPolicyInit>? mutate = null) =>
        TransportFixtures.PolicyWith(crlName, init => mutate?.Invoke(init));

    public static CanonValue BaseRequest(string operation)
    {
        var fields = new Dictionary<string, CanonValue>(StringComparer.Ordinal)
        {
            ["schema"] = CanonValue.String(WitnessClient.WitnessRpcSchema),
            ["operation"] = CanonValue.String(operation),
            ["caller_id"] = CanonValue.String("app-a"),
            ["stream_id"] = CanonValue.String("broker-audit"),
        };
        if (operation == "anchor")
        {
            fields["sequence"] = CanonValue.Int(1);
            fields["digest"] = CanonValue.String(D1);
        }

        return CanonValue.Object(fields.Select(pair =>
            new KeyValuePair<string, CanonValue>(pair.Key, pair.Value)));
    }

    public static CanonValue WithField(CanonValue obj, string key, CanonValue value)
    {
        var pairs = obj.ObjectValue
            .Select(pair => new KeyValuePair<string, CanonValue>(pair.Key, pair.Value))
            .ToList();
        var index = pairs.FindIndex(pair => string.Equals(pair.Key, key, StringComparison.Ordinal));
        if (index >= 0)
        {
            pairs[index] = new KeyValuePair<string, CanonValue>(key, value);
        }
        else
        {
            pairs.Add(new KeyValuePair<string, CanonValue>(key, value));
        }

        return CanonValue.Object(pairs);
    }

    public static byte[] CanonicalBytes(CanonValue value) => Canon.CanonicalBytes(value);

    public static byte[] ResponseForReceipt(CanonValue receipt)
    {
        var response = CanonValue.Object(
            ("schema", CanonValue.String(WitnessClient.WitnessRpcSchema)),
            ("ok", CanonValue.Bool(true)),
            ("receipt", receipt));
        var bytes = Canon.CanonicalBytes(response);
        var data = new byte[bytes.Length + 1];
        bytes.CopyTo(data, 0);
        data[^1] = 0x0a;
        return data;
    }

    public static WitnessClientOptions ClientOptions(KeyDirectory keys, HybridPublicKey publicKey) => new()
    {
        ServerName = null,
        CaFile = FixturePath("ca.pem"),
        CertFile = FixturePath("client.pem"),
        KeyFile = keys.KeyPath("client.key"),
        AnchorPublic = publicKey,
        CallerId = "app-a",
        Timeout = null,
        Revocation = AllowAll(),
    };

    public static WitnessClient MakeClient(
        int port,
        KeyDirectory keys,
        HybridPublicKey publicKey,
        Action<WitnessClientOptions>? mutate = null)
    {
        var options = ClientOptions(keys, publicKey);
        mutate?.Invoke(options);
        return new WitnessClient("127.0.0.1", port, options);
    }

    public static WitnessTlsServerOptions ServerOptions(KeyDirectory keys) => new()
    {
        CertFile = FixturePath("server.pem"),
        KeyFile = keys.KeyPath("server.key"),
        ClientCaFile = FixturePath("ca.pem"),
        AllowedCallers = new List<string> { "app-a" },
        StreamGrants = Grants(),
        MaxRequestBytes = null,
        RequestTimeout = 5.0,
        MaxConnections = 16,
        Revocation = AllowAll(),
    };

    public static RunningWitness StartServer(
        string dir,
        KeyDirectory keys,
        Action<WitnessTlsServerOptions>? mutate = null)
    {
        var witness = NewWitness(dir);
        var publicKey = witness.Public;
        var options = ServerOptions(keys);
        mutate?.Invoke(options);
        var server = new WitnessTlsServer(witness, "127.0.0.1", 0, options);
        server.Start();
        var port = server.Port;
        return new RunningWitness
        {
            Server = server,
            Port = port,
            Public = publicKey,
        };
    }

    public static byte[] RawTlsAttempt(
        int port,
        byte[] payload,
        KeyDirectory keys,
        RawTlsOptions? options = null)
    {
        options ??= new RawTlsOptions();
        X509Certificate2? certificate = null;
        try
        {
            using var tcp = new TcpClient();
            tcp.Connect(IPAddress.Loopback, port);
            if (!options.NoCert)
            {
                var certName = options.CertName ?? "client.pem";
                var keyName = options.KeyName ?? "client.key";
                certificate = TlsMaterialAccess.LoadClientCertificate(
                    FixtureBytes(certName),
                    File.ReadAllBytes(keys.KeyPath(keyName)));
            }

            using var ssl = new SslStream(tcp.GetStream(), false, (_, _, _, _) => true);
            var clientOptions = new SslClientAuthenticationOptions
            {
                TargetHost = "127.0.0.1",
                EnabledSslProtocols = options.Versions,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                AllowTlsResume = false,
            };
            if (certificate is not null)
            {
                clientOptions.ClientCertificates = new X509CertificateCollection { certificate };
            }

            try
            {
                ssl.AuthenticateAsClient(clientOptions);
            }
            catch (Exception)
            {
                return [];
            }

            if (payload.Length > 0)
            {
                var wire = payload.ToList();
                if (!options.Terminate && wire[^1] != 0x0a)
                {
                    wire.Add(0x0a);
                }

                try
                {
                    if (options.TrickleMs is { } delay)
                    {
                        foreach (var item in wire)
                        {
                            ssl.Write([item], 0, 1);
                            ssl.Flush();
                            Thread.Sleep(delay);
                        }
                    }
                    else
                    {
                        var data = wire.ToArray();
                        ssl.Write(data, 0, data.Length);
                        ssl.Flush();
                    }
                }
                catch (Exception)
                {
                    return [];
                }
            }

            tcp.GetStream().ReadTimeout = options.TimeoutMs;
            var output = new List<byte>();
            var buffer = new byte[4096];
            while (true)
            {
                int count;
                try
                {
                    count = ssl.Read(buffer, 0, buffer.Length);
                }
                catch (Exception)
                {
                    break;
                }

                if (count == 0)
                {
                    break;
                }

                output.AddRange(buffer.AsSpan(0, count).ToArray());
            }

            return output.ToArray();
        }
        catch (Exception)
        {
            return [];
        }
        finally
        {
            if (certificate is not null)
            {
                TlsMaterialAccess.Release(certificate);
                certificate.Dispose();
            }
        }
    }

    public static SslProtocols? RawHandshake(
        int port,
        string? certName,
        string? keyName,
        KeyDirectory keys,
        SslProtocols versions,
        int timeoutMs = 4000)
    {
        X509Certificate2? certificate = null;
        try
        {
            using var tcp = new TcpClient();
            var connect = tcp.ConnectAsync(IPAddress.Loopback, port);
            if (!connect.Wait(timeoutMs))
            {
                return null;
            }

            var stream = tcp.GetStream();
            stream.ReadTimeout = timeoutMs;
            stream.WriteTimeout = timeoutMs;
            if (certName is not null && keyName is not null)
            {
                certificate = TlsMaterialAccess.LoadClientCertificate(
                    FixtureBytes(certName),
                    File.ReadAllBytes(keys.KeyPath(keyName)));
            }

            using var ssl = new SslStream(stream, false, (_, _, _, _) => true);
            var options = new SslClientAuthenticationOptions
            {
                TargetHost = "127.0.0.1",
                EnabledSslProtocols = versions,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                AllowTlsResume = false,
            };
            if (certificate is not null)
            {
                options.ClientCertificates = new X509CertificateCollection { certificate };
            }

            try
            {
                ssl.AuthenticateAsClient(options);
                return ssl.SslProtocol;
            }
            catch (Exception)
            {
                return null;
            }
        }
        catch (Exception)
        {
            return null;
        }
        finally
        {
            if (certificate is not null)
            {
                TlsMaterialAccess.Release(certificate);
                certificate.Dispose();
            }
        }
    }

    public static int OneShotServer(
        byte[] response,
        KeyDirectory keys,
        OneShotOptions? options = null)
    {
        options ??= new OneShotOptions();
        var certPem = FixtureBytes(options.CertFile);
        var keyPem = File.ReadAllBytes(keys.KeyPath(options.KeyFile));
        var serverCertificate = TlsMaterialAccess.LoadServerCertificate(certPem, keyPem);
        var context = SslStreamCertificateContext.Create(serverCertificate, null, offline: true);
        var versions = options.Tls12Only ? SslProtocols.Tls12 : SslProtocols.Tls13;
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        _ = Task.Run(() =>
        {
            try
            {
                using var client = listener.AcceptTcpClient();
                try
                {
                    listener.Stop();
                }
                catch (Exception)
                {
                }

                var stream = client.GetStream();
                stream.ReadTimeout = 5000;
                stream.WriteTimeout = 5000;
                using var ssl = new SslStream(stream, false);
                var serverOptions = new SslServerAuthenticationOptions
                {
                    ServerCertificateContext = context,
                    ClientCertificateRequired = true,
                    EnabledSslProtocols = versions,
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                    AllowTlsResume = false,
                    RemoteCertificateValidationCallback = (_, certificate, _, _) =>
                        certificate is not null,
                };
                try
                {
                    ssl.AuthenticateAsServer(serverOptions);
                }
                catch (Exception)
                {
                    return;
                }

                var buffer = new byte[4096];
                var data = new List<byte>();
                var deadline = DateTime.UtcNow.AddSeconds(5);
                while (DateTime.UtcNow < deadline)
                {
                    int count;
                    try
                    {
                        count = ssl.Read(buffer, 0, buffer.Length);
                    }
                    catch (Exception)
                    {
                        break;
                    }

                    if (count == 0)
                    {
                        break;
                    }

                    data.AddRange(buffer.AsSpan(0, count).ToArray());
                    if (data.Contains((byte)0x0a))
                    {
                        break;
                    }
                }

                if (options.Silent)
                {
                    Thread.Sleep(6000);
                    return;
                }

                if (response.Length > 0)
                {
                    try
                    {
                        ssl.Write(response, 0, response.Length);
                        ssl.Flush();
                    }
                    catch (Exception)
                    {
                        return;
                    }
                }

                try
                {
                    ssl.ShutdownAsync().Wait(1000);
                }
                catch (Exception)
                {
                }
            }
            catch (Exception)
            {
            }
            finally
            {
                try
                {
                    TlsMaterialAccess.Release(serverCertificate);
                    serverCertificate.Dispose();
                }
                catch (Exception)
                {
                }
            }
        });
        return port;
    }
}

/// <summary>Accepts every peer certificate; matches the Rust <c>allow_all</c> checker.</summary>
internal sealed class AllowAllRevocationChecker : ITlsRevocationChecker
{
    public void CheckPeerCertificate(byte[] derCert, TimeSpan? timeout)
    {
    }
}

/// <summary>Options for <see cref="WitnessFixtures.OneShotServer"/>.</summary>
internal sealed class OneShotOptions
{
    public string CertFile { get; set; } = "server.pem";

    public string KeyFile { get; set; } = "server.key";

    public bool Tls12Only { get; set; }

    public bool Silent { get; set; }
}

/// <summary>Options for <see cref="WitnessFixtures.RawTlsAttempt"/>.</summary>
internal sealed class RawTlsOptions
{
    public string? CertName { get; set; }

    public string? KeyName { get; set; }

    public bool NoCert { get; set; }

    public int TimeoutMs { get; set; } = 4000;

    public bool Terminate { get; set; }

    public int? TrickleMs { get; set; }

    public SslProtocols Versions { get; set; } = SslProtocols.Tls13;
}

/// <summary>A started witness TLS server plus its bound port and anchor key.</summary>
internal sealed class RunningWitness : IDisposable
{
    public required WitnessTlsServer Server { get; init; }

    public required int Port { get; init; }

    public required HybridPublicKey Public { get; init; }

    public void Stop() => Server.Stop();

    public void Dispose()
    {
        try
        {
            Server.Dispose();
        }
        catch (Exception)
        {
        }
    }
}
