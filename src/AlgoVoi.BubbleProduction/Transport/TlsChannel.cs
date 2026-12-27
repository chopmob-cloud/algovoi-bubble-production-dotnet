using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace AlgoVoi.BubbleProduction.Transport;

/// <summary>Raised when TLS channel configuration or an exchange fails.</summary>
public sealed class TlsChannelException : Exception
{
    /// <summary>Constructs a TLS channel refusal with a reference-taxonomy message.</summary>
    public TlsChannelException(string message) : base(message)
    {
    }

    /// <summary>The refusal message.</summary>
    public override string Message => base.Message;
}

/// <summary>Configures one bounded TLS 1.3 mutual-auth exchange.</summary>
public sealed class TlsClientChannelConfig
{
    /// <summary>Peer host to connect to.</summary>
    public string Host { get; set; } = string.Empty;

    /// <summary>Peer port.</summary>
    public int Port { get; set; }

    /// <summary>Expected peer server name (hostname/IP for certificate verification).</summary>
    public string ServerName { get; set; } = string.Empty;

    /// <summary>Trusted CA certificate PEM file.</summary>
    public string CaFile { get; set; } = string.Empty;

    /// <summary>Client certificate chain PEM file.</summary>
    public string CertFile { get; set; } = string.Empty;

    /// <summary>Client private key PEM file.</summary>
    public string KeyFile { get; set; } = string.Empty;

    /// <summary>Total exchange timeout in seconds.</summary>
    public double Timeout { get; set; }

    /// <summary>Maximum response bytes.</summary>
    public int MaxResponseBytes { get; set; }

    /// <summary>Whether to stop reading at the first newline byte.</summary>
    public bool StopAtNewline { get; set; }
}

/// <summary>
/// Shared TLS 1.3 mutual-authentication channel used by the broker and
/// witness transports. Every exchange negotiates TLS 1.3 only, verifies the
/// peer certificate against the configured CA bundle, runs the mandatory
/// revocation checker after the handshake and before any payload is written,
/// and bounds both the total time and the response bytes.
/// </summary>
public static class TlsChannel
{
    /// <summary>Verifies that the PEM private key matches the first PEM certificate.</summary>
    public static void AssertCertKeyMatch(byte[] certPem, byte[] keyPem)
    {
        try
        {
            TlsDer.AssertCertKeyMatch(certPem, keyPem);
        }
        catch (DerException)
        {
            throw new TlsChannelException("private key does not match certificate");
        }
    }

    /// <summary>
    /// Opens a TLS 1.3 mutual-auth connection, checks the peer certificate
    /// against revocation, writes <paramref name="payload"/> and returns the
    /// bounded response bytes.
    /// </summary>
    public static byte[] Exchange(
        TlsClientChannelConfig config,
        byte[] payload,
        ITlsRevocationChecker revocation)
    {
        ArgumentNullException.ThrowIfNull(config);
        ArgumentNullException.ThrowIfNull(payload);
        ArgumentNullException.ThrowIfNull(revocation);

        if (double.IsNaN(config.Timeout) || double.IsInfinity(config.Timeout) || config.Timeout <= 0.0)
        {
            throw new TlsChannelException("TLS deadline exceeded");
        }

        if (config.Timeout > TlsDer.MaxTimeoutSeconds)
        {
            throw new TlsChannelException("TLS deadline exceeded");
        }

        var deadline = TlsDeadline.After(config.Timeout);
        if (deadline.Expired)
        {
            throw new TlsChannelException("TLS deadline exceeded");
        }

        var material = TlsMaterial.LoadClientMaterial(config.CaFile, config.CertFile, config.KeyFile);
        var tcp = new TcpClient();
        try
        {
            Task connectTask;
            try
            {
                connectTask = tcp.ConnectAsync(config.Host, config.Port);
            }
            catch (Exception)
            {
                throw new TlsChannelException("TLS handshake failed");
            }

            bool completed;
            try
            {
                completed = connectTask.Wait(Math.Max(1, deadline.RemainingMilliseconds()));
            }
            catch (Exception)
            {
                if (deadline.Expired)
                {
                    throw new TlsChannelException("TLS deadline exceeded");
                }

                throw new TlsChannelException("TLS handshake failed");
            }

            if (!completed)
            {
                throw new TlsChannelException("TLS deadline exceeded");
            }

            var deadlineStream = new DeadlineStream(tcp.GetStream(), deadline);
            using var ssl = new SslStream(deadlineStream, leaveInnerStreamOpen: false);
            var serverName = string.IsNullOrEmpty(config.ServerName) ? config.Host : config.ServerName;
            var options = new SslClientAuthenticationOptions
            {
                TargetHost = serverName,
                ClientCertificates = new X509CertificateCollection { material.LeafCertificate },
                EnabledSslProtocols = SslProtocols.Tls13,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                AllowTlsResume = false,
                AllowRenegotiation = false,
                RemoteCertificateValidationCallback = (_, certificate, _, errors) =>
                    TlsMaterial.Validate(
                        certificate as X509Certificate2,
                        material.Roots,
                        clientAuth: false,
                        errors.HasFlag(SslPolicyErrors.RemoteCertificateNameMismatch)),
            };
            try
            {
                ssl.AuthenticateAsClient(options);
            }
            catch (Exception)
            {
                if (deadline.Expired)
                {
                    throw new TlsChannelException("TLS deadline exceeded");
                }

                throw new TlsChannelException("TLS handshake failed");
            }

            var peer = ssl.RemoteCertificate as X509Certificate2;
            if (peer is null)
            {
                throw new TlsChannelException("TLS peer certificate is missing");
            }

            TlsChannelException DeadlineExceeded() => new("TLS deadline exceeded");
            TlsChannelException ExchangeFailed() => new("TLS exchange failed");

            if (deadline.Expired)
            {
                throw DeadlineExceeded();
            }

            try
            {
                revocation.CheckPeerCertificate(peer.RawData, deadline.Remaining());
            }
            catch (Exception)
            {
                throw ExchangeFailed();
            }

            if (payload.Length > 0)
            {
                try
                {
                    ssl.Write(payload, 0, payload.Length);
                    ssl.Flush();
                }
                catch (Exception)
                {
                    if (deadline.Expired)
                    {
                        throw DeadlineExceeded();
                    }

                    throw ExchangeFailed();
                }
            }

            var response = new List<byte>();
            var buffer = new byte[4096];
            while (true)
            {
                if (deadline.Expired)
                {
                    throw DeadlineExceeded();
                }

                int count;
                try
                {
                    count = ssl.Read(buffer, 0, buffer.Length);
                }
                catch (Exception)
                {
                    if (deadline.Expired)
                    {
                        throw DeadlineExceeded();
                    }

                    throw ExchangeFailed();
                }

                if (count == 0)
                {
                    break;
                }

                response.AddRange(buffer.AsSpan(0, count).ToArray());
                if (config.StopAtNewline && buffer.AsSpan(0, count).IndexOf((byte)0x0a) >= 0)
                {
                    return response.ToArray();
                }

                if (response.Count > config.MaxResponseBytes)
                {
                    return response.ToArray();
                }
            }

            return response.ToArray();
        }
        finally
        {
            tcp.Dispose();
            material.Release();
        }
    }

    /// <summary>
    /// Returns the single commonName of a DER certificate, or <c>null</c> when
    /// the subject has zero or several commonName attributes.
    /// </summary>
    public static string? CommonNameFromDer(byte[] der)
    {
        ArgumentNullException.ThrowIfNull(der);
        TlsCertificateInfo info;
        try
        {
            info = TlsDer.ParseCertificate(der);
        }
        catch (DerException)
        {
            return null;
        }

        var value = new CommonNameReader(info.SubjectDer);
        return value.Read();
    }

    private sealed class CommonNameReader
    {
        private readonly byte[] _subjectDer;
        private readonly List<string> _names = [];

        public CommonNameReader(byte[] subjectDer)
        {
            _subjectDer = subjectDer;
        }

        public string? Read()
        {
            if (!ReadSubject())
            {
                return null;
            }

            if (_names.Count != 1 || _names[0].Length == 0)
            {
                return null;
            }

            return _names[0];
        }

        private bool ReadSubject()
        {
            try
            {
                var root = TlsDer.ReadNode(_subjectDer, 0, _subjectDer.Length);
                if (root.Tag != 0x30)
                {
                    return false;
                }

                foreach (var rdn in TlsDer.Children(_subjectDer, root))
                {
                    if (rdn.Tag != 0x31)
                    {
                        return false;
                    }

                    foreach (var atv in TlsDer.Children(_subjectDer, rdn))
                    {
                        if (atv.Tag != 0x30)
                        {
                            return false;
                        }

                        var fields = TlsDer.Children(_subjectDer, atv);
                        if (fields.Count != 2)
                        {
                            return false;
                        }

                        var oid = TlsDer.DecodeOid(_subjectDer, fields[0]);
                        if (oid != "2.5.4.3")
                        {
                            continue;
                        }

                        var valueNode = fields[1];
                        var text = DecodeDirectoryString(
                            valueNode.Tag,
                            _subjectDer.AsSpan(valueNode.ContentStart, valueNode.End - valueNode.ContentStart).ToArray());
                        if (text is null)
                        {
                            return false;
                        }

                        _names.Add(text);
                    }
                }

                return true;
            }
            catch (DerException)
            {
                return false;
            }
        }
    }

    private static string? DecodeDirectoryString(byte tag, byte[] raw)
    {
        try
        {
            switch (tag)
            {
                case 0x0c:
                case 0x13:
                case 0x16:
                    return new UTF8Encoding(false, true).GetString(raw);
                case 0x14:
                    return new string(raw.Select(octet => (char)octet).ToArray());
                case 0x1e:
                {
                    if (raw.Length % 2 != 0)
                    {
                        return null;
                    }

                    return new UnicodeEncoding(bigEndian: true, byteOrderMark: false, throwOnInvalidBytes: false)
                        .GetString(raw);
                }

                case 0x1c:
                {
                    if (raw.Length % 4 != 0)
                    {
                        return null;
                    }

                    var builder = new StringBuilder();
                    for (var index = 0; index < raw.Length; index += 4)
                    {
                        var code = ((uint)raw[index] << 24)
                            | ((uint)raw[index + 1] << 16)
                            | ((uint)raw[index + 2] << 8)
                            | raw[index + 3];
                        if (code > 0x10ffff)
                        {
                            return null;
                        }

                        if (code is >= 0xd800 and <= 0xdfff)
                        {
                            builder.Append('\ufffd');
                        }
                        else
                        {
                            builder.Append(char.ConvertFromUtf32((int)code));
                        }
                    }

                    return builder.ToString();
                }

                default:
                    return null;
            }
        }
        catch (DecoderFallbackException)
        {
            return null;
        }
    }
}

/// <summary>Loaded TLS material shared by the channel and the broker transport.</summary>
internal sealed class TlsClientMaterial
{
    private int _released;

    internal TlsClientMaterial(X509Certificate2 leafCertificate, X509Certificate2Collection roots)
    {
        LeafCertificate = leafCertificate;
        Roots = roots;
    }

    public X509Certificate2 LeafCertificate { get; }

    public X509Certificate2Collection Roots { get; }

    public void Release()
    {
        if (Interlocked.Exchange(ref _released, 1) != 0)
        {
            return;
        }

        TlsMaterial.Release(LeafCertificate);
        LeafCertificate.Dispose();
    }
}

/// <summary>Platform certificate loading and chain validation helpers.</summary>
internal static class TlsMaterial
{
    public static TlsClientMaterial LoadClientMaterial(string caFile, string certFile, string keyFile)
    {
        try
        {
            var caPem = File.ReadAllBytes(caFile);
            var certPem = File.ReadAllBytes(certFile);
            var keyPem = File.ReadAllBytes(keyFile);
            var roots = LoadRoots(caPem);
            var leaf = LoadClientCertificate(certPem, keyPem);
            return new TlsClientMaterial(leaf, roots);
        }
        catch (TlsChannelException)
        {
            throw new TlsChannelException("TLS client configuration failed");
        }
        catch (DerException)
        {
            throw new TlsChannelException("TLS client configuration failed");
        }
        catch (CryptographicException)
        {
            throw new TlsChannelException("TLS client configuration failed");
        }
        catch (Exception)
        {
            throw new TlsChannelException("TLS client configuration failed");
        }
    }

    public static X509Certificate2Collection LoadRoots(byte[] caPem)
    {
        var certs = TlsDer.LoadCertificatesPem(caPem);
        var roots = new X509Certificate2Collection();
        foreach (var der in certs)
        {
            roots.Add(X509CertificateLoader.LoadCertificate(der));
        }

        if (roots.Count == 0)
        {
            throw new DerException("root certificate PEM has no valid certificates");
        }

        return roots;
    }

    public static X509Certificate2 LoadClientCertificate(byte[] certPem, byte[] keyPem)
    {
        TlsDer.AssertCertKeyMatch(certPem, keyPem);
        return LoadCertificate(Encoding.UTF8.GetString(certPem), Encoding.UTF8.GetString(keyPem));
    }

    public static X509Certificate2 LoadServerCertificate(byte[] certPem, byte[] keyPem)
    {
        TlsDer.AssertCertKeyMatch(certPem, keyPem);
        return LoadCertificate(Encoding.UTF8.GetString(certPem), Encoding.UTF8.GetString(keyPem));
    }

    private static X509Certificate2 LoadCertificate(string certText, string keyText)
    {
        if (!OperatingSystem.IsWindows())
        {
            return X509Certificate2.CreateFromPem(certText, keyText);
        }

        // Windows Schannel refuses ephemeral keys for TLS 1.3 credentials, so
        // the key is materialised as a persisted user key before use.
        using var ephemeral = X509Certificate2.CreateFromPem(certText, keyText);
        var pfx = ephemeral.Export(X509ContentType.Pfx, string.Empty);
        return X509CertificateLoader.LoadPkcs12(
            pfx,
            string.Empty,
            X509KeyStorageFlags.Exportable | X509KeyStorageFlags.PersistKeySet | X509KeyStorageFlags.UserKeySet);
    }

    public static bool Validate(
        X509Certificate2? cert,
        X509Certificate2Collection roots,
        bool clientAuth,
        bool nameMismatch)
    {
        if (cert is null || nameMismatch)
        {
            return false;
        }

        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.CustomTrustStore.AddRange(roots);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.ApplicationPolicy.Add(
            new Oid(clientAuth ? "1.3.6.1.5.5.7.3.2" : "1.3.6.1.5.5.7.3.1"));
        try
        {
            return chain.Build(cert);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    public static void Release(X509Certificate2? cert)
    {
        if (cert is null || !OperatingSystem.IsWindows())
        {
            return;
        }

        try
        {
            using var ecdsa = cert.GetECDsaPrivateKey();
            if (ecdsa is ECDsaCng ecdsaCng)
            {
                ecdsaCng.Key.Delete();
                return;
            }

            using var rsa = cert.GetRSAPrivateKey();
            if (rsa is RSACng rsaCng)
            {
                rsaCng.Key.Delete();
            }
        }
        catch (Exception)
        {
            // Best-effort cleanup of the persisted key container.
        }
    }
}
