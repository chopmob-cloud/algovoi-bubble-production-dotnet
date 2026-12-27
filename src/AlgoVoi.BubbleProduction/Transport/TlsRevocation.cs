using System.Globalization;
using System.Net.Security;
using System.Net.Sockets;
using System.Numerics;
using System.Security.Authentication;
using System.Text;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using BcBigInteger = Org.BouncyCastle.Math.BigInteger;

namespace AlgoVoi.BubbleProduction.Transport;

/// <summary>Raised when revocation policy configuration or a peer check fails.</summary>
public sealed class TlsRevocationException : Exception
{
    /// <summary>Constructs a revocation refusal with a reference-taxonomy message.</summary>
    public TlsRevocationException(string message) : base(message)
    {
    }

    /// <summary>The refusal message.</summary>
    public override string Message => base.Message;
}

/// <summary>A clock callback used by the revocation policy; <c>null</c> fails closed.</summary>
public delegate DateTimeOffset? RevocationClock();

/// <summary>Checks a DER peer certificate against a revocation policy.</summary>
public interface ITlsRevocationChecker
{
    /// <summary>
    /// Validates a DER peer certificate, optionally bounded by a caller
    /// deadline. A zero timeout is treated as no caller deadline.
    /// </summary>
    void CheckPeerCertificate(byte[] derCert, TimeSpan? timeout);
}

/// <summary>Configures <see cref="TlsRevocationPolicy"/> construction.</summary>
public sealed class TlsRevocationPolicyInit
{
    /// <summary>CRL file path.</summary>
    public string CrlFile { get; set; } = string.Empty;

    /// <summary>Issuer certificate/bundle path.</summary>
    public string IssuerCertFile { get; set; } = string.Empty;

    /// <summary>Optional OCSP responder URL.</summary>
    public string? OcspUrl { get; set; }

    /// <summary>OCSP request timeout seconds; defaults to <c>2.0</c>.</summary>
    public double? OcspTimeout { get; set; }

    /// <summary>Maximum OCSP response bytes; defaults to 65536.</summary>
    public int? MaxOcspResponseBytes { get; set; }

    /// <summary>Optional policy clock.</summary>
    public Func<DateTimeOffset?>? Clock { get; set; }
}

/// <summary>Configures <see cref="TlsRevocation.ForCaFile"/>.</summary>
public sealed class TlsRevocationPolicyOptions
{
    /// <summary>Optional OCSP responder URL.</summary>
    public string? OcspUrl { get; set; }

    /// <summary>OCSP request timeout seconds; defaults to <c>2.0</c>.</summary>
    public double? OcspTimeout { get; set; }

    /// <summary>Maximum OCSP response bytes; defaults to 65536.</summary>
    public int? MaxOcspResponseBytes { get; set; }

    /// <summary>Optional policy clock.</summary>
    public Func<DateTimeOffset?>? Clock { get; set; }
}

/// <summary>Wiring helpers matching the reference revocation module.</summary>
public static class TlsRevocation
{
    /// <summary>Reference message used by witness wiring when a default policy fails.</summary>
    public const string RevocationPolicyUnavailable = "revocation policy unavailable";

    /// <summary>Derives a policy from a CA file, reading the sibling <c>&lt;ca-file&gt;.crl</c>.</summary>
    public static TlsRevocationPolicy ForCaFile(string caFile, TlsRevocationPolicyOptions? options = null) =>
        TlsRevocationPolicy.ForCaFile(caFile, options);

    /// <summary>Builds the default revocation policy for a CA file.</summary>
    public static ITlsRevocationChecker DefaultCheckerForCa(
        string caFile,
        TlsRevocationPolicyOptions? options = null) =>
        TlsRevocationPolicy.ForCaFile(caFile, options);

    /// <summary>Resolves an explicit checker or derives the default policy from <paramref name="caFile"/>.</summary>
    public static ITlsRevocationChecker ResolveChecker(
        ITlsRevocationChecker? explicitChecker,
        string caFile,
        TlsRevocationPolicyOptions? options = null) =>
        explicitChecker ?? DefaultCheckerForCa(caFile, options);

    /// <summary>
    /// Witness-compatible wiring helper: an absent policy derives the default
    /// from <paramref name="caFile"/>; failures map to the reference
    /// <c>"revocation policy unavailable"</c> message. Optional
    /// <paramref name="options"/> lets callers inject a clock or OCSP settings
    /// into the derived policy; the system clock and defaults are used when
    /// omitted.
    /// </summary>
    public static ITlsRevocationChecker WitnessRevocationForCa(
        ITlsRevocationChecker? explicitChecker,
        string caFile,
        TlsRevocationPolicyOptions? options = null)
    {
        if (explicitChecker is not null)
        {
            return explicitChecker;
        }

        try
        {
            return DefaultCheckerForCa(caFile, options);
        }
        catch (TlsRevocationException)
        {
            throw new TlsRevocationException(RevocationPolicyUnavailable);
        }
    }
}

/// <summary>Mandatory CRL check plus optional fail-closed OCSP check.</summary>
public sealed class TlsRevocationPolicy : ITlsRevocationChecker
{
    private const string OidBasicOcsp = "1.3.6.1.5.5.7.48.1.1";
    private const string OidSha256 = "2.16.840.1.101.3.4.2.1";

    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    private readonly string _crlFile;
    private readonly string _issuerCertPath;
    private readonly IReadOnlyList<TlsCertificateInfo> _issuerCerts;
    private readonly string? _ocspUrl;
    private readonly double _ocspTimeout;
    private readonly int _maxOcspBytes;
    private readonly Func<DateTimeOffset?>? _clock;

    /// <summary>Validates configuration and loads the issuer certificates.</summary>
    public TlsRevocationPolicy(TlsRevocationPolicyInit init)
    {
        ArgumentNullException.ThrowIfNull(init);
        _crlFile = RequirePath(init.CrlFile, "crl_file");
        _issuerCertPath = RequirePath(init.IssuerCertFile, "issuer_cert_file");
        _issuerCerts = LoadIssuerCerts(_issuerCertPath);
        _ocspUrl = init.OcspUrl is null ? null : RequireOcspUrl(init.OcspUrl);
        _ocspTimeout = RequireTimeout(init.OcspTimeout ?? 2.0, "ocsp_timeout");
        _maxOcspBytes = RequireSize(
            init.MaxOcspResponseBytes ?? TlsDer.MaxOcspResponseBytes,
            "max_ocsp_response_bytes",
            TlsDer.MaxOcspResponseBytes);
        _clock = init.Clock;
    }

    /// <summary>Derives the policy from a CA file, reading <c>&lt;ca-file&gt;.crl</c>.</summary>
    public static TlsRevocationPolicy ForCaFile(string caFile, TlsRevocationPolicyOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(caFile);
        var caPath = RequirePath(caFile, "ca_file");
        var resolved = options ?? new TlsRevocationPolicyOptions();
        return new TlsRevocationPolicy(new TlsRevocationPolicyInit
        {
            CrlFile = caPath + ".crl",
            IssuerCertFile = caPath,
            OcspUrl = resolved.OcspUrl,
            OcspTimeout = resolved.OcspTimeout,
            MaxOcspResponseBytes = resolved.MaxOcspResponseBytes,
            Clock = resolved.Clock,
        });
    }

    /// <summary>Encodes the DER OCSP request for <paramref name="cert"/> against <paramref name="issuer"/>.</summary>
    public static byte[] BuildOcspRequest(TlsCertificateInfo cert, TlsCertificateInfo issuer)
    {
        ArgumentNullException.ThrowIfNull(cert);
        ArgumentNullException.ThrowIfNull(issuer);
        if (cert.Der.Length == 0 || issuer.Der.Length == 0)
        {
            throw new TlsRevocationException("OCSP request is invalid");
        }

        byte[] nameHash;
        byte[] keyHash;
        byte[] request;
        try
        {
            nameHash = Sha256Digest(issuer.SubjectDer);
            keyHash = Sha256Digest(issuer.KeyBytes);
            var sha256Oid = TlsDer.EncodeOid(OidSha256);
            var sha256Alg = TlsDer.EncodeSequence(sha256Oid, [0x05, 0x00]);
            var serialNode = TlsDer.EncodeInteger(cert.Serial);
            var certId = TlsDer.EncodeSequence(
                sha256Alg,
                TlsDer.EncodeOctetString(nameHash),
                TlsDer.EncodeOctetString(keyHash),
                serialNode);
            request = certId;
            for (var index = 0; index < 4; index++)
            {
                request = TlsDer.EncodeSequence(request);
            }
        }
        catch (TlsRevocationException)
        {
            throw;
        }
        catch (Exception)
        {
            throw new TlsRevocationException("OCSP request is invalid");
        }

        return request;
    }

    /// <summary>
    /// Posts a DER OCSP request to <paramref name="rawUrl"/> and returns the
    /// bounded DER response. Every socket read/write is bounded by one
    /// absolute deadline recomputed before the operation.
    /// </summary>
    public static byte[] HttpPostOcsp(string rawUrl, byte[] body, double timeoutSeconds, int maxBytes) =>
        HttpPostOcspWithConfig(rawUrl, body, timeoutSeconds, maxBytes, null);

    internal static byte[] HttpPostOcspWithConfig(
        string rawUrl,
        byte[] body,
        double timeoutSeconds,
        int maxBytes,
        System.Security.Cryptography.X509Certificates.X509Certificate2Collection? roots)
    {
        ArgumentNullException.ThrowIfNull(rawUrl);
        ArgumentNullException.ThrowIfNull(body);
        TlsRevocationException RequestFailed() => new("OCSP request failed");
        ParsedOcspUrl parsed;
        try
        {
            parsed = ParseOcspUrl(rawUrl);
        }
        catch (TlsRevocationException)
        {
            throw RequestFailed();
        }

        if (double.IsNaN(timeoutSeconds) || double.IsInfinity(timeoutSeconds) || timeoutSeconds <= 0.0)
        {
            throw new TlsRevocationException("OCSP deadline exceeded");
        }

        if (timeoutSeconds > TlsDer.MaxTimeoutSeconds)
        {
            throw new TlsRevocationException("OCSP deadline exceeded");
        }

        var deadline = TlsDeadline.After(timeoutSeconds);
        var requestHead = Encoding.ASCII.GetBytes(
            $"POST {parsed.Target} HTTP/1.1\r\nHost: {parsed.HostHeader}\r\n"
            + "Content-Type: application/ocsp-request\r\n"
            + $"Content-Length: {body.Length}\r\n"
            + "Connection: close\r\n\r\n");
        var request = TlsDer.Concat(requestHead, body);

        TcpClient client;
        try
        {
            var remaining = deadline.Remaining();
            if (remaining <= TimeSpan.Zero)
            {
                throw RequestFailed();
            }

            client = new TcpClient();
            Task connectTask;
            try
            {
                connectTask = client.ConnectAsync(parsed.Host, parsed.Port);
            }
            catch (Exception)
            {
                client.Dispose();
                throw RequestFailed();
            }

            var completed = false;
            try
            {
                completed = connectTask.Wait(ToWaitMilliseconds(remaining));
            }
            catch (Exception)
            {
                client.Dispose();
                throw RequestFailed();
            }

            if (!completed)
            {
                client.Dispose();
                throw RequestFailed();
            }
        }
        catch (TlsRevocationException)
        {
            throw;
        }
        catch (Exception)
        {
            throw RequestFailed();
        }

        using (client)
        {
            Stream stream;
            try
            {
                var deadlineStream = new DeadlineStream(client.GetStream(), deadline);
                if (parsed.Https)
                {
                    var ssl = roots is null
                        ? new SslStream(deadlineStream, leaveInnerStreamOpen: false)
                        : new SslStream(
                            deadlineStream,
                            leaveInnerStreamOpen: false,
                            (_, certificate, _, errors) => TlsMaterial.Validate(
                                certificate as System.Security.Cryptography.X509Certificates.X509Certificate2,
                                roots,
                                clientAuth: false,
                                errors.HasFlag(SslPolicyErrors.RemoteCertificateNameMismatch)));
                    var options = new SslClientAuthenticationOptions
                    {
                        TargetHost = parsed.Host,
                        EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                        CertificateRevocationCheckMode = System.Security.Cryptography.X509Certificates.X509RevocationMode.NoCheck,
                    };
                    ssl.AuthenticateAsClient(options);
                    stream = ssl;
                }
                else
                {
                    stream = deadlineStream;
                }
            }
            catch (Exception)
            {
                throw RequestFailed();
            }

            using (stream)
            {
                try
                {
                    if (deadline.Expired)
                    {
                        throw new TlsRevocationException("OCSP deadline exceeded");
                    }

                    stream.Write(request, 0, request.Length);
                    stream.Flush();
                }
                catch (TlsRevocationException)
                {
                    throw;
                }
                catch (Exception)
                {
                    throw RequestFailed();
                }

                var chunks = new List<byte>();
                var total = 0;
                var buffer = new byte[4096];
                while (true)
                {
                    int count;
                    try
                    {
                        if (deadline.Expired)
                        {
                            throw RequestFailed();
                        }

                        count = stream.Read(buffer, 0, buffer.Length);
                    }
                    catch (TlsRevocationException)
                    {
                        throw;
                    }
                    catch (Exception)
                    {
                        throw RequestFailed();
                    }

                    if (count == 0)
                    {
                        break;
                    }

                    total = checked(total + count);
                    if (total > maxBytes + 16_384)
                    {
                        throw new TlsRevocationException("OCSP HTTP response is too large");
                    }

                    chunks.AddRange(buffer.AsSpan(0, count).ToArray());
                }

                return ParseOcspHttpResponse(chunks.ToArray(), maxBytes);
            }
        }
    }

    /// <summary>
    /// Validates a DER peer certificate with an optional caller deadline in
    /// seconds (<c>null</c> uses the policy budget).
    /// </summary>
    public void CheckPeerCertificateDer(byte[] derCert, double? timeoutSeconds = null)
    {
        if (timeoutSeconds is { } timeout)
        {
            if (double.IsNaN(timeout) || double.IsInfinity(timeout) || timeout <= 0.0)
            {
                throw new TlsRevocationException("revocation deadline must be positive and finite");
            }
        }

        if (derCert is null || derCert.Length < 1 || derCert.Length > TlsDer.MaxCertBytes)
        {
            throw new TlsRevocationException("peer certificate is missing or too large");
        }

        TlsCertificateInfo cert;
        try
        {
            cert = TlsDer.ParseCertificate(derCert);
        }
        catch (DerException)
        {
            throw new TlsRevocationException("peer certificate is malformed");
        }

        var issuerCerts = _issuerCerts
            .Where(candidate => candidate.SubjectDer.AsSpan().SequenceEqual(cert.IssuerDer))
            .ToList();
        if (issuerCerts.Count == 0)
        {
            throw new TlsRevocationException("no trusted issuer for peer certificate");
        }

        var now = NowMillis();
        CheckCrl(cert, issuerCerts, now);
        if (_ocspUrl is not null)
        {
            var budget = _ocspTimeout;
            if (timeoutSeconds is { } callerTimeout && callerTimeout < budget)
            {
                budget = callerTimeout;
            }

            CheckOcsp(cert, issuerCerts, now, _ocspUrl, budget);
        }
    }

    /// <summary>Validates a DER peer certificate with no caller deadline.</summary>
    public void CheckPeerCertificate(byte[] derCert) => CheckPeerCertificateDer(derCert, null);

    /// <summary>Validates a DER peer certificate with an optional caller deadline.</summary>
    public void CheckPeerCertificate(byte[] derCert, TimeSpan? timeout)
    {
        double? timeoutSeconds = timeout is { } duration && duration != TimeSpan.Zero
            ? duration.TotalSeconds
            : null;
        CheckPeerCertificateDer(derCert, timeoutSeconds);
    }

    private long NowMillis()
    {
        DateTimeOffset now;
        if (_clock is null)
        {
            now = DateTimeOffset.UtcNow;
        }
        else
        {
            var value = _clock();
            if (value is null)
            {
                throw new TlsRevocationException("clock returned a non-datetime value");
            }

            now = value.Value.ToUniversalTime();
        }

        return now.ToUnixTimeMilliseconds();
    }

    private void CheckCrl(TlsCertificateInfo cert, IReadOnlyList<TlsCertificateInfo> issuerCerts, long now)
    {
        var crl = LoadCrl(_crlFile);
        if (!crl.IssuerDer.AsSpan().SequenceEqual(cert.IssuerDer))
        {
            throw new TlsRevocationException("CRL issuer does not match peer certificate");
        }

        var signerFound = false;
        foreach (var issuer in issuerCerts)
        {
            if (!issuer.SubjectDer.AsSpan().SequenceEqual(crl.IssuerDer))
            {
                continue;
            }

            try
            {
                VerifySignature(issuer.PublicKey, crl.Signature, crl.TbsDer, crl.SignatureOid, "CRL");
                signerFound = true;
                break;
            }
            catch (TlsRevocationException)
            {
            }
        }

        if (!signerFound)
        {
            throw new TlsRevocationException("CRL signature or issuer is invalid");
        }

        CheckFreshness(crl.ThisUpdate.UnixMilliseconds, crl.NextUpdate?.UnixMilliseconds, now, "CRL");
        foreach (var serial in crl.Revoked)
        {
            if (serial == cert.Serial)
            {
                throw new TlsRevocationException("peer certificate is revoked");
            }
        }
    }

    private void CheckOcsp(
        TlsCertificateInfo cert,
        IReadOnlyList<TlsCertificateInfo> issuerCerts,
        long now,
        string ocspUrl,
        double budget)
    {
        TlsCertificateInfo? requestIssuer = null;
        foreach (var candidate in issuerCerts)
        {
            if (candidate.SubjectDer.AsSpan().SequenceEqual(cert.IssuerDer))
            {
                requestIssuer = candidate;
                break;
            }
        }

        if (requestIssuer is null)
        {
            throw new TlsRevocationException("no trusted issuer for OCSP request");
        }

        byte[] body;
        try
        {
            body = BuildOcspRequest(cert, requestIssuer);
        }
        catch (TlsRevocationException)
        {
            throw new TlsRevocationException("OCSP request failed");
        }

        var der = HttpPostOcsp(ocspUrl, body, budget, _maxOcspBytes);
        TlsOcspParsed parsed;
        try
        {
            parsed = ParseOcspResponse(der);
        }
        catch (DerException)
        {
            throw new TlsRevocationException("OCSP response is malformed");
        }

        if (!parsed.Successful)
        {
            throw new TlsRevocationException("OCSP response is not successful");
        }

        if (parsed.Single is null)
        {
            throw new TlsRevocationException("OCSP response is malformed");
        }

        var single = parsed.Single;
        if (single.Serial != cert.Serial)
        {
            throw new TlsRevocationException("OCSP response serial does not match");
        }

        if (!single.HasThisUpdate)
        {
            throw new TlsRevocationException("OCSP response has no validity window");
        }

        CheckFreshness(single.ThisUpdate.UnixMilliseconds, single.NextUpdate?.UnixMilliseconds, now, "OCSP response");
        var verified = false;
        foreach (var candidate in issuerCerts)
        {
            if (!candidate.SubjectDer.AsSpan().SequenceEqual(cert.IssuerDer))
            {
                continue;
            }

            try
            {
                VerifySignature(candidate.PublicKey, parsed.Signature, parsed.TbsDer, parsed.SignatureOid, "OCSP responder");
                verified = true;
                break;
            }
            catch (TlsRevocationException)
            {
            }
        }

        if (!verified)
        {
            throw new TlsRevocationException("OCSP responder signature is invalid");
        }

        switch (single.Status)
        {
            case "good":
                return;
            case "revoked":
                throw new TlsRevocationException("peer certificate is revoked");
            case "unknown":
                throw new TlsRevocationException("OCSP certificate status is unknown");
            default:
                throw new TlsRevocationException("OCSP certificate status is invalid");
        }
    }

    private static void CheckFreshness(long thisUpdate, long? nextUpdate, long now, string label)
    {
        var skew = now + (long)(TlsDer.MaxClockSkewSeconds * 1000.0);
        if (thisUpdate > skew)
        {
            throw new TlsRevocationException($"{label} is not yet valid");
        }

        if (nextUpdate is null)
        {
            throw new TlsRevocationException($"{label} has no next-update time");
        }

        if (nextUpdate.Value < now)
        {
            throw new TlsRevocationException($"{label} is stale");
        }
    }

    private static string RequirePath(string? value, string name)
    {
        if (string.IsNullOrEmpty(value) || !File.Exists(value))
        {
            throw new TlsRevocationException($"{name} must name an existing file");
        }

        return value;
    }

    private static double RequireTimeout(double value, string name)
    {
        if (double.IsNaN(value) || double.IsInfinity(value) || value <= 0.0)
        {
            throw new TlsRevocationException($"{name} must be a positive finite number");
        }

        if (value > TlsDer.MaxTimeoutSeconds)
        {
            throw new TlsRevocationException($"{name} must not exceed 31536000 seconds");
        }

        return value;
    }

    private static int RequireSize(int value, string name, int upper)
    {
        if (value < 1 || value > upper)
        {
            throw new TlsRevocationException($"{name} is out of range");
        }

        return value;
    }

    private static string RequireOcspUrl(string raw)
    {
        ParseOcspUrl(raw);
        return raw;
    }

    private sealed record ParsedOcspUrl(
        bool Https,
        string Host,
        string HostHeader,
        int Port,
        string Target);

    private static ParsedOcspUrl ParseOcspUrl(string raw)
    {
        TlsRevocationException Bad() => new("ocsp_url must be a bounded HTTP(S) URL");
        if (raw.Length == 0
            || raw.Length > 2048
            || raw.Any(character => character <= 0x20 || character == 0x7f))
        {
            throw Bad();
        }

        var schemeSeparator = raw.IndexOf("://", StringComparison.Ordinal);
        if (schemeSeparator < 0)
        {
            throw Bad();
        }

        var scheme = raw[..schemeSeparator];
        bool https;
        if (string.Equals(scheme, "https", StringComparison.OrdinalIgnoreCase))
        {
            https = true;
        }
        else if (string.Equals(scheme, "http", StringComparison.OrdinalIgnoreCase))
        {
            https = false;
        }
        else
        {
            throw Bad();
        }

        var rest = raw[(schemeSeparator + 3)..];
        var authorityEnd = rest.IndexOfAny(['/', '?', '#']);
        if (authorityEnd < 0)
        {
            authorityEnd = rest.Length;
        }

        var authority = rest[..authorityEnd];
        if (authority.Length == 0)
        {
            throw Bad();
        }

        if (authority.Contains('@'))
        {
            throw new TlsRevocationException("ocsp_url must not contain credentials");
        }

        string host;
        string? portText;
        if (authority.StartsWith('['))
        {
            var afterBracket = authority[1..];
            var close = afterBracket.IndexOf(']');
            if (close < 0)
            {
                throw Bad();
            }

            host = afterBracket[..close];
            if (host.Length == 0
                || !System.Net.IPAddress.TryParse(host, out var address)
                || address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetworkV6)
            {
                throw Bad();
            }

            var tail = afterBracket[(close + 1)..];
            if (tail.Length == 0)
            {
                portText = null;
            }
            else if (tail.StartsWith(':'))
            {
                portText = tail[1..];
            }
            else
            {
                throw Bad();
            }
        }
        else if (authority.Count(character => character == ':') > 1)
        {
            throw Bad();
        }
        else
        {
            var colon = authority.LastIndexOf(':');
            if (colon >= 0)
            {
                host = authority[..colon];
                if (host.Length == 0)
                {
                    throw Bad();
                }

                portText = authority[(colon + 1)..];
            }
            else
            {
                host = authority;
                portText = null;
            }
        }

        if (host.Length == 0 || host.Any(char.IsWhiteSpace))
        {
            throw Bad();
        }

        int port;
        if (portText is not null)
        {
            if (portText.Length == 0 || !portText.All(character => character is >= '0' and <= '9'))
            {
                throw Bad();
            }

            if (!int.TryParse(portText, NumberStyles.None, CultureInfo.InvariantCulture, out port)
                || port < 1
                || port > 65535)
            {
                throw Bad();
            }
        }
        else
        {
            port = https ? 443 : 80;
        }

        var pathTail = rest[authorityEnd..];
        var hashIndex = pathTail.IndexOf('#');
        var beforeFragment = hashIndex >= 0 ? pathTail[..hashIndex] : pathTail;
        string target;
        if (beforeFragment.Length == 0)
        {
            target = "/";
        }
        else if (beforeFragment.StartsWith('?'))
        {
            target = "/" + beforeFragment;
        }
        else
        {
            target = beforeFragment;
        }

        return new ParsedOcspUrl(https, host, authority, port, target);
    }

    private static IReadOnlyList<TlsCertificateInfo> LoadIssuerCerts(string path)
    {
        byte[] data;
        try
        {
            data = File.ReadAllBytes(path);
        }
        catch (Exception)
        {
            throw new TlsRevocationException("issuer certificate file is unreadable");
        }

        TlsRevocationException Invalid() => new("issuer certificate file is invalid");
        var begin = Encoding.ASCII.GetBytes("-----BEGIN CERTIFICATE-----");
        var end = Encoding.ASCII.GetBytes("-----END CERTIFICATE-----");
        var blocks = new List<byte[]>();
        var offset = 0;
        while (true)
        {
            var start = TlsDer.FindSubslice(data, begin, offset);
            if (start < 0)
            {
                break;
            }

            var after = start + begin.Length;
            var endRelative = TlsDer.FindSubslice(data, end, after);
            if (endRelative < 0)
            {
                break;
            }

            var stop = endRelative + end.Length;
            blocks.Add(data.AsSpan(start, stop - start).ToArray());
            offset = stop;
        }

        var result = new List<TlsCertificateInfo>();
        try
        {
            if (blocks.Count > 0)
            {
                foreach (var block in blocks)
                {
                    var der = TlsDer.PemToDer(block, "CERTIFICATE") ?? throw Invalid();
                    result.Add(TlsDer.ParseCertificate(der));
                }
            }
            else
            {
                result.Add(TlsDer.ParseCertificate(data));
            }
        }
        catch (TlsRevocationException)
        {
            throw;
        }
        catch (Exception)
        {
            throw Invalid();
        }

        if (result.Count == 0)
        {
            throw Invalid();
        }

        return result;
    }

    private sealed record TlsCrlInfo(
        byte[] IssuerDer,
        DerTime ThisUpdate,
        DerTime? NextUpdate,
        IReadOnlyList<BigInteger> Revoked,
        byte[] TbsDer,
        byte[] Signature,
        string SignatureOid);

    private static TlsCrlInfo LoadCrl(string crlFile)
    {
        byte[] data;
        try
        {
            data = File.ReadAllBytes(crlFile);
        }
        catch (Exception)
        {
            throw new TlsRevocationException("CRL file is missing or unreadable");
        }

        if (data.Length == 0 || data.Length > TlsDer.MaxCrlBytes)
        {
            throw new TlsRevocationException("CRL file is missing or unreadable");
        }

        var der = TlsDer.PemToDer(data, "X509 CRL") ?? data;
        try
        {
            return ParseCrl(der);
        }
        catch (DerException)
        {
            throw new TlsRevocationException("CRL is malformed");
        }
    }

    private static TlsCrlInfo ParseCrl(byte[] der)
    {
        var root = TlsDer.ReadNode(der, 0, der.Length);
        if (root.Tag != 0x30 || root.End != der.Length)
        {
            throw new DerException("CRL is not a single SEQUENCE");
        }

        var top = TlsDer.Children(der, root);
        if (top.Count != 3)
        {
            throw new DerException("CRL shape");
        }

        var tbs = top[0];
        if (tbs.Tag != 0x30)
        {
            throw new DerException("tbsCertList shape");
        }

        var tbsFields = TlsDer.Children(der, tbs);
        var index = tbsFields.Count > 0 && tbsFields[0].Tag == 0x02 ? 1 : 0;
        if (index + 2 >= tbsFields.Count)
        {
            throw new DerException("tbsCertList fields");
        }

        var issuerNode = tbsFields[index + 1];
        var thisUpdateNode = tbsFields[index + 2];
        if (issuerNode.Tag != 0x30)
        {
            throw new DerException("CRL issuer");
        }

        var thisUpdate = TlsDer.ParseTime(der, thisUpdateNode);
        var cursor = index + 3;
        DerTime? nextUpdate = null;
        if (cursor < tbsFields.Count)
        {
            var node = tbsFields[cursor];
            if (node.Tag == 0x17 || node.Tag == 0x18)
            {
                nextUpdate = TlsDer.ParseTime(der, node);
                cursor++;
            }
        }

        var revoked = new List<BigInteger>();
        if (cursor < tbsFields.Count)
        {
            var node = tbsFields[cursor];
            if (node.Tag == 0x30)
            {
                var entries = TlsDer.Children(der, node);
                foreach (var entry in entries)
                {
                    if (entry.Tag != 0x30)
                    {
                        throw new DerException("revoked entry shape");
                    }

                    var entryFields = TlsDer.Children(der, entry);
                    if (entryFields.Count == 0)
                    {
                        throw new DerException("revoked entry serial");
                    }

                    var serialNode = entryFields[0];
                    if (serialNode.Tag != 0x02)
                    {
                        throw new DerException("revoked entry serial");
                    }

                    revoked.Add(TlsDer.DecodeInteger(der, serialNode));
                }
            }
        }

        var sigAlgNode = top[1];
        var sigValueNode = top[2];
        if (sigAlgNode.Tag != 0x30 || sigValueNode.Tag != 0x03)
        {
            throw new DerException("CRL signature shape");
        }

        var sigAlgFields = TlsDer.Children(der, sigAlgNode);
        var signatureOid = sigAlgFields.Count > 0 ? TlsDer.DecodeOid(der, sigAlgFields[0]) : string.Empty;
        var signature = TlsDer.DecodeBitString(der, sigValueNode);
        return new TlsCrlInfo(
            TlsDer.RawNode(der, issuerNode),
            thisUpdate,
            nextUpdate,
            revoked,
            TlsDer.RawNode(der, tbs),
            signature,
            signatureOid);
    }

    private sealed record TlsOcspSingle(
        BigInteger Serial,
        string Status,
        DerTime ThisUpdate,
        bool HasThisUpdate,
        DerTime? NextUpdate);

    private sealed record TlsOcspParsed(
        bool Successful,
        TlsOcspSingle? Single,
        byte[] TbsDer,
        byte[] Signature,
        string SignatureOid);

    private static TlsOcspParsed ParseOcspResponse(byte[] der)
    {
        var root = TlsDer.ReadNode(der, 0, der.Length);
        if (root.Tag != 0x30 || root.End != der.Length)
        {
            throw new DerException("OCSP response shape");
        }

        var top = TlsDer.Children(der, root);
        if (top.Count == 0 || top[0].Tag != 0x0a)
        {
            throw new DerException("OCSP status");
        }

        var statusValue = TlsDer.DecodeInteger(der, top[0]);
        if (!statusValue.IsZero)
        {
            return new TlsOcspParsed(false, null, [], [], string.Empty);
        }

        if (top.Count != 2 || top[1].Tag != 0xa0)
        {
            throw new DerException("OCSP responseBytes");
        }

        var explicitNode = TlsDer.Children(der, top[1]);
        if (explicitNode.Count != 1 || explicitNode[0].Tag != 0x30)
        {
            throw new DerException("responseBytes shape");
        }

        var responseBytesFields = TlsDer.Children(der, explicitNode[0]);
        if (responseBytesFields.Count != 2)
        {
            throw new DerException("responseBytes shape");
        }

        var responseType = TlsDer.DecodeOid(der, responseBytesFields[0]);
        var responseOctets = responseBytesFields[1];
        if (responseType != OidBasicOcsp || responseOctets.Tag != 0x04)
        {
            throw new DerException("unsupported OCSP response type");
        }

        var basicDer = TlsDer.ContentOf(der, responseOctets);
        var basicRoot = TlsDer.ReadNode(basicDer, 0, basicDer.Length);
        if (basicRoot.Tag != 0x30 || basicRoot.End != basicDer.Length)
        {
            throw new DerException("BasicOCSPResponse shape");
        }

        var basicFields = TlsDer.Children(basicDer, basicRoot);
        if (basicFields.Count < 3)
        {
            throw new DerException("BasicOCSPResponse fields");
        }

        var tbsNode = basicFields[0];
        var sigAlgNode = basicFields[1];
        var sigValueNode = basicFields[2];
        if (tbsNode.Tag != 0x30 || sigAlgNode.Tag != 0x30 || sigValueNode.Tag != 0x03)
        {
            throw new DerException("BasicOCSPResponse field tags");
        }

        var sigAlgFields = TlsDer.Children(basicDer, sigAlgNode);
        var signatureOid = sigAlgFields.Count > 0 ? TlsDer.DecodeOid(basicDer, sigAlgFields[0]) : string.Empty;
        var tbsFields = TlsDer.Children(basicDer, tbsNode);
        var tIndex = 0;
        while (tIndex < tbsFields.Count && tbsFields[tIndex].Tag != 0x18)
        {
            tIndex++;
        }

        if (tIndex + 1 >= tbsFields.Count)
        {
            throw new DerException("ResponseData fields");
        }

        var producedAtNode = tbsFields[tIndex];
        var responsesNode = tbsFields[tIndex + 1];
        if (responsesNode.Tag != 0x30)
        {
            throw new DerException("ResponseData fields");
        }

        _ = TlsDer.ParseTime(basicDer, producedAtNode);
        var singles = TlsDer.Children(basicDer, responsesNode);
        if (singles.Count == 0 || singles[0].Tag != 0x30)
        {
            throw new DerException("SingleResponse shape");
        }

        var singleFields = TlsDer.Children(basicDer, singles[0]);
        if (singleFields.Count < 3)
        {
            throw new DerException("SingleResponse fields");
        }

        var certIdNode = singleFields[0];
        var certStatusNode = singleFields[1];
        var thisUpdateNode = singleFields[2];
        if (certIdNode.Tag != 0x30)
        {
            throw new DerException("CertID shape");
        }

        var certIdFields = TlsDer.Children(basicDer, certIdNode);
        if (certIdFields.Count != 4)
        {
            throw new DerException("CertID fields");
        }

        var serial = TlsDer.DecodeInteger(basicDer, certIdFields[3]);
        var status = certStatusNode.Tag switch
        {
            0x80 => "good",
            0xa1 => "revoked",
            0x82 => "unknown",
            _ => "invalid",
        };
        var thisUpdate = TlsDer.ParseTime(basicDer, thisUpdateNode);
        DerTime? nextUpdate = null;
        if (singleFields.Count > 3 && singleFields[3].Tag == 0xa0)
        {
            var node = singleFields[3];
            var inner = TlsDer.ReadNode(basicDer, node.ContentStart, node.End);
            nextUpdate = TlsDer.ParseTime(basicDer, inner);
        }

        var signature = TlsDer.DecodeBitString(basicDer, sigValueNode);
        return new TlsOcspParsed(
            true,
            new TlsOcspSingle(serial, status, thisUpdate, true, nextUpdate),
            TlsDer.RawNode(basicDer, tbsNode),
            signature,
            signatureOid);
    }

    private enum HashKind
    {
        Sha1,
        Sha224,
        Sha256,
        Sha384,
        Sha512,
    }

    private static HashKind? SigHashOid(string oid) => oid switch
    {
        "1.2.840.113549.1.1.5" or "1.2.840.10045.4.1" => HashKind.Sha1,
        "1.2.840.113549.1.1.14" or "1.2.840.10045.4.3.1" => HashKind.Sha224,
        "1.2.840.113549.1.1.11" or "1.2.840.10045.4.3.2" => HashKind.Sha256,
        "1.2.840.113549.1.1.12" or "1.2.840.10045.4.3.3" => HashKind.Sha384,
        "1.2.840.113549.1.1.13" or "1.2.840.10045.4.3.4" => HashKind.Sha512,
        _ => null,
    };

    private static byte[] Digest(HashKind kind, byte[] data)
    {
        IDigest digest = kind switch
        {
            HashKind.Sha1 => new Sha1Digest(),
            HashKind.Sha224 => new Sha224Digest(),
            HashKind.Sha256 => new Sha256Digest(),
            HashKind.Sha384 => new Sha384Digest(),
            HashKind.Sha512 => new Sha512Digest(),
            _ => throw new TlsRevocationException("signature algorithm is missing"),
        };
        digest.BlockUpdate(data, 0, data.Length);
        var output = new byte[digest.GetDigestSize()];
        digest.DoFinal(output, 0);
        return output;
    }

    private static byte[] Sha256Digest(byte[] data) => Digest(HashKind.Sha256, data);

    private static string HashOid(HashKind kind) => kind switch
    {
        HashKind.Sha1 => "1.3.14.3.2.26",
        HashKind.Sha224 => "2.16.840.1.101.3.4.2.4",
        HashKind.Sha256 => "2.16.840.1.101.3.4.2.1",
        HashKind.Sha384 => "2.16.840.1.101.3.4.2.2",
        HashKind.Sha512 => "2.16.840.1.101.3.4.2.3",
        _ => throw new TlsRevocationException("signature algorithm is missing"),
    };

    private static byte[] DigestInfo(HashKind kind, byte[] digest)
    {
        var oid = TlsDer.EncodeOid(HashOid(kind));
        var algorithm = TlsDer.EncodeSequence(oid, [0x05, 0x00]);
        return TlsDer.EncodeSequence(algorithm, TlsDer.EncodeOctetString(digest));
    }

    private static bool VerifyRsaPkcs1v15(
        BigInteger modulus,
        BigInteger exponent,
        byte[] digest,
        HashKind kind,
        byte[] signature)
    {
        var k = (int)((modulus.GetBitLength() + 7) / 8);
        if (k < 11 || signature.Length != k)
        {
            return false;
        }

        var info = DigestInfo(kind, digest);
        if (k < info.Length + 11)
        {
            return false;
        }

        var s = new BigInteger(signature, isUnsigned: true, isBigEndian: true);
        if (s >= modulus)
        {
            return false;
        }

        var m = BigInteger.ModPow(s, exponent, modulus);
        var bytes = m.ToByteArray(isUnsigned: true, isBigEndian: true);
        if (bytes.Length > k)
        {
            return false;
        }

        var em = new byte[k];
        bytes.CopyTo(em, k - bytes.Length);
        var psLength = k - info.Length - 3;
        var expected = new byte[k];
        expected[0] = 0x00;
        expected[1] = 0x01;
        for (var index = 0; index < psLength; index++)
        {
            expected[2 + index] = 0xff;
        }

        expected[2 + psLength] = 0x00;
        info.CopyTo(expected, 3 + psLength);
        return ConstantTimeEqual(em, expected);
    }

    private static bool VerifyEcdsa(EcCurve curve, byte[] point, byte[] digest, byte[] signature)
    {
        var parameters = TlsDer.CurveParameters(curve);
        Org.BouncyCastle.Math.EC.ECPoint publicPoint;
        try
        {
            publicPoint = parameters.Curve.DecodePoint(point);
        }
        catch (Exception)
        {
            return false;
        }

        if (publicPoint.IsInfinity || !publicPoint.IsValid())
        {
            return false;
        }

        BcBigInteger r;
        BcBigInteger s;
        try
        {
            var root = TlsDer.ReadNode(signature, 0, signature.Length);
            if (root.Tag != 0x30 || root.End != signature.Length)
            {
                return false;
            }

            var fields = TlsDer.Children(signature, root);
            if (fields.Count != 2 || fields[0].Tag != 0x02 || fields[1].Tag != 0x02)
            {
                return false;
            }

            if (fields[0].ContentLength == 0 || fields[1].ContentLength == 0)
            {
                return false;
            }

            if ((signature[fields[0].ContentStart] & 0x80) != 0
                || (signature[fields[1].ContentStart] & 0x80) != 0)
            {
                return false;
            }

            r = new BcBigInteger(1, signature, fields[0].ContentStart, fields[0].ContentLength);
            s = new BcBigInteger(1, signature, fields[1].ContentStart, fields[1].ContentLength);
        }
        catch (Exception)
        {
            return false;
        }

        var n = parameters.N;
        if (r.SignValue <= 0 || s.SignValue <= 0 || r.CompareTo(n) >= 0 || s.CompareTo(n) >= 0)
        {
            return false;
        }

        var e = new BcBigInteger(1, digest).Mod(n);
        var w = s.ModInverse(n);
        var u1 = e.Multiply(w).Mod(n);
        var u2 = r.Multiply(w).Mod(n);
        var pointR = parameters.G.Multiply(u1).Add(publicPoint.Multiply(u2));
        if (pointR.IsInfinity)
        {
            return false;
        }

        var normalized = pointR.Normalize();
        var v = normalized.AffineXCoord.ToBigInteger().Mod(n);
        return v.Equals(r);
    }

    internal static void VerifySignature(
        TlsPublicKey publicKey,
        byte[] signature,
        byte[] data,
        string signatureOid,
        string label)
    {
        switch (publicKey.Kind)
        {
            case TlsPublicKeyKind.Rsa:
            {
                var kind = SigHashOid(signatureOid);
                if (kind is null)
                {
                    throw new TlsRevocationException($"{label} signature algorithm is missing");
                }

                var digest = Digest(kind.Value, data);
                if (!VerifyRsaPkcs1v15(publicKey.Modulus, publicKey.Exponent, digest, kind.Value, signature))
                {
                    throw new TlsRevocationException($"{label} signature is invalid");
                }

                return;
            }

            case TlsPublicKeyKind.Ec:
            {
                var kind = SigHashOid(signatureOid);
                if (kind is null)
                {
                    throw new TlsRevocationException($"{label} signature algorithm is missing");
                }

                var digest = Digest(kind.Value, data);
                if (!VerifyEcdsa(publicKey.Curve, publicKey.Point, digest, signature))
                {
                    throw new TlsRevocationException($"{label} signature is invalid");
                }

                return;
            }

            default:
            {
                if (publicKey.Ed25519.Length != 32 || signature.Length != 64)
                {
                    throw new TlsRevocationException($"{label} signature is invalid");
                }

                var signer = new Ed25519Signer();
                signer.Init(false, new Ed25519PublicKeyParameters(publicKey.Ed25519, 0));
                signer.BlockUpdate(data, 0, data.Length);
                if (!signer.VerifySignature(signature))
                {
                    throw new TlsRevocationException($"{label} signature is invalid");
                }

                return;
            }
        }
    }

    private static bool ConstantTimeEqual(byte[] left, byte[] right)
    {
        if (left.Length != right.Length)
        {
            return false;
        }

        var difference = 0;
        for (var index = 0; index < left.Length; index++)
        {
            difference |= left[index] ^ right[index];
        }

        return difference == 0;
    }

    private static bool IsHexToken(string token) =>
        token.Length > 0 && token.All(character =>
            character is >= '0' and <= '9' or >= 'a' and <= 'f' or >= 'A' and <= 'F');

    private static byte[] DecodeChunkedBody(byte[] raw)
    {
        TlsRevocationException Malformed() => new("OCSP HTTP response is malformed");
        var output = new List<byte>();
        var position = 0;
        while (true)
        {
            var crlf = Encoding.ASCII.GetBytes("\r\n");
            var relative = TlsDer.FindSubslice(raw, crlf, position);
            if (relative < 0)
            {
                throw Malformed();
            }

            var end = relative;
            string tokenText;
            try
            {
                tokenText = StrictUtf8.GetString(raw, position, end - position);
            }
            catch (DecoderFallbackException)
            {
                throw Malformed();
            }

            var token = tokenText.Split(';')[0].Trim();
            if (!IsHexToken(token))
            {
                throw Malformed();
            }

            if (!ulong.TryParse(token, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var size)
                || size > uint.MaxValue)
            {
                throw Malformed();
            }

            position = end + 2;
            if (size == 0)
            {
                break;
            }

            if ((long)position + (long)size + 2 > raw.Length)
            {
                throw Malformed();
            }

            output.AddRange(raw.AsSpan(position, (int)size).ToArray());
            position += (int)size;
            if (raw[position] != 0x0d || raw[position + 1] != 0x0a)
            {
                throw Malformed();
            }

            position += 2;
        }

        return output.ToArray();
    }

    private static byte[] ParseOcspHttpResponse(byte[] raw, int maxBytes)
    {
        TlsRevocationException Malformed() => new("OCSP HTTP response is malformed");
        var separator = TlsDer.FindSubslice(raw, Encoding.ASCII.GetBytes("\r\n\r\n"), 0);
        if (separator < 0)
        {
            throw Malformed();
        }

        string head;
        try
        {
            head = StrictUtf8.GetString(raw, 0, separator);
        }
        catch (DecoderFallbackException)
        {
            throw Malformed();
        }

        var lines = head.Split("\r\n");
        var statusParts = lines[0].Split(' ');
        if (statusParts.Length < 2 || statusParts[1] != "200")
        {
            throw new TlsRevocationException("OCSP HTTP status is not 200");
        }

        var chunked = false;
        for (var index = 1; index < lines.Length; index++)
        {
            var line = lines[index];
            var colon = line.IndexOf(':');
            if (colon < 0)
            {
                continue;
            }

            if (!string.Equals(line[..colon].Trim(), "transfer-encoding", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            foreach (var part in line[(colon + 1)..].ToLowerInvariant().Split(','))
            {
                if (part.Trim() == "chunked")
                {
                    chunked = true;
                }
            }
        }

        var payload = raw.AsSpan(separator + 4, raw.Length - (separator + 4)).ToArray();
        if (chunked)
        {
            payload = DecodeChunkedBody(payload);
        }

        if (payload.Length == 0 || payload.Length > maxBytes)
        {
            throw new TlsRevocationException("OCSP response is empty or too large");
        }

        return payload;
    }

    private static int ToWaitMilliseconds(TimeSpan remaining)
    {
        var milliseconds = Math.Ceiling(remaining.TotalMilliseconds);
        if (milliseconds < 1)
        {
            return 1;
        }

        return milliseconds > int.MaxValue ? int.MaxValue : (int)milliseconds;
    }
}

/// <summary>Monotonic absolute deadline shared by the TLS transports.</summary>
internal readonly struct TlsDeadline
{
    private readonly long _deadlineTimestamp;

    private TlsDeadline(long deadlineTimestamp)
    {
        _deadlineTimestamp = deadlineTimestamp;
    }

    public static TlsDeadline After(double seconds)
    {
        var now = System.Diagnostics.Stopwatch.GetTimestamp();
        var ticks = (long)Math.Ceiling(seconds * System.Diagnostics.Stopwatch.Frequency);
        return new TlsDeadline(checked(now + ticks));
    }

    public bool Expired => System.Diagnostics.Stopwatch.GetTimestamp() >= _deadlineTimestamp;

    public TimeSpan Remaining()
    {
        var now = System.Diagnostics.Stopwatch.GetTimestamp();
        if (now >= _deadlineTimestamp)
        {
            return TimeSpan.Zero;
        }

        return TimeSpan.FromSeconds((double)(_deadlineTimestamp - now) / System.Diagnostics.Stopwatch.Frequency);
    }

    public int RemainingMilliseconds()
    {
        var remaining = Remaining();
        if (remaining <= TimeSpan.Zero)
        {
            return 0;
        }

        var milliseconds = Math.Ceiling(remaining.TotalMilliseconds);
        return milliseconds > int.MaxValue ? int.MaxValue : (int)milliseconds;
    }
}

/// <summary>
/// Stream wrapper that recomputes the absolute deadline before every read
/// and write and hands the remaining budget to the underlying socket, so a
/// trickling peer cannot extend a deadline past the caller's budget.
/// </summary>
internal sealed class DeadlineStream : Stream
{
    private readonly Stream _inner;
    private readonly TlsDeadline _deadline;

    public DeadlineStream(Stream inner, TlsDeadline deadline)
    {
        _inner = inner;
        _deadline = deadline;
    }

    public override bool CanRead => _inner.CanRead;

    public override bool CanSeek => false;

    public override bool CanWrite => _inner.CanWrite;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override void Flush()
    {
        ApplyTimeouts();
        _inner.Flush();
    }

    public override int Read(byte[] buffer, int offset, int count)
    {
        ApplyTimeouts();
        return _inner.Read(buffer, offset, count);
    }

    public override int Read(Span<byte> buffer)
    {
        ApplyTimeouts();
        return _inner.Read(buffer);
    }

    public override void Write(byte[] buffer, int offset, int count)
    {
        ApplyTimeouts();
        _inner.Write(buffer, offset, count);
    }

    public override void Write(ReadOnlySpan<byte> buffer)
    {
        ApplyTimeouts();
        _inner.Write(buffer);
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    private void ApplyTimeouts()
    {
        var remaining = _deadline.RemainingMilliseconds();
        if (remaining <= 0)
        {
            throw new TimeoutException("deadline exceeded");
        }

        if (_inner.CanRead)
        {
            _inner.ReadTimeout = remaining;
        }

        if (_inner.CanWrite)
        {
            _inner.WriteTimeout = remaining;
        }
    }
}
