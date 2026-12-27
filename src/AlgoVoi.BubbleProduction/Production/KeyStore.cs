using System.Text;
using AlgoVoi.BubbleProduction.Core;

namespace AlgoVoi.BubbleProduction.Production;

/// <summary>Raised for unsafe key-file state or malformed key material.</summary>
public sealed class KeyStoreException : Exception
{
    public KeyStoreException(string message) : base(message)
    {
    }
}

/// <summary>
/// Owner-only hybrid key seed store. Key files are refused inside the project
/// tree, refused when the target is a symlink, created exclusively, and loaded
/// only as regular owner-only files.
/// </summary>
public static class KeyStore
{
    /// <summary>Key file schema identifier.</summary>
    public const string Schema = "bubble-production-key-v1";

    /// <summary>Redacted representation of a hybrid key pair.</summary>
    public const string KeyReprConstant = "<hybrid key pair: private material hidden>";

    private const int MaxKeyFileBytes = 65536;
    private const string ErrOutsideProject = "key file must be outside the project tree and not a symlink";
    private const string ErrOverwrite = "refusing to overwrite existing key file";
    private const string ErrCreate = "cannot create owner-only key file";
    private const string ErrWrite = "cannot write key file";
    private const string ErrMissing = "key file is missing or unsafe";
    private const string ErrMalformed = "key file is unreadable or malformed";
    private const string ErrRegular = "key file must be a regular single-link file";
    private const string ErrOwnerOnly = "key file must be owner-only (0600)";
    private const string ErrTooLarge = "key file is too large";
    private const string ErrFields = "key file has unexpected fields";
    private const string ErrSchema = "key file schema is not supported";
    private const string ErrSeedHex = "key seeds must be hex";
    private const string ErrSeedLen = "key seeds must be 32 bytes each";

    private const UnixFileMode GroupAndOther =
        UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute |
        UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;

    private static readonly object RootGate = new();
    private static string _projectRoot = FindDefaultProjectRoot();

    /// <summary>Returns the repository root used for the project-tree guard.</summary>
    public static string ProjectRoot
    {
        get
        {
            lock (RootGate)
            {
                return _projectRoot;
            }
        }
    }

    /// <summary>Sets the repository root used for the project-tree guard.</summary>
    public static void SetProjectRoot(string root)
    {
        ArgumentNullException.ThrowIfNull(root);
        lock (RootGate)
        {
            _projectRoot = root;
        }
    }

    /// <summary>Returns the redacted key pair representation.</summary>
    public static string KeyRepr(HybridKeyPair keypair)
    {
        ArgumentNullException.ThrowIfNull(keypair);
        return KeyReprConstant;
    }

    /// <summary>
    /// Resolves every existing path component through symlinks while keeping
    /// non-existent tail components verbatim, mirroring Python
    /// <c>Path.resolve()</c>.
    /// </summary>
    public static string RealResolve(string target)
    {
        ArgumentNullException.ThrowIfNull(target);
        var absolute = ToAbsolute(target);
        var current = absolute;
        var tail = new List<string>();
        for (var depth = 0; depth < 4096; depth++)
        {
            if (PathExists(current))
            {
                var resolved = ResolveExisting(current, 0);
                for (var i = tail.Count - 1; i >= 0; i--)
                {
                    resolved = Path.Combine(resolved, tail[i]);
                }

                return StripVerbatim(Path.GetFullPath(resolved));
            }

            var parent = Path.GetDirectoryName(current);
            if (string.IsNullOrEmpty(parent) ||
                string.Equals(parent, current, StringComparison.OrdinalIgnoreCase))
            {
                return StripVerbatim(absolute);
            }

            var name = Path.GetFileName(current);
            if (string.IsNullOrEmpty(name))
            {
                return StripVerbatim(absolute);
            }

            tail.Add(name);
            current = parent;
        }

        return StripVerbatim(absolute);
    }

    /// <summary>
    /// Reports whether <paramref name="target"/> resolves inside the project
    /// tree or the current working directory.
    /// </summary>
    public static bool IsInsideProject(string target)
    {
        var resolved = RealResolve(target);
        var root = RealResolve(ProjectRoot);
        var cwd = RealResolve(Directory.GetCurrentDirectory());
        return IsUnder(resolved, root) || IsUnder(resolved, cwd);
    }

    /// <summary>
    /// Writes an owner-only key file outside the project tree. Existing files,
    /// symlinks, project-tree paths and creation failures are refused without
    /// writing.
    /// </summary>
    public static void SaveHybridKeypair(HybridKeyPair? keypair, string path)
    {
        if (keypair is null)
        {
            throw new KeyStoreException("keypair must be a HybridKeyPair");
        }

        ArgumentNullException.ThrowIfNull(path);
        var target = ToAbsolute(path);
        if (IsSymlink(target) || IsInsideProject(target))
        {
            throw new KeyStoreException(ErrOutsideProject);
        }

        if (File.Exists(target) || Directory.Exists(target))
        {
            throw new KeyStoreException(ErrOverwrite);
        }

        var payload =
            $"{{\"classical_seed\":\"{Bytes.BytesToHex(keypair.ClassicalKey.PrivateBytesRaw())}\"," +
            $"\"pqc_seed\":\"{Bytes.BytesToHex(keypair.PqcKey.PrivateBytesRaw())}\"," +
            $"\"schema\":\"{Schema}\"}}\n";
        var data = Encoding.UTF8.GetBytes(payload);

        FileStream stream;
        try
        {
            if (OperatingSystem.IsWindows())
            {
                stream = new FileStream(target, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            }
            else
            {
                stream = new FileStream(
                    target,
                    new FileStreamOptions
                    {
                        Mode = FileMode.CreateNew,
                        Access = FileAccess.Write,
                        Share = FileShare.None,
                        UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite,
                    });
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            throw new KeyStoreException(ErrCreate);
        }

        using (stream)
        {
            try
            {
                stream.Write(data, 0, data.Length);
                stream.Flush(flushToDisk: true);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
            {
                throw new KeyStoreException(ErrWrite);
            }
        }
    }

    /// <summary>Reads and validates an owner-only key file.</summary>
    public static HybridKeyPair LoadHybridKeypair(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        var target = ToAbsolute(path);
        if (IsSymlink(target) || IsInsideProject(target))
        {
            throw new KeyStoreException(ErrOutsideProject);
        }

        if (Directory.Exists(target))
        {
            throw new KeyStoreException(ErrRegular);
        }

        FileStream stream;
        try
        {
            stream = new FileStream(target, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            throw new KeyStoreException(ErrMissing);
        }

        byte[] raw;
        using (stream)
        {
            if (!OperatingSystem.IsWindows())
            {
                try
                {
                    var mode = File.GetUnixFileMode(target);
                    if ((mode & GroupAndOther) != 0)
                    {
                        throw new KeyStoreException(ErrOwnerOnly);
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or PlatformNotSupportedException)
                {
                    throw new KeyStoreException(ErrMalformed);
                }
            }

            using var output = new MemoryStream();
            var buffer = new byte[65536];
            try
            {
                while (true)
                {
                    var count = stream.Read(buffer, 0, buffer.Length);
                    if (count == 0)
                    {
                        break;
                    }

                    if (output.Length + count > MaxKeyFileBytes)
                    {
                        throw new KeyStoreException(ErrTooLarge);
                    }

                    output.Write(buffer, 0, count);
                }
            }
            catch (IOException)
            {
                throw new KeyStoreException(ErrMalformed);
            }

            raw = output.ToArray();
        }

        string text;
        try
        {
            text = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true)
                .GetString(raw);
        }
        catch (DecoderFallbackException)
        {
            throw new KeyStoreException(ErrMalformed);
        }

        CanonValue record;
        try
        {
            record = Canon.Loads(text);
        }
        catch (CanonException ex)
        {
            if (ex.Message == "top level JSON value must be an object")
            {
                throw new KeyStoreException(ErrFields);
            }

            throw new KeyStoreException(ErrMalformed);
        }

        var fields = record.ObjectValue;
        if (fields.Count != 3 ||
            !fields.ContainsKey("schema") ||
            !fields.ContainsKey("classical_seed") ||
            !fields.ContainsKey("pqc_seed"))
        {
            throw new KeyStoreException(ErrFields);
        }

        if (fields["schema"].Kind != CanonKind.String ||
            fields["schema"].StringValue != Schema)
        {
            throw new KeyStoreException(ErrSchema);
        }

        if (fields["classical_seed"].Kind != CanonKind.String ||
            fields["pqc_seed"].Kind != CanonKind.String)
        {
            throw new KeyStoreException(ErrSeedHex);
        }

        byte[] classical;
        byte[] pqc;
        try
        {
            classical = Bytes.HexToBytes(fields["classical_seed"].StringValue);
            pqc = Bytes.HexToBytes(fields["pqc_seed"].StringValue);
        }
        catch (BytesException)
        {
            throw new KeyStoreException(ErrSeedHex);
        }

        if (classical.Length != 32 || pqc.Length != 32)
        {
            throw new KeyStoreException(ErrSeedLen);
        }

        try
        {
            return HybridKeyPair.FromPrivateSeeds(classical, pqc);
        }
        catch (CryptoException ex)
        {
            throw new KeyStoreException(ex.Message);
        }
    }

    private static string FindDefaultProjectRoot()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        for (var depth = 0; depth < 10 && directory is not null; depth++)
        {
            if (Directory.Exists(Path.Combine(directory.FullName, "src", "AlgoVoi.BubbleProduction")))
            {
                return directory.FullName;
            }

            directory = directory.Parent;
        }

        return AppContext.BaseDirectory;
    }

    private static string ToAbsolute(string path)
    {
        return StripVerbatim(Path.GetFullPath(path));
    }

    private static string StripVerbatim(string path)
    {
        if (!OperatingSystem.IsWindows())
        {
            return path;
        }

        const string uncPrefix = @"\\?\UNC\";
        if (path.StartsWith(uncPrefix, StringComparison.Ordinal))
        {
            return @"\\" + path[uncPrefix.Length..];
        }

        const string prefix = @"\\?\";
        if (path.StartsWith(prefix, StringComparison.Ordinal))
        {
            return path[prefix.Length..];
        }

        return path;
    }

    private static string ResolveExisting(string absolute, int depth)
    {
        if (depth > 64)
        {
            return absolute;
        }

        var root = Path.GetPathRoot(absolute);
        if (string.IsNullOrEmpty(root))
        {
            return absolute;
        }

        var remainder = absolute[root.Length..];
        var segments = remainder.Split(
            [Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar],
            StringSplitOptions.RemoveEmptyEntries);
        var current = root;
        for (var i = 0; i < segments.Length; i++)
        {
            var candidate = Path.Combine(current, segments[i]);
            var linkTarget = TryGetLinkTarget(candidate);
            if (linkTarget is not null)
            {
                var baseDirectory = Path.GetDirectoryName(candidate) ?? current;
                var resolvedLink = Path.IsPathRooted(linkTarget)
                    ? linkTarget
                    : Path.Combine(baseDirectory, linkTarget);
                var resolved = ResolveExisting(StripVerbatim(Path.GetFullPath(resolvedLink)), depth + 1);
                for (var j = i + 1; j < segments.Length; j++)
                {
                    resolved = Path.Combine(resolved, segments[j]);
                }

                return resolved;
            }

            current = candidate;
        }

        return Path.GetFullPath(current);
    }

    private static string? TryGetLinkTarget(string path)
    {
        try
        {
            var fileInfo = new FileInfo(path);
            if (fileInfo.LinkTarget is not null)
            {
                return fileInfo.LinkTarget;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
        }

        try
        {
            var directoryInfo = new DirectoryInfo(path);
            if (directoryInfo.LinkTarget is not null)
            {
                return directoryInfo.LinkTarget;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
        }

        try
        {
            var attributes = File.GetAttributes(path);
            if ((attributes & FileAttributes.ReparsePoint) != 0)
            {
                FileSystemInfo? target = (attributes & FileAttributes.Directory) != 0
                    ? Directory.ResolveLinkTarget(path, returnFinalTarget: true)
                    : File.ResolveLinkTarget(path, returnFinalTarget: true);
                if (target is not null)
                {
                    return target.FullName;
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or PlatformNotSupportedException)
        {
        }

        return null;
    }

    private static bool IsSymlink(string path)
    {
        if (TryGetLinkTarget(path) is not null)
        {
            return true;
        }

        try
        {
            var attributes = File.GetAttributes(path);
            return (attributes & FileAttributes.ReparsePoint) != 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return false;
        }
    }

    private static bool PathExists(string path) =>
        File.Exists(path) || Directory.Exists(path) || IsSymlink(path);

    private static bool IsUnder(string path, string root)
    {
        var trimmedRoot = Path.TrimEndingDirectorySeparator(root);
        var comparison = OperatingSystem.IsWindows()
            ? StringComparison.OrdinalIgnoreCase
            : StringComparison.Ordinal;
        if (string.Equals(path, trimmedRoot, comparison))
        {
            return true;
        }

        var prefix = trimmedRoot.EndsWith(Path.DirectorySeparatorChar.ToString(), StringComparison.Ordinal)
            ? trimmedRoot
            : trimmedRoot + Path.DirectorySeparatorChar;
        return path.StartsWith(prefix, comparison);
    }
}
