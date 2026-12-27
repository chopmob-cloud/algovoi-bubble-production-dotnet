namespace AlgoVoi.BubbleProduction.Production;

/// <summary>Classification of a full-write refusal.</summary>
public enum WriteAllErrorKind
{
    /// <summary>The writer made zero progress or claimed more than offered.</summary>
    ShortWrite,

    /// <summary>The underlying writer failed.</summary>
    Io,
}

/// <summary>Refusal from <see cref="WriteAll"/>; mirrors the Go/TS/Rust write_all error.</summary>
public sealed class WriteAllException : Exception
{
    /// <summary>Constructs a refusal with its classification.</summary>
    public WriteAllException(WriteAllErrorKind kind, string message) : base(message)
    {
        Kind = kind;
    }

    /// <summary>The refusal class.</summary>
    public WriteAllErrorKind Kind { get; }

    /// <summary>Returns the refusal message.</summary>
    public string MessageText => Message;

    /// <summary>True when the writer made no valid progress.</summary>
    public bool IsShortWrite => Kind == WriteAllErrorKind.ShortWrite;

    /// <summary>True when the writer failed.</summary>
    public bool IsIo => Kind == WriteAllErrorKind.Io;
}

/// <summary>
/// Full-write helpers ported from <c>write_all.go</c>, the TypeScript
/// <c>write_all.ts</c> and the Rust sibling. Safe C# uses the framework's
/// stream abstraction instead of raw file descriptors.
/// </summary>
public static class WriteAll
{
    /// <summary>Message used for a zero-progress or oversized write.</summary>
    public const string ShortWriteMessage = "short write to file descriptor";

    /// <summary>
    /// Writes every byte through a caller-supplied write callback, retrying
    /// short writes and rejecting zero or oversized progress.
    /// </summary>
    public static void SyncWith(byte[]? data, Func<ReadOnlyMemory<byte>, int>? write)
    {
        ArgumentNullException.ThrowIfNull(data);
        ArgumentNullException.ThrowIfNull(write);
        var offset = 0;
        while (offset < data.Length)
        {
            var remaining = data.Length - offset;
            int written;
            try
            {
                written = write(data.AsMemory(offset, remaining));
            }
            catch (Exception ex)
            {
                throw new WriteAllException(WriteAllErrorKind.Io, ex.Message);
            }

            if (written <= 0 || written > remaining)
            {
                throw new WriteAllException(
                    WriteAllErrorKind.ShortWrite,
                    ShortWriteMessage);
            }

            offset += written;
        }
    }

    /// <summary>
    /// Writes every byte to <paramref name="writer"/>. <see cref="Stream.Write(ReadOnlySpan{byte})"/>
    /// writes the full buffer or throws, so short writes are only observable
    /// through <see cref="SyncWith"/>.
    /// </summary>
    public static void Sync(Stream? writer, byte[]? data)
    {
        ArgumentNullException.ThrowIfNull(writer);
        ArgumentNullException.ThrowIfNull(data);
        SyncWith(data, buffer =>
        {
            writer.Write(buffer.Span);
            return buffer.Length;
        });
    }

    /// <summary>
    /// Convenience wrapper that retries a write that failed with a POSIX
    /// <c>EINTR</c> exception before surfacing the failure. On Unix .NET
    /// reports the raw errno as <see cref="Exception.HResult"/> (measured:
    /// ENOSPC is <c>0x0000001C</c>), so an interrupted write arrives with
    /// HResult 4.
    /// </summary>
    public static void RetryInterrupted(Stream? writer, byte[]? data)
    {
        ArgumentNullException.ThrowIfNull(writer);
        ArgumentNullException.ThrowIfNull(data);
        SyncWith(data, buffer =>
        {
            while (true)
            {
                try
                {
                    writer.Write(buffer.Span);
                    return buffer.Length;
                }
                catch (IOException ex) when (ex.HResult == 4)
                {
                    // EINTR: retry the same buffer.
                }
            }
        });
    }
}
