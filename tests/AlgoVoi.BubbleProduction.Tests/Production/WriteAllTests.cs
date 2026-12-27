using System.Text;
using AlgoVoi.BubbleProduction.Production;
using Xunit;

namespace AlgoVoi.BubbleProduction.Tests.Production;

public sealed class WriteAllTests
{
    [Fact]
    public void SyncWithRetriesShortWrites()
    {
        var source = Encoding.ASCII.GetBytes("abcdefgh");
        var target = new byte[source.Length];
        var position = 0;
        WriteAll.SyncWith(source, buffer =>
        {
            var count = Math.Min(3, buffer.Length);
            buffer.Span[..count].CopyTo(target.AsSpan(position));
            position += count;
            return count;
        });
        Assert.Equal(source.Length, position);
        Assert.Equal(source, target);
    }

    [Fact]
    public void SyncWithRefusesZeroProgress()
    {
        var error = Assert.Throws<WriteAllException>(() =>
            WriteAll.SyncWith(Encoding.ASCII.GetBytes("abcdefgh"), _ => 0));
        Assert.Equal("short write to file descriptor", error.Message);
        Assert.Equal(WriteAllErrorKind.ShortWrite, error.Kind);
        Assert.True(error.IsShortWrite);
        Assert.False(error.IsIo);
        Assert.Contains("short write", error.ToString());
    }

    [Fact]
    public void SyncWithRefusesOversizedProgress()
    {
        var calls = 0;
        var error = Assert.Throws<WriteAllException>(() =>
            WriteAll.SyncWith(Encoding.ASCII.GetBytes("abc"), _ =>
            {
                calls++;
                return 4;
            }));
        Assert.Equal(1, calls);
        Assert.Equal("short write to file descriptor", error.Message);
        Assert.Equal(WriteAllErrorKind.ShortWrite, error.Kind);
        Assert.Equal(WriteAll.ShortWriteMessage, error.MessageText);
    }

    [Fact]
    public void SyncWithPropagatesIoErrors()
    {
        var error = Assert.Throws<WriteAllException>(() =>
            WriteAll.SyncWith(
                Encoding.ASCII.GetBytes("abc"),
                _ => throw new IOException("disk on fire")));
        Assert.Equal(WriteAllErrorKind.Io, error.Kind);
        Assert.True(error.IsIo);
        Assert.Equal("disk on fire", error.Message);
    }

    [Fact]
    public void SyncWritesToWriter()
    {
        using var buffer = new MemoryStream();
        WriteAll.Sync(buffer, Encoding.ASCII.GetBytes("hello world"));
        Assert.Equal(Encoding.ASCII.GetBytes("hello world"), buffer.ToArray());

        using var bytes = new MemoryStream();
        WriteAll.Sync(bytes, [1, 2, 3]);
        Assert.Equal(new byte[] { 1, 2, 3 }, bytes.ToArray());

        using var failing = new FailingStream();
        var error = Assert.Throws<WriteAllException>(() =>
            WriteAll.Sync(failing, Encoding.ASCII.GetBytes("x")));
        Assert.Equal(WriteAllErrorKind.Io, error.Kind);
        Assert.Equal("closed", error.Message);
    }

    [Fact]
    public void SyncAcceptsEmptyDataAndRetryInterruptedWrites()
    {
        using var empty = new MemoryStream();
        WriteAll.Sync(empty, []);
        Assert.Empty(empty.ToArray());

        using var buffer = new MemoryStream();
        WriteAll.RetryInterrupted(buffer, Encoding.ASCII.GetBytes("retry"));
        Assert.Equal(Encoding.ASCII.GetBytes("retry"), buffer.ToArray());

        // On Unix .NET exposes the raw errno as IOException.HResult, so
        // EINTR is HResult 4; the wrapper must retry the same buffer once and
        // still deliver the full payload.
        using var interrupted = new InterruptedOnceStream();
        WriteAll.RetryInterrupted(interrupted, Encoding.ASCII.GetBytes("retry-after-eintr"));
        Assert.Equal(2, interrupted.Calls);
        Assert.Equal(Encoding.ASCII.GetBytes("retry-after-eintr"), interrupted.ToArray());
    }

    private sealed class InterruptedOnceStream : MemoryStream
    {
        public int Calls { get; private set; }

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            Calls++;
            if (Calls == 1)
            {
                throw new IOException("interrupted", 4);
            }

            base.Write(buffer);
        }
    }

    private sealed class FailingStream : Stream
    {
        public override bool CanRead => false;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => 0;

        public override long Position
        {
            get => 0;
            set => throw new NotSupportedException();
        }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) =>
            throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) =>
            throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) =>
            throw new IOException("closed");
    }
}
