using System.Buffers.Binary;
using Unmark.Client;

namespace Unmark.App.Tests;

public class FrameCodecTests
{
    /// <summary>Stream that returns at most <c>chunk</c> bytes per read to emulate split reads.</summary>
    private sealed class ChunkedStream(byte[] data, int chunk) : Stream
    {
        private int _pos;
        public override int Read(byte[] buffer, int offset, int count)
        {
            var n = Math.Min(Math.Min(count, chunk), data.Length - _pos);
            Array.Copy(data, _pos, buffer, offset, n);
            _pos += n;
            return n;
        }
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
        {
            var n = Math.Min(Math.Min(buffer.Length, chunk), data.Length - _pos);
            data.AsMemory(_pos, n).CopyTo(buffer);
            _pos += n;
            return ValueTask.FromResult(n);
        }
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    [Fact]
    public void Encode_PrefixesLittleEndianLength()
    {
        var frame = FrameCodec.Encode("{\"a\":1}"u8);
        Assert.Equal(4 + 7, frame.Length);
        Assert.Equal(new byte[] { 7, 0, 0, 0 }, frame[..4]);
        Assert.Equal("{\"a\":1}"u8.ToArray(), frame[4..]);
    }

    [Fact]
    public void Encode_LengthAbove255UsesAllBytes()
    {
        var payload = new byte[0x01_02_03];
        var frame = FrameCodec.Encode(payload);
        Assert.Equal(new byte[] { 0x03, 0x02, 0x01, 0x00 }, frame[..4]);
    }

    [Fact]
    public void Encode_RejectsEmptyPayload() =>
        Assert.Throws<FrameException>(() => FrameCodec.Encode([]));

    [Fact]
    public void Encode_AcceptsExactlyMaxAndRejectsOneMore()
    {
        Assert.Equal(FrameCodec.MaxPayloadBytes + 4, FrameCodec.Encode(new byte[FrameCodec.MaxPayloadBytes]).Length);
        Assert.Throws<FrameException>(() => FrameCodec.Encode(new byte[FrameCodec.MaxPayloadBytes + 1]));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(5)]
    [InlineData(1000)]
    public async Task Read_HandlesSplitReads(int chunk)
    {
        var payload = System.Text.Encoding.UTF8.GetBytes("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}");
        var wire = FrameCodec.Encode(payload).Concat(FrameCodec.Encode("{}"u8)).ToArray();
        await using var s = new ChunkedStream(wire, chunk);
        Assert.Equal(payload, await FrameCodec.ReadFrameAsync(s));
        Assert.Equal("{}"u8.ToArray(), await FrameCodec.ReadFrameAsync(s));
        Assert.Null(await FrameCodec.ReadFrameAsync(s)); // clean EOF
    }

    [Fact]
    public async Task Read_RejectsZeroLength()
    {
        await using var s = new MemoryStream(new byte[] { 0, 0, 0, 0 });
        await Assert.ThrowsAsync<FrameException>(async () => await FrameCodec.ReadFrameAsync(s));
    }

    [Fact]
    public async Task Read_RejectsOversizeBeforeAllocatingOrReadingPayload()
    {
        var header = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(header, (uint)FrameCodec.MaxPayloadBytes + 1);
        await using var s = new MemoryStream(header); // no payload follows: must fail on the header alone
        await Assert.ThrowsAsync<FrameException>(async () => await FrameCodec.ReadFrameAsync(s));
    }

    [Fact]
    public async Task Read_RejectsHugeLengthWithHighBitSet()
    {
        await using var s = new MemoryStream(new byte[] { 0xFF, 0xFF, 0xFF, 0xFF });
        await Assert.ThrowsAsync<FrameException>(async () => await FrameCodec.ReadFrameAsync(s));
    }

    [Fact]
    public async Task Read_TruncatedHeaderThrows()
    {
        await using var s = new MemoryStream(new byte[] { 5, 0 });
        await Assert.ThrowsAsync<FrameException>(async () => await FrameCodec.ReadFrameAsync(s));
    }

    [Fact]
    public async Task Read_TruncatedPayloadThrows()
    {
        await using var s = new MemoryStream(new byte[] { 10, 0, 0, 0, 1, 2, 3 });
        await Assert.ThrowsAsync<FrameException>(async () => await FrameCodec.ReadFrameAsync(s));
    }

    [Fact]
    public async Task WriteThenRead_RoundTrips()
    {
        await using var ms = new MemoryStream();
        await FrameCodec.WriteFrameAsync(ms, "{\"x\":\"é\"}"u8.ToArray());
        ms.Position = 0;
        Assert.Equal("{\"x\":\"é\"}"u8.ToArray(), await FrameCodec.ReadFrameAsync(ms));
    }
}
