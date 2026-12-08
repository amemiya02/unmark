using System.Buffers.Binary;

namespace Unmark.Client;

/// <summary>Raised for malformed frames (bad length prefix, truncated stream).</summary>
public sealed class FrameException : IOException
{
    public FrameException(string message) : base(message) { }
}

/// <summary>Frame = uint32 little-endian payload length + UTF-8 JSON payload. 1..8 MiB.</summary>
public static class FrameCodec
{
    public const int HeaderSize = 4;
    public const int MaxPayloadBytes = 8 * 1024 * 1024;

    /// <summary>Builds header + payload in one buffer so a single write keeps frames atomic.</summary>
    public static byte[] Encode(ReadOnlySpan<byte> payload)
    {
        ValidateLength(payload.Length);
        var buffer = new byte[HeaderSize + payload.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(buffer, (uint)payload.Length);
        payload.CopyTo(buffer.AsSpan(HeaderSize));
        return buffer;
    }

    /// <summary>Validates a length prefix; throws <see cref="FrameException"/> for 0 or &gt; 8 MiB.</summary>
    public static int ValidateLength(long length)
    {
        if (length == 0)
        {
            throw new FrameException("Zero-length frames are invalid.");
        }
        if (length < 0 || length > MaxPayloadBytes)
        {
            throw new FrameException($"Frame length {length} exceeds the {MaxPayloadBytes}-byte maximum.");
        }
        return (int)length;
    }

    public static async ValueTask WriteFrameAsync(Stream stream, ReadOnlyMemory<byte> payload, CancellationToken ct = default)
    {
        var frame = Encode(payload.Span);
        await stream.WriteAsync(frame, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
    }

    /// <summary>
    /// Reads one frame. Returns null on a clean end-of-stream at a frame boundary; throws
    /// <see cref="FrameException"/> on invalid lengths or a stream that ends mid-frame.
    /// Tolerates arbitrary short reads.
    /// </summary>
    public static async ValueTask<byte[]?> ReadFrameAsync(Stream stream, CancellationToken ct = default)
    {
        var header = new byte[HeaderSize];
        var got = await ReadFullyAsync(stream, header, ct).ConfigureAwait(false);
        if (got == 0)
        {
            return null;
        }
        if (got < HeaderSize)
        {
            throw new FrameException("Stream ended inside a frame header.");
        }
        var length = ValidateLength(BinaryPrimitives.ReadUInt32LittleEndian(header));
        var payload = new byte[length];
        got = await ReadFullyAsync(stream, payload, ct).ConfigureAwait(false);
        if (got < length)
        {
            throw new FrameException($"Stream ended inside a frame payload ({got} of {length} bytes).");
        }
        return payload;
    }

    private static async ValueTask<int> ReadFullyAsync(Stream stream, byte[] buffer, CancellationToken ct)
    {
        var total = 0;
        while (total < buffer.Length)
        {
            var n = await stream.ReadAsync(buffer.AsMemory(total), ct).ConfigureAwait(false);
            if (n == 0)
            {
                break;
            }
            total += n;
        }
        return total;
    }
}
