using System.Buffers.Binary;
using System.Text;

namespace Cryptography.Core;

internal sealed class CanonicalWriter
{
    private const int MaximumByteArrayLength = 16 * 1024 * 1024;
    private const int MaximumStringLength = 1024 * 1024;

    private static readonly Encoding Utf8 = new UTF8Encoding(false, true);

    private readonly MemoryStream _stream = new();

    public void WriteByte(byte value) => _stream.WriteByte(value);

    public void WriteBoolean(bool value) => WriteByte(value ? (byte)1 : (byte)0);

    public void WriteInt32(int value)
    {
        Span<byte> buffer = stackalloc byte[sizeof(int)];
        BinaryPrimitives.WriteInt32BigEndian(buffer, value);
        _stream.Write(buffer);
    }

    public void WriteInt64(long value)
    {
        Span<byte> buffer = stackalloc byte[sizeof(long)];
        BinaryPrimitives.WriteInt64BigEndian(buffer, value);
        _stream.Write(buffer);
    }

    public void WriteGuid(Guid value) => _stream.Write(value.ToByteArray(bigEndian: true));

    public void WriteDateTimeOffset(DateTimeOffset value) =>
        WriteInt64(value.ToUniversalTime().Ticks);

    public void WriteNullableDateTimeOffset(DateTimeOffset? value)
    {
        WriteBoolean(value.HasValue);
        if (value.HasValue)
        {
            WriteDateTimeOffset(value.Value);
        }
    }

    public void WriteString(string value)
    {
        ArgumentNullException.ThrowIfNull(value);

        var encoded = Utf8.GetBytes(value);
        if (encoded.Length > MaximumStringLength)
        {
            throw new ArgumentException("Canonical strings cannot exceed 1 MiB.", nameof(value));
        }

        WriteInt32(encoded.Length);
        _stream.Write(encoded);
    }

    public void WriteNullableString(string? value)
    {
        WriteBoolean(value is not null);
        if (value is not null)
        {
            WriteString(value);
        }
    }

    public void WriteBytes(byte[] value)
    {
        ArgumentNullException.ThrowIfNull(value);

        if (value.Length > MaximumByteArrayLength)
        {
            throw new ArgumentException("Canonical byte arrays cannot exceed 16 MiB.", nameof(value));
        }

        WriteInt32(value.Length);
        _stream.Write(value);
    }

    public void WriteNullableBytes(byte[]? value)
    {
        WriteBoolean(value is not null);
        if (value is not null)
        {
            WriteBytes(value);
        }
    }

    public byte[] ToArray() => _stream.ToArray();
}
