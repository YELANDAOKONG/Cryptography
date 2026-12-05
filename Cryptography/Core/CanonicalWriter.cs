using System.Buffers.Binary;
using System.Text;

namespace Cryptography.Core;

internal sealed class CanonicalWriter
{
    internal const int MaximumByteArrayLength = 16 * 1024 * 1024;
    private const int MaximumStringLength = 1024 * 1024;

    private static readonly Encoding Utf8 = new UTF8Encoding(false, true);

    private readonly MemoryStream _stream = new();
    private readonly int _maximumLength;

    public CanonicalWriter(int maximumLength = int.MaxValue) => _maximumLength = maximumLength;

    public void WriteByte(byte value)
    {
        EnsureCapacity(1);
        _stream.WriteByte(value);
    }

    public void WriteBoolean(bool value) => WriteByte(value ? (byte)1 : (byte)0);

    public void WriteInt32(int value)
    {
        Span<byte> buffer = stackalloc byte[sizeof(int)];
        BinaryPrimitives.WriteInt32BigEndian(buffer, value);
        WriteRaw(buffer);
    }

    public void WriteInt64(long value)
    {
        Span<byte> buffer = stackalloc byte[sizeof(long)];
        BinaryPrimitives.WriteInt64BigEndian(buffer, value);
        WriteRaw(buffer);
    }

    public void WriteGuid(Guid value) => WriteRaw(value.ToByteArray(bigEndian: true));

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
        WriteRaw(encoded);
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
        WriteRaw(value);
    }

    public void WriteNullableBytes(byte[]? value)
    {
        WriteBoolean(value is not null);
        if (value is not null)
        {
            WriteBytes(value);
        }
    }

    public void WriteDictionary<T>(
        IReadOnlyDictionary<string, T> values,
        int maximumCount,
        Action<T> writeValue)
    {
        ArgumentNullException.ThrowIfNull(values);
        if (values.Count > maximumCount)
        {
            throw new ArgumentException("Canonical dictionary exceeds the supported entry count.", nameof(values));
        }

        WriteInt32(values.Count);
        string? previousName = null;
        foreach (var (name, value) in values.OrderBy(entry => entry.Key, StringComparer.Ordinal))
        {
            if (StringComparer.Ordinal.Equals(previousName, name))
            {
                throw new ArgumentException("Canonical dictionary contains a duplicate name.", nameof(values));
            }

            WriteString(name);
            writeValue(value);
            previousName = name;
        }
    }

    public byte[] ToArray() => _stream.ToArray();

    private void WriteRaw(ReadOnlySpan<byte> value)
    {
        EnsureCapacity(value.Length);
        _stream.Write(value);
    }

    private void EnsureCapacity(int length)
    {
        if (length > _maximumLength - _stream.Length)
        {
            throw new ArgumentException("Canonical encoding exceeds the supported size.");
        }
    }
}
