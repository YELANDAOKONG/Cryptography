using System.Buffers.Binary;
using System.Text;

namespace Cryptography.Core;

internal sealed class CanonicalReader
{
    private const int MaximumStringLength = 1024 * 1024;

    private static readonly Encoding Utf8 = new UTF8Encoding(false, true);

    private readonly byte[] _data;
    private int _offset;

    public CanonicalReader(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);
        _data = data;
    }

    public byte ReadByte() => ReadSpan(1)[0];

    public bool ReadBoolean()
    {
        return ReadByte() switch
        {
            0 => false,
            1 => true,
            _ => throw new FormatException("Invalid canonical Boolean value.")
        };
    }

    public int ReadInt32() => BinaryPrimitives.ReadInt32BigEndian(ReadSpan(sizeof(int)));

    public long ReadInt64() => BinaryPrimitives.ReadInt64BigEndian(ReadSpan(sizeof(long)));

    public Guid ReadGuid() => new(ReadSpan(16), bigEndian: true);

    public DateTimeOffset ReadDateTimeOffset()
    {
        try
        {
            return new DateTimeOffset(ReadInt64(), TimeSpan.Zero);
        }
        catch (ArgumentOutOfRangeException exception)
        {
            throw new FormatException("Invalid canonical UTC timestamp.", exception);
        }
    }

    public DateTimeOffset? ReadNullableDateTimeOffset() =>
        ReadBoolean() ? ReadDateTimeOffset() : null;

    public string ReadString()
    {
        var length = ReadLength(MaximumStringLength, "string");
        try
        {
            return Utf8.GetString(ReadSpan(length));
        }
        catch (DecoderFallbackException exception)
        {
            throw new FormatException("Invalid canonical UTF-8 string.", exception);
        }
    }

    public string? ReadNullableString() => ReadBoolean() ? ReadString() : null;

    public byte[] ReadBytes()
    {
        var length = ReadLength(CanonicalWriter.MaximumByteArrayLength, "byte array");
        return ReadSpan(length).ToArray();
    }

    public byte[]? ReadNullableBytes() => ReadBoolean() ? ReadBytes() : null;

    public Dictionary<string, T> ReadDictionary<T>(int maximumCount, Func<T> readValue)
    {
        var count = ReadLength(maximumCount, "dictionary entry count");
        var values = new Dictionary<string, T>(count, StringComparer.Ordinal);
        string? previousName = null;

        for (var index = 0; index < count; index++)
        {
            var name = ReadString();
            if (previousName is not null && StringComparer.Ordinal.Compare(previousName, name) >= 0)
            {
                throw new FormatException("Canonical dictionary names must be unique and in ordinal order.");
            }

            values.Add(name, readValue());
            previousName = name;
        }

        return values;
    }

    public void EnsureEnd()
    {
        if (_offset != _data.Length)
        {
            throw new FormatException("Canonical data contains trailing bytes.");
        }
    }

    private int ReadLength(int maximumLength, string valueName)
    {
        var length = ReadInt32();
        if (length < 0 || length > maximumLength)
        {
            throw new FormatException($"Invalid canonical {valueName} length.");
        }

        return length;
    }

    private ReadOnlySpan<byte> ReadSpan(int length)
    {
        if (length < 0 || length > _data.Length - _offset)
        {
            throw new FormatException("Canonical data is truncated.");
        }

        var value = _data.AsSpan(_offset, length);
        _offset += length;
        return value;
    }
}
