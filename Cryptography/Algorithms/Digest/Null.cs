using Cryptography.Interfaces;

namespace Cryptography.Algorithms.Digest;

public class Null : IDigestAlgorithm
{
    public string Identifier() => "NULL";

    public byte[] Compute(byte[] data, int? outputLength = null)
    {
        ArgumentNullException.ThrowIfNull(data);

        return ProcessOutput(data, outputLength);
    }

    public byte[] Compute(Stream inputStream, int? outputLength = null)
    {
        ArgumentNullException.ThrowIfNull(inputStream);

        // Since this is a Null digest (Identity), we must read the stream 
        // to return the raw byte array.
        using var memoryStream = new MemoryStream();
        inputStream.CopyTo(memoryStream);
        var data = memoryStream.ToArray();

        return ProcessOutput(data, outputLength);
    }

    private static byte[] ProcessOutput(byte[] data, int? outputLength)
    {
        // If no length specified or length matches exactly, return data as-is
        if (outputLength is null || outputLength.Value == data.Length)
        {
            return data;
        }

        if (outputLength.Value > data.Length)
        {
            throw new ArgumentException(
                $"Requested output length ({outputLength.Value}) exceeds the input data size ({data.Length}).", 
                nameof(outputLength)
            );
        }

        // Truncate if a shorter length is requested
        return data[..outputLength.Value];
    }
}