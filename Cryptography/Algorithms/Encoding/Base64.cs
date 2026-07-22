using System.Buffers;
using System.Security.Cryptography;
using Cryptography.Interfaces;

namespace Cryptography.Algorithms.Encoding;

public class Base64 : IEncodingAlgorithm
{
    public string Identifier() => "BASE64";

    public byte[] Encode(byte[] data)
    {
        if (data is null || data.Length == 0)
        {
            return [];
        }

        var maxLength = System.Buffers.Text.Base64.GetMaxEncodedToUtf8Length(data.Length);
        var buffer = new byte[maxLength];

        var status = System.Buffers.Text.Base64.EncodeToUtf8(
            data, 
            buffer, 
            out _, 
            out var bytesWritten
        );

        if (status != OperationStatus.Done)
        {
            throw new InvalidOperationException("Failed to encode data to Base64.");
        }

        return buffer[..bytesWritten];
    }

    public byte[] Decode(byte[] data)
    {
        if (data is null || data.Length == 0)
        {
            return [];
        }

        // The maximum length of decoded data is roughly equal to input length
        var buffer = new byte[data.Length];

        var status = System.Buffers.Text.Base64.DecodeFromUtf8(
            data, 
            buffer, 
            out _, 
            out var bytesWritten
        );

        return status switch
        {
            OperationStatus.Done => buffer[..bytesWritten],
            OperationStatus.InvalidData => throw new FormatException("Input is not a valid Base64 string."),
            _ => throw new InvalidOperationException("Failed to decode Base64 data.")
        };
    }

    public void Encode(Stream inputStream, Stream outputStream)
    {
        ArgumentNullException.ThrowIfNull(inputStream);
        ArgumentNullException.ThrowIfNull(outputStream);

        using var transform = new ToBase64Transform();
        // leaveOpen: true to allow the caller to manage the lifecycle of the underlying stream
        using var cryptoStream = new CryptoStream(outputStream, transform, CryptoStreamMode.Write, leaveOpen: true);
        
        inputStream.CopyTo(cryptoStream);
        
        // Ensure the final block is written
        if (!cryptoStream.HasFlushedFinalBlock)
        {
            cryptoStream.FlushFinalBlock();
        }
    }

    public void Decode(Stream inputStream, Stream outputStream)
    {
        ArgumentNullException.ThrowIfNull(inputStream);
        ArgumentNullException.ThrowIfNull(outputStream);

        using var transform = new FromBase64Transform();
        // leaveOpen: true to allow the caller to manage the lifecycle of the underlying stream
        using var cryptoStream = new CryptoStream(outputStream, transform, CryptoStreamMode.Write, leaveOpen: true);
        
        inputStream.CopyTo(cryptoStream);
        
        // Ensure the final block is written (catches padding errors immediately)
        if (!cryptoStream.HasFlushedFinalBlock)
        {
            cryptoStream.FlushFinalBlock();
        }
    }
}
