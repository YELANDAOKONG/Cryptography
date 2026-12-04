using Cryptography.Interfaces;
using Org.BouncyCastle.Crypto.Macs;
using Org.BouncyCastle.Crypto.Parameters;

namespace Cryptography.Algorithms.Authentication.Base;

public abstract class KmacAlgorithmBase : IAuthenticationAlgorithm
{
    private readonly int _bitStrength;
    private readonly byte[]? _customizationString;
    private readonly string _identifier;
    private readonly int _defaultOutputLength;
    private readonly bool _extendableOutput;

    protected KmacAlgorithmBase(int bitStrength, byte[]? customizationString, string identifier)
        : this(bitStrength, customizationString, identifier, extendableOutput: true)
    {
        // Preserve the output of subclasses using the original constructor.
    }

    protected KmacAlgorithmBase(
        int bitStrength,
        byte[]? customizationString,
        string identifier,
        bool extendableOutput)
    {
        _bitStrength = bitStrength;
        _customizationString = customizationString;
        _identifier = identifier;
        _extendableOutput = extendableOutput;
        // Default output length recommendation: 
        // KMAC128 -> 32 bytes (256 bits)
        // KMAC256 -> 64 bytes (512 bits)
        _defaultOutputLength = bitStrength == 128 ? 32 : 64; 
    }

    public string Identifier => _identifier;

    public byte[] Compute(byte[] key, byte[] data, int? outputLength = null)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(data);

        var kmac = CreateMac(key);
        kmac.BlockUpdate(data, 0, data.Length);

        return GenerateOutput(kmac, outputLength);
    }

    public byte[] Compute(byte[] key, Stream inputStream, int? outputLength = null)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(inputStream);

        var kmac = CreateMac(key);
        
        var buffer = new byte[4096];
        int bytesRead;
        while ((bytesRead = inputStream.Read(buffer, 0, buffer.Length)) > 0)
        {
            kmac.BlockUpdate(buffer, 0, bytesRead);
        }

        return GenerateOutput(kmac, outputLength);
    }

    private KMac CreateMac(byte[] key)
    {
        // KMac in BouncyCastle takes the customization string in the constructor
        var kmac = new KMac(_bitStrength, _customizationString);
        kmac.Init(new KeyParameter(key));
        return kmac;
    }

    private byte[] GenerateOutput(KMac kmac, int? outputLength)
    {
        var length = outputLength ?? _defaultOutputLength;
        if (length <= 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(outputLength),
                "Output length must be greater than zero.");
        }

        var output = new byte[length];
        
        if (_extendableOutput)
        {
            kmac.Output(output, 0, length);
            kmac.Reset();
        }
        else
        {
            kmac.OutputFinal(output, 0, length);
        }
        
        return output;
    }
}
