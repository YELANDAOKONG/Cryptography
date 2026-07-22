using Cryptography.Interfaces;

using Org.BouncyCastle.Crypto.Macs;
using Org.BouncyCastle.Crypto.Parameters;

namespace Cryptography.Algorithms.Derivation.Base;

public abstract class KmacDerivationBase : IKeyDerivationAlgorithm
{
    private readonly int _bitStrength;
    private readonly byte[]? _customizationString;
    private readonly string _identifier;

    protected KmacDerivationBase(int bitStrength, byte[]? customizationString, string identifier)
    {
        _bitStrength = bitStrength;
        _customizationString = customizationString;
        _identifier = identifier;
    }

    public string Identifier => _identifier;

    public byte[] DeriveKey(
        byte[] inputKeyMaterial,
        int outputLength,
        byte[]? salt = null,
        byte[]? context = null)
    {
        ArgumentNullException.ThrowIfNull(inputKeyMaterial);
        if (inputKeyMaterial.Length == 0)
        {
            throw new ArgumentException("Key material cannot be empty.", nameof(inputKeyMaterial));
        }

        if (outputLength <= 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(outputLength),
                "Output length must be greater than zero.");
        }

        // Initialize KMAC
        // Note: In BC, customization string is passed to constructor, Key is passed to Init
        var kmac = new KMac(_bitStrength, _customizationString);
        kmac.Init(new KeyParameter(inputKeyMaterial));

        // Conceptually: KDF(Key, Salt || Info, L)
        // NIST SP 800-185 allows the input message to be anything. 
        // We concatenate Salt and Info to form the input message.
        if (salt != null && salt.Length > 0)
        {
            kmac.BlockUpdate(salt, 0, salt.Length);
        }

        if (context is { Length: > 0 })
        {
            kmac.BlockUpdate(context, 0, context.Length);
        }

        var output = new byte[outputLength];
        kmac.Output(output, 0, outputLength);
        
        return output;
    }
}
