using Cryptography.Interfaces;
using Org.BouncyCastle.Crypto.Macs;
using Org.BouncyCastle.Crypto.Parameters;
using System.Security.Cryptography;

namespace Cryptography.Algorithms.Derivation.Base;

public abstract class KmacDerivationBase : IDerivationAlgorithm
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

    public string Identifier() => _identifier;

    public byte[] GenerateSalt(int length = 32)
    {
        return RandomNumberGenerator.GetBytes(length);
    }

    public byte[] DeriveKey(byte[] inputKeyMaterial, byte[]? salt = null, int outputLength = 32, byte[]? info = null)
    {
        ArgumentNullException.ThrowIfNull(inputKeyMaterial);
        if (inputKeyMaterial.Length == 0) throw new ArgumentException("Key material cannot be empty", nameof(inputKeyMaterial));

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

        if (info != null && info.Length > 0)
        {
            kmac.BlockUpdate(info, 0, info.Length);
        }

        var output = new byte[outputLength];
        kmac.Output(output, 0, outputLength);
        
        return output;
    }
}