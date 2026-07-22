using Cryptography.Interfaces;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;

namespace Cryptography.Algorithms.Derivation.Base;

public abstract class HkdfBase : IKeyDerivationAlgorithm
{
    public abstract string Identifier { get; }

    protected abstract IDigest CreateDigest();

    public byte[] DeriveKey(
        byte[] inputKeyMaterial,
        int outputLength,
        byte[]? salt = null,
        byte[]? context = null)
    {
        ArgumentNullException.ThrowIfNull(inputKeyMaterial);

        if (inputKeyMaterial.Length == 0)
        {
            throw new ArgumentException("Input key material cannot be empty.", nameof(inputKeyMaterial));
        }

        if (outputLength <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(outputLength), "Output length must be greater than zero.");
        }
        
        var generator = new HkdfBytesGenerator(CreateDigest());
        generator.Init(new HkdfParameters(inputKeyMaterial, salt, context));

        var output = new byte[outputLength];
        generator.GenerateBytes(output, 0, output.Length);
        return output;
    }
}
