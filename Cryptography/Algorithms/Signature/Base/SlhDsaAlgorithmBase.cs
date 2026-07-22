using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;

using Cryptography.Interfaces;

namespace Cryptography.Algorithms.Signature.Base;

public abstract class SlhDsaAlgorithmBase : ISignatureAlgorithm
{
    private readonly SlhDsaParameters _parameters;
    private readonly bool _isPreHash;

    protected SlhDsaAlgorithmBase(SlhDsaParameters parameters, bool isPreHash, string identifier)
    {
        if (parameters.IsPreHash != isPreHash)
        {
            throw new ArgumentException(
                "The SLH-DSA parameter set does not match the requested signing mode.",
                nameof(isPreHash));
        }

        _parameters = parameters;
        _isPreHash = isPreHash;
        Identifier = identifier;
    }

    public string Identifier { get; }

    public (byte[] PublicKey, byte[] PrivateKey) GenerateKeyPair()
    {
        var generator = new SlhDsaKeyPairGenerator();
        generator.Init(new SlhDsaKeyGenerationParameters(new SecureRandom(), _parameters));
        var keyPair = generator.GenerateKeyPair();

        var publicKeyInfo = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(keyPair.Public);
        var privateKeyInfo = PrivateKeyInfoFactory.CreatePrivateKeyInfo(keyPair.Private);

        return (publicKeyInfo.GetEncoded(), privateKeyInfo.GetEncoded());
    }

    public byte[] Sign(byte[] data, byte[] privateKey)
    {
        ArgumentNullException.ThrowIfNull(data);
        ArgumentNullException.ThrowIfNull(privateKey);

        var privateKeyParameters = (SlhDsaPrivateKeyParameters)PrivateKeyFactory.CreateKey(privateKey);
        var signer = CreateSigner();
        signer.Init(true, privateKeyParameters);
        signer.BlockUpdate(data, 0, data.Length);
        return signer.GenerateSignature();
    }

    public bool Verify(byte[] data, byte[] signature, byte[] publicKey)
    {
        ArgumentNullException.ThrowIfNull(data);
        ArgumentNullException.ThrowIfNull(signature);
        ArgumentNullException.ThrowIfNull(publicKey);

        try
        {
            var publicKeyParameters = (SlhDsaPublicKeyParameters)PublicKeyFactory.CreateKey(publicKey);
            var signer = CreateSigner();
            signer.Init(false, publicKeyParameters);
            signer.BlockUpdate(data, 0, data.Length);
            return signer.VerifySignature(signature);
        }
        catch
        {
            return false;
        }
    }

    private ISigner CreateSigner()
    {
        return _isPreHash
            ? new HashSlhDsaSigner(_parameters, true)
            : new SlhDsaSigner(_parameters, true);
    }
}
