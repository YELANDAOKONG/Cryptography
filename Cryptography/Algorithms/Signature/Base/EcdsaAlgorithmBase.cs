using Cryptography.Interfaces;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;

namespace Cryptography.Algorithms.Signature.Base;

public abstract class EcdsaAlgorithmBase : ISignatureAlgorithm
{
    private readonly ECDomainParameters _domainParams;
    private readonly Func<IDigest> _digestFactory;
    private readonly string _identifier;

    /// <summary>
    /// Base constructor for ECDSA algorithms.
    /// </summary>
    /// <param name="curveName">The Bouncy Castle named curve (e.g., secp256r1).</param>
    /// <param name="digestFactory">Factory to create the digest. Use () => new NullDigest() for raw signing.</param>
    /// <param name="identifier">The unique identifier string.</param>
    protected EcdsaAlgorithmBase(string curveName, Func<IDigest> digestFactory, string identifier)
    {
        _digestFactory = digestFactory;
        _identifier = identifier;

        var x9Params = ECNamedCurveTable.GetByName(curveName);
        if (x9Params == null)
            throw new InvalidOperationException($"Could not find EC curve parameters for {curveName}");

        _domainParams = new ECDomainParameters(
            x9Params.Curve,
            x9Params.G,
            x9Params.N,
            x9Params.H,
            x9Params.GetSeed()
        );
    }

    public string Identifier() => _identifier;

    public (byte[] PublicKey, byte[] PrivateKey) GenerateKeyPair()
    {
        var generator = new ECKeyPairGenerator();
        var keyGenParams = new ECKeyGenerationParameters(_domainParams, new SecureRandom());
        generator.Init(keyGenParams);

        var keyPair = generator.GenerateKeyPair();
        var publicParam = (ECPublicKeyParameters)keyPair.Public;
        var privateParam = (ECPrivateKeyParameters)keyPair.Private;

        var pubInfo = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(publicParam);
        var privInfo = PrivateKeyInfoFactory.CreatePrivateKeyInfo(privateParam);

        return (pubInfo.GetEncoded(), privInfo.GetEncoded());
    }

    public byte[] Sign(byte[] data, byte[] privateKey)
    {
        ArgumentNullException.ThrowIfNull(data);
        ArgumentNullException.ThrowIfNull(privateKey);

        var privateParam = (ECPrivateKeyParameters)PrivateKeyFactory.CreateKey(privateKey);

        var signer = new DsaDigestSigner(new ECDsaSigner(), _digestFactory());
        signer.Init(true, privateParam);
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
            var publicParam = (ECPublicKeyParameters)PublicKeyFactory.CreateKey(publicKey);

            var signer = new DsaDigestSigner(new ECDsaSigner(), _digestFactory());
            signer.Init(false, publicParam);
            signer.BlockUpdate(data, 0, data.Length);

            return signer.VerifySignature(signature);
        }
        catch
        {
            return false;
        }
    }
}
