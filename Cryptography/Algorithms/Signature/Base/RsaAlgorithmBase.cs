using Cryptography.Interfaces;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;

namespace Cryptography.Algorithms.Signature.Base;

public abstract class RsaAlgorithmBase : ISignatureAlgorithm
{
    private readonly int _keySizeBits;
    private readonly Func<IDigest> _digestFactory;
    private readonly bool _isPss;
    private readonly string _id;

    protected RsaAlgorithmBase(int keySizeBits, Func<IDigest> digestFactory, bool isPss, string id)
    {
        _keySizeBits = keySizeBits;
        _digestFactory = digestFactory;
        _isPss = isPss;
        _id = id;
    }

    public string Identifier() => _id;

    public (byte[] PublicKey, byte[] PrivateKey) GenerateKeyPair()
    {
        var generator = new RsaKeyPairGenerator();
        var parameters = new RsaKeyGenerationParameters(
            Org.BouncyCastle.Math.BigInteger.ValueOf(65537),
            new SecureRandom(),
            _keySizeBits,
            25
        );
        generator.Init(parameters);
        var pair = generator.GenerateKeyPair();

        var pubInfo = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(pair.Public);
        var privInfo = PrivateKeyInfoFactory.CreatePrivateKeyInfo(pair.Private);

        return (pubInfo.GetEncoded(), privInfo.GetEncoded());
    }

    public byte[] Sign(byte[] data, byte[] privateKey)
    {
        ArgumentNullException.ThrowIfNull(data);
        ArgumentNullException.ThrowIfNull(privateKey);

        var keyParam = PrivateKeyFactory.CreateKey(privateKey);
        var signer = CreateSigner();
        
        signer.Init(true, keyParam);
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
            var keyParam = PublicKeyFactory.CreateKey(publicKey);
            var signer = CreateSigner();
            
            signer.Init(false, keyParam);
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
        var digest = _digestFactory();
        
        if (_isPss)
        {
            // PSS: Default salt length equals digest length
            var digestSize = digest.GetDigestSize();
            var saltLength = digestSize;

            // Calculate maximum possible salt length for this key size
            // emLen = ceil((modBits - 1) / 8)
            // Required: emLen >= hLen + sLen + 2
            var emBits = _keySizeBits - 1;
            var emLen = (emBits + 7) / 8;
            var maxSalt = emLen - digestSize - 2;

            // If the default salt length is too large for the key (e.g. RSA 1024 with SHA-512),
            // we clamp it to the maximum allowed.
            if (saltLength > maxSalt)
            {
                saltLength = Math.Max(0, maxSalt);
            }

            return new PssSigner(new RsaEngine(), digest, saltLength);
        }
        else
        {
            // PKCS1 v1.5
            return new RsaDigestSigner(digest);
        }
    }
}
