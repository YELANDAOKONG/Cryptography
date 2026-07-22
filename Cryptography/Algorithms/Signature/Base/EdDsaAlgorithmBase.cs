using Cryptography.Interfaces;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;

namespace Cryptography.Algorithms.Signature.Base;

public abstract class EdDsaAlgorithmBase : ISignatureAlgorithm
{
    public abstract string Identifier { get; }

    protected abstract IAsymmetricCipherKeyPairGenerator CreateKeyPairGenerator(SecureRandom random);
    protected abstract ISigner CreateSigner();

    public (byte[] PublicKey, byte[] PrivateKey) GenerateKeyPair()
    {
        var generator = CreateKeyPairGenerator(new SecureRandom());
        var pair = generator.GenerateKeyPair();

        var pub = (AsymmetricKeyParameter)pair.Public;
        var priv = (AsymmetricKeyParameter)pair.Private;

        var pubInfo = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(pub);
        var privInfo = PrivateKeyInfoFactory.CreatePrivateKeyInfo(priv);

        return (pubInfo.GetEncoded(), privInfo.GetEncoded());
    }

    public byte[] Sign(byte[] data, byte[] privateKey)
    {
        ArgumentNullException.ThrowIfNull(data);
        ArgumentNullException.ThrowIfNull(privateKey);

        var signer = CreateSigner();
        var keyParam = PrivateKeyFactory.CreateKey(privateKey);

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
            var signer = CreateSigner();
            var keyParam = PublicKeyFactory.CreateKey(publicKey);

            signer.Init(false, keyParam);
            signer.BlockUpdate(data, 0, data.Length);

            return signer.VerifySignature(signature);
        }
        catch (Exception)
        {
            return false;
        }
    }
}
