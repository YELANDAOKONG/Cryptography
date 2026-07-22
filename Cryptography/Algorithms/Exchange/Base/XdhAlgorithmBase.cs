using Cryptography.Interfaces;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;

namespace Cryptography.Algorithms.Exchange.Base;

public abstract class XdhAlgorithmBase : IExchangeAlgorithm
{
    public abstract string Identifier { get; }

    protected abstract IAsymmetricCipherKeyPairGenerator CreateKeyPairGenerator(SecureRandom random);

    protected abstract IRawAgreement CreateAgreement();

    public (byte[] PublicKey, byte[] PrivateKey) GenerateKeyPair()
    {
        var generator = CreateKeyPairGenerator(new SecureRandom());
        var pair = generator.GenerateKeyPair();

        var pubInfo = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(pair.Public);
        var privInfo = PrivateKeyInfoFactory.CreatePrivateKeyInfo(pair.Private);

        return (pubInfo.GetEncoded(), privInfo.GetEncoded());
    }

    public byte[] DeriveSharedSecret(byte[] privateKey, byte[] otherPartyPublicKey)
    {
        ArgumentNullException.ThrowIfNull(privateKey);
        ArgumentNullException.ThrowIfNull(otherPartyPublicKey);

        var privParam = PrivateKeyFactory.CreateKey(privateKey);
        var pubParam = PublicKeyFactory.CreateKey(otherPartyPublicKey);

        var agreement = CreateAgreement();
        agreement.Init(privParam);

        var secret = new byte[agreement.AgreementSize];
        agreement.CalculateAgreement(pubParam, secret, 0);

        return secret;
    }
}
