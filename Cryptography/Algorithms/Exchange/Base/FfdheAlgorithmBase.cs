using Cryptography.Interfaces;
using Org.BouncyCastle.Crypto.Agreement;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.X509;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

namespace Cryptography.Algorithms.Exchange.Base;

/// <summary>Performs finite-field Diffie–Hellman in a named RFC 7919 group.</summary>
public abstract class FfdheAlgorithmBase : IExchangeAlgorithm
{
    private readonly DHParameters _group;

    protected FfdheAlgorithmBase(string identifier, DHParameters group)
    {
        Identifier = identifier;
        _group = group;
    }

    public string Identifier { get; }

    public int SharedSecretSizeBytes => (_group.P.BitLength + 7) / 8;

    public (byte[] PublicKey, byte[] PrivateKey) GenerateKeyPair()
    {
        var generator = new DHKeyPairGenerator();
        generator.Init(new DHKeyGenerationParameters(new SecureRandom(), _group));
        var pair = generator.GenerateKeyPair();

        return (SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(pair.Public).GetDerEncoded(),
            PrivateKeyInfoFactory.CreatePrivateKeyInfo(pair.Private).GetDerEncoded());
    }

    public byte[] DeriveSharedSecret(byte[] privateKey, byte[] otherPartyPublicKey)
    {
        ArgumentNullException.ThrowIfNull(privateKey);
        ArgumentNullException.ThrowIfNull(otherPartyPublicKey);
        if (PrivateKeyFactory.CreateKey(privateKey) is not DHPrivateKeyParameters privateParameters
            || !IsExpectedGroup(privateParameters.Parameters)
            || privateParameters.X.CompareTo(BigInteger.One) <= 0
            || privateParameters.X.CompareTo(_group.Q) >= 0)
        {
            throw new ArgumentException("The private key is invalid for this FFDHE group.", nameof(privateKey));
        }

        if (PublicKeyFactory.CreateKey(otherPartyPublicKey) is not DHPublicKeyParameters publicParameters
            || !IsExpectedGroup(publicParameters.Parameters))
        {
            throw new ArgumentException("The public key is invalid for this FFDHE group.", nameof(otherPartyPublicKey));
        }

        // PKCS #3 does not carry Q. Rebuild with the named group to validate subgroup membership.
        var peer = new DHPublicKeyParameters(publicParameters.Y, _group);
        var agreement = new DHBasicAgreement();
        agreement.Init(new DHPrivateKeyParameters(privateParameters.X, _group));
        return BigIntegers.AsUnsignedByteArray(SharedSecretSizeBytes, agreement.CalculateAgreement(peer));
    }

    private bool IsExpectedGroup(DHParameters parameters) =>
        parameters.P.Equals(_group.P) && parameters.G.Equals(_group.G)
        && (parameters.Q is null || parameters.Q.Equals(_group.Q));
}
