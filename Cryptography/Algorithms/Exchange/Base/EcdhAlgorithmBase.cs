using Cryptography.Interfaces;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Agreement;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;

namespace Cryptography.Algorithms.Exchange.Base;

public abstract class EcdhAlgorithmBase : IExchangeAlgorithm
{
    private readonly ECDomainParameters _domainParams;

    protected abstract string CurveName { get; }
    
    public abstract string Identifier { get; }

    protected EcdhAlgorithmBase()
    {
        // Resolve curve parameters by name
        var x9Params = ECNamedCurveTable.GetByName(CurveName);
        if (x9Params == null)
        {
            // Fallback for some naming conventions or custom curves if necessary
            throw new InvalidOperationException($"Could not find EC curve parameters for {CurveName}");
        }

        _domainParams = new ECDomainParameters(
            x9Params.Curve,
            x9Params.G,
            x9Params.N,
            x9Params.H,
            x9Params.GetSeed()
        );
    }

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

    public byte[] DeriveSharedSecret(byte[] privateKey, byte[] otherPartyPublicKey)
    {
        ArgumentNullException.ThrowIfNull(privateKey);
        ArgumentNullException.ThrowIfNull(otherPartyPublicKey);

        var privateParam = (ECPrivateKeyParameters)PrivateKeyFactory.CreateKey(privateKey);
        var publicParam = (ECPublicKeyParameters)PublicKeyFactory.CreateKey(otherPartyPublicKey);

        var agreement = new ECDHBasicAgreement();
        agreement.Init(privateParam);

        var result = agreement.CalculateAgreement(publicParam);
        var rawBytes = result.ToByteArrayUnsigned();

        var fieldSize = (_domainParams.Curve.FieldSize + 7) / 8;
        if (rawBytes.Length < fieldSize)
        {
            var padded = new byte[fieldSize];
            Array.Copy(rawBytes, 0, padded, fieldSize - rawBytes.Length, rawBytes.Length);
            return padded;
        }

        return rawBytes;
    }
}
