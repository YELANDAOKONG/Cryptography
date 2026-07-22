using Cryptography.Interfaces;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;

namespace Cryptography.Algorithms.Encapsulation.Base;

public abstract class MlKemBase : IEncapsulationAlgorithm
{
    private readonly MLKemParameters _parameters;
    private readonly SecureRandom _random;

    protected MlKemBase(MLKemParameters parameters)
    {
        _parameters = parameters;
        _random = new SecureRandom();
    }

    public abstract string Identifier { get; }

    public (byte[] PublicKey, byte[] PrivateKey) GenerateKeyPair()
    {
        var keyGenParameters = new MLKemKeyGenerationParameters(_random, _parameters);
        var keyGen = new MLKemKeyPairGenerator();
        keyGen.Init(keyGenParameters);

        var keyPair = keyGen.GenerateKeyPair();

        var pubInfo = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(keyPair.Public);
        var privInfo = PrivateKeyInfoFactory.CreatePrivateKeyInfo(keyPair.Private);

        return (pubInfo.GetEncoded(), privInfo.GetEncoded());
    }

    public (byte[] CipherText, byte[] SharedSecret) Encapsulate(byte[] publicKey)
    {
        ArgumentNullException.ThrowIfNull(publicKey);

        try
        {
            var pubKeyParams = (MLKemPublicKeyParameters)PublicKeyFactory.CreateKey(publicKey);
            var encapsulator = new MLKemEncapsulator(_parameters);
            encapsulator.Init(new ParametersWithRandom(pubKeyParams, _random));
            
            var cipherText = new byte[encapsulator.EncapsulationLength];
            var sharedSecret = new byte[encapsulator.SecretLength];
            
            encapsulator.Encapsulate(cipherText, sharedSecret);
            return (cipherText, sharedSecret);
        }
        catch (Exception ex)
        {
            throw new ArgumentException("Invalid public key format for ML-KEM.", nameof(publicKey), ex);
        }
    }

    public byte[] Decapsulate(byte[] cipherText, byte[] privateKey)
    {
        ArgumentNullException.ThrowIfNull(cipherText);
        ArgumentNullException.ThrowIfNull(privateKey);

        try
        {
            var privKeyParams = (MLKemPrivateKeyParameters)PrivateKeyFactory.CreateKey(privateKey);
            var decapsulator = new MLKemDecapsulator(_parameters);
            decapsulator.Init(privKeyParams);
            
            if (cipherText.Length != decapsulator.EncapsulationLength)
            {
                throw new ArgumentException($"Cipher text length mismatch. Expected {decapsulator.EncapsulationLength}, got {cipherText.Length}.");
            }

            var sharedSecret = new byte[decapsulator.SecretLength];

            decapsulator.Decapsulate(cipherText, sharedSecret);
            return sharedSecret;
        }
        catch (Exception ex)
        {
            throw new ArgumentException("Invalid private key or cipher text for ML-KEM.", ex);
        }
    }
}
