using Cryptography.Interfaces;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Pqc.Crypto.Crystals.Dilithium;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;

namespace Cryptography.Algorithms.Signature.Base;

public abstract class MlDsaAlgorithmBase : ISignatureAlgorithm
{
    private readonly MLDsaParameters _parameters;
    private readonly bool _isHashMl;
    private readonly string _identifier;

    protected MlDsaAlgorithmBase(MLDsaParameters parameters, bool isHashMl, string identifier)
    {
        _parameters = parameters;
        _isHashMl = isHashMl;
        _identifier = identifier;
    }

    public string Identifier() => _identifier;

    public (byte[] PublicKey, byte[] PrivateKey) GenerateKeyPair()
    {
        var keyGen = new MLDsaKeyPairGenerator();
        keyGen.Init(new MLDsaKeyGenerationParameters(new SecureRandom(), _parameters));

        var keyPair = keyGen.GenerateKeyPair();

        var pubInfo = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(keyPair.Public);
        var privInfo = PrivateKeyInfoFactory.CreatePrivateKeyInfo(keyPair.Private);

        return (pubInfo.GetEncoded(), privInfo.GetEncoded());
    }

    public byte[] Sign(byte[] data, byte[] privateKey)
    {
        ArgumentNullException.ThrowIfNull(data);
        ArgumentNullException.ThrowIfNull(privateKey);

        var privKeyParams = (MLDsaPrivateKeyParameters)PrivateKeyFactory.CreateKey(privateKey);
        var signer = CreateSigner();
        
        signer.Init(true, privKeyParams);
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
            var pubKeyParams = (MLDsaPublicKeyParameters)PublicKeyFactory.CreateKey(publicKey);
            var signer = CreateSigner();
            
            signer.Init(false, pubKeyParams);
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
        return _isHashMl 
            ? new HashMLDsaSigner(_parameters, true) 
            : new MLDsaSigner(_parameters, true);
    }
}