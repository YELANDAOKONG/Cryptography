using Cryptography.Algorithms.Signature.Base;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

namespace Cryptography.Algorithms.Signature;

public class Ed25519 : EdDsaAlgorithmBase
{
    public override string Identifier() => "ED25519";

    protected override IAsymmetricCipherKeyPairGenerator CreateKeyPairGenerator(SecureRandom random)
    {
        var gen = new Ed25519KeyPairGenerator();
        gen.Init(new Ed25519KeyGenerationParameters(random));
        return gen;
    }

    protected override ISigner CreateSigner() => new Ed25519Signer();
}