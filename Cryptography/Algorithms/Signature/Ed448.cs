using Cryptography.Algorithms.Signature.Base;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

namespace Cryptography.Algorithms.Signature;

public class Ed448 : EdDsaAlgorithmBase
{
    public override string Identifier() => "ED448";

    protected override IAsymmetricCipherKeyPairGenerator CreateKeyPairGenerator(SecureRandom random)
    {
        var gen = new Ed448KeyPairGenerator();
        gen.Init(new Ed448KeyGenerationParameters(random));
        return gen;
    }

    protected override ISigner CreateSigner() => new Ed448Signer(Array.Empty<byte>());
}