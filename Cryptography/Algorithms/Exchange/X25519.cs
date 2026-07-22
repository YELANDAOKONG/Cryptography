using Cryptography.Algorithms.Exchange.Base;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Agreement;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace Cryptography.Algorithms.Exchange;

public class X25519 : XdhAlgorithmBase
{
    public override string Identifier() => "X25519";

    protected override IAsymmetricCipherKeyPairGenerator CreateKeyPairGenerator(SecureRandom random)
    {
        var gen = new X25519KeyPairGenerator();
        gen.Init(new X25519KeyGenerationParameters(random));
        return gen;
    }

    protected override IRawAgreement CreateAgreement() => new X25519Agreement();
}