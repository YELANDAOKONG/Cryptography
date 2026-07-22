using Cryptography.Algorithms.Exchange.Base;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Agreement;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace Cryptography.Algorithms.Exchange;

public class X448 : XdhAlgorithmBase
{
    public override string Identifier() => "X448";

    protected override IAsymmetricCipherKeyPairGenerator CreateKeyPairGenerator(SecureRandom random)
    {
        var gen = new X448KeyPairGenerator();
        gen.Init(new X448KeyGenerationParameters(random));
        return gen;
    }

    protected override IRawAgreement CreateAgreement() => new X448Agreement();
}