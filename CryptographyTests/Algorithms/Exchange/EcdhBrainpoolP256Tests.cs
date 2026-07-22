using Cryptography.Algorithms.Exchange;
using CryptographyTests.Algorithms.Exchange.Base;

namespace CryptographyTests.Algorithms.Exchange;

public class EcdhBrainpoolP256Tests : ExchangeAlgorithmTestBase<EcdhBrainpoolP256>
{
    protected override string ExpectedIdentifier => "ECDH-BRAINPOOL-P256";
}