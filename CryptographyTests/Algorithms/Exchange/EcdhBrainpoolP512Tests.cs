using Cryptography.Algorithms.Exchange;
using CryptographyTests.Algorithms.Exchange.Base;

namespace CryptographyTests.Algorithms.Exchange;

public class EcdhBrainpoolP512Tests : ExchangeAlgorithmTestBase<EcdhBrainpoolP512>
{
    protected override string ExpectedIdentifier => "ECDH-BRAINPOOL-P512";
}