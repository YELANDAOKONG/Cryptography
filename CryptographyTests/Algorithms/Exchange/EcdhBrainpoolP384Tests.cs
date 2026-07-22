using Cryptography.Algorithms.Exchange;
using CryptographyTests.Algorithms.Exchange.Base;

namespace CryptographyTests.Algorithms.Exchange;

public class EcdhBrainpoolP384Tests : ExchangeAlgorithmTestBase<EcdhBrainpoolP384>
{
    protected override string ExpectedIdentifier => "ECDH-BRAINPOOL-P384";
}