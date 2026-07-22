using Cryptography.Algorithms.Exchange;
using CryptographyTests.Algorithms.Exchange.Base;

namespace CryptographyTests.Algorithms.Exchange;

public class EcdhNistP521Tests : ExchangeAlgorithmTestBase<EcdhNistP521>
{
    protected override string ExpectedIdentifier => "ECDH-NIST-P521";
}