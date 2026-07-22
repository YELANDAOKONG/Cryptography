using Cryptography.Algorithms.Exchange;
using CryptographyTests.Algorithms.Exchange.Base;

namespace CryptographyTests.Algorithms.Exchange;

public class EcdhNistP384Tests : ExchangeAlgorithmTestBase<EcdhNistP384>
{
    protected override string ExpectedIdentifier => "ECDH-NIST-P384";
}