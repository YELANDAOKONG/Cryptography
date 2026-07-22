using Cryptography.Algorithms.Exchange;
using CryptographyTests.Algorithms.Exchange.Base;

namespace CryptographyTests.Algorithms.Exchange;

public class EcdhNistP256Tests : ExchangeAlgorithmTestBase<EcdhNistP256>
{
    protected override string ExpectedIdentifier => "ECDH-NIST-P256";
}