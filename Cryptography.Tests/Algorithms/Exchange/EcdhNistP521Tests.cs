using Cryptography.Algorithms.Exchange;
using Cryptography.Tests.Algorithms.Exchange.Base;

namespace Cryptography.Tests.Algorithms.Exchange;

public class EcdhNistP521Tests : ExchangeAlgorithmTestBase<EcdhNistP521>
{
    protected override string ExpectedIdentifier => "ECDH-NIST-P521";
}