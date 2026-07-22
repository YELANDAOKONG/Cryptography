using Cryptography.Algorithms.Exchange;
using Cryptography.Tests.Algorithms.Exchange.Base;

namespace Cryptography.Tests.Algorithms.Exchange;

public class EcdhNistP256Tests : ExchangeAlgorithmTestBase<EcdhNistP256>
{
    protected override string ExpectedIdentifier => "ECDH-NIST-P256";
}