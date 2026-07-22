using Cryptography.Algorithms.Exchange;
using Cryptography.Tests.Algorithms.Exchange.Base;

namespace Cryptography.Tests.Algorithms.Exchange;

public class EcdhNistP384Tests : ExchangeAlgorithmTestBase<EcdhNistP384>
{
    protected override string ExpectedIdentifier => "ECDH-NIST-P384";
}