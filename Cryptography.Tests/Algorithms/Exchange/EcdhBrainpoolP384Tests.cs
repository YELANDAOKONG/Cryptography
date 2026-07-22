using Cryptography.Algorithms.Exchange;
using Cryptography.Tests.Algorithms.Exchange.Base;

namespace Cryptography.Tests.Algorithms.Exchange;

public class EcdhBrainpoolP384Tests : ExchangeAlgorithmTestBase<EcdhBrainpoolP384>
{
    protected override string ExpectedIdentifier => "ECDH-BRAINPOOL-P384";
}