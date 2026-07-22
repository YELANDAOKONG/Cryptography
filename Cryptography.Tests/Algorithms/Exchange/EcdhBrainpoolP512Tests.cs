using Cryptography.Algorithms.Exchange;
using Cryptography.Tests.Algorithms.Exchange.Base;

namespace Cryptography.Tests.Algorithms.Exchange;

public class EcdhBrainpoolP512Tests : ExchangeAlgorithmTestBase<EcdhBrainpoolP512>
{
    protected override string ExpectedIdentifier => "ECDH-BRAINPOOL-P512";
}