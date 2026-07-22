using Cryptography.Algorithms.Exchange;
using Cryptography.Tests.Algorithms.Exchange.Base;

namespace Cryptography.Tests.Algorithms.Exchange;

public class EcdhBrainpoolP256Tests : ExchangeAlgorithmTestBase<EcdhBrainpoolP256>
{
    protected override string ExpectedIdentifier => "ECDH-BRAINPOOL-P256";
}