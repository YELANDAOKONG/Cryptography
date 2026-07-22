using Cryptography.Algorithms.Exchange;
using Cryptography.Tests.Algorithms.Exchange.Base;

namespace Cryptography.Tests.Algorithms.Exchange;

public class EcdhSecp256K1Tests : ExchangeAlgorithmTestBase<EcdhSecp256K1>
{
    protected override string ExpectedIdentifier => "ECDH-SECP256K1";
}