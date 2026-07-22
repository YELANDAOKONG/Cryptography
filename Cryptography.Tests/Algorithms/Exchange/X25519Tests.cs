using Cryptography.Algorithms.Exchange;
using Cryptography.Tests.Algorithms.Exchange.Base;

namespace Cryptography.Tests.Algorithms.Exchange;

public class X25519Tests : ExchangeAlgorithmTestBase<X25519>
{
    protected override string ExpectedIdentifier => "X25519";
}