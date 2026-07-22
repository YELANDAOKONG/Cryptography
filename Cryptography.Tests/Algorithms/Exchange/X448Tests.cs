using Cryptography.Algorithms.Exchange;
using Cryptography.Tests.Algorithms.Exchange.Base;

namespace Cryptography.Tests.Algorithms.Exchange;

public class X448Tests : ExchangeAlgorithmTestBase<X448>
{
    protected override string ExpectedIdentifier => "X448";
}