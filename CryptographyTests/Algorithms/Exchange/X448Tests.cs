using Cryptography.Algorithms.Exchange;
using CryptographyTests.Algorithms.Exchange.Base;

namespace CryptographyTests.Algorithms.Exchange;

public class X448Tests : ExchangeAlgorithmTestBase<X448>
{
    protected override string ExpectedIdentifier => "X448";
}