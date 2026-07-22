using Cryptography.Algorithms.Exchange;
using CryptographyTests.Algorithms.Exchange.Base;

namespace CryptographyTests.Algorithms.Exchange;

public class X25519Tests : ExchangeAlgorithmTestBase<X25519>
{
    protected override string ExpectedIdentifier => "X25519";
}