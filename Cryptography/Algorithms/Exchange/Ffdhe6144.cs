using Cryptography.Algorithms.Exchange.Base;
using Org.BouncyCastle.Crypto.Agreement;

namespace Cryptography.Algorithms.Exchange;

public sealed class Ffdhe6144 : FfdheAlgorithmBase
{
    public Ffdhe6144() : base("FFDHE-6144", DHStandardGroups.rfc7919_ffdhe6144) { }
}
