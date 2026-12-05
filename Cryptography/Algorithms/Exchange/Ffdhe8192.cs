using Cryptography.Algorithms.Exchange.Base;
using Org.BouncyCastle.Crypto.Agreement;

namespace Cryptography.Algorithms.Exchange;

public sealed class Ffdhe8192 : FfdheAlgorithmBase
{
    public Ffdhe8192() : base("FFDHE-8192", DHStandardGroups.rfc7919_ffdhe8192) { }
}
