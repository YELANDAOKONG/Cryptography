using Cryptography.Algorithms.Exchange.Base;
using Org.BouncyCastle.Crypto.Agreement;

namespace Cryptography.Algorithms.Exchange;

public sealed class Ffdhe4096 : FfdheAlgorithmBase
{
    public Ffdhe4096() : base("FFDHE-4096", DHStandardGroups.rfc7919_ffdhe4096) { }
}
