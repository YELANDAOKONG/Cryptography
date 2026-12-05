using Cryptography.Algorithms.Exchange.Base;
using Org.BouncyCastle.Crypto.Agreement;

namespace Cryptography.Algorithms.Exchange;

public sealed class Ffdhe2048 : FfdheAlgorithmBase
{
    public Ffdhe2048() : base("FFDHE-2048", DHStandardGroups.rfc7919_ffdhe2048) { }
}
