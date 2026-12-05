using Cryptography.Algorithms.Exchange.Base;
using Org.BouncyCastle.Crypto.Agreement;

namespace Cryptography.Algorithms.Exchange;

public sealed class Ffdhe3072 : FfdheAlgorithmBase
{
    public Ffdhe3072() : base("FFDHE-3072", DHStandardGroups.rfc7919_ffdhe3072) { }
}
