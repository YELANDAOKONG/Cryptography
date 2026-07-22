using Org.BouncyCastle.Crypto.Parameters;

using Cryptography.Algorithms.Signature.Base;

namespace Cryptography.Algorithms.Signature;

public sealed class HashSlhDsaShake192S : SlhDsaAlgorithmBase
{
    public HashSlhDsaShake192S()
        : base(SlhDsaParameters.slh_dsa_shake_192s_with_shake256, true, "HASHSLH-DSA-SHAKE-192S-WITH-SHAKE256") { }
}
