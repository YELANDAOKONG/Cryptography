using Org.BouncyCastle.Crypto.Parameters;

using Cryptography.Algorithms.Signature.Base;

namespace Cryptography.Algorithms.Signature;

public sealed class HashSlhDsaShake256S : SlhDsaAlgorithmBase
{
    public HashSlhDsaShake256S()
        : base(SlhDsaParameters.slh_dsa_shake_256s_with_shake256, true, "HASHSLH-DSA-SHAKE-256S-WITH-SHAKE256") { }
}
