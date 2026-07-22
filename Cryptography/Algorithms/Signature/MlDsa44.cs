using Cryptography.Algorithms.Signature.Base;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Pqc.Crypto.Crystals.Dilithium;

namespace Cryptography.Algorithms.Signature;

public class MlDsa44 : MlDsaAlgorithmBase
{
    public MlDsa44() : base(MLDsaParameters.ml_dsa_44, false, "ML-DSA-44") { }
}

public class HashMlDsa44 : MlDsaAlgorithmBase
{
    // Corresponds to ml_dsa_44_with_sha512 (HashML-DSA-44)
    public HashMlDsa44() : base(MLDsaParameters.ml_dsa_44_with_sha512, true, "HASHML-DSA-44") { }
}