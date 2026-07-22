using Cryptography.Algorithms.Signature.Base;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Pqc.Crypto.Crystals.Dilithium;

namespace Cryptography.Algorithms.Signature;

public class MlDsa65 : MlDsaAlgorithmBase
{
    public MlDsa65() : base(MLDsaParameters.ml_dsa_65, false, "ML-DSA-65") { }
}

public class HashMlDsa65 : MlDsaAlgorithmBase
{
    public HashMlDsa65() : base(MLDsaParameters.ml_dsa_65_with_sha512, true, "HASHML-DSA-65") { }
}