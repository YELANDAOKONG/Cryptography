using Cryptography.Algorithms.Signature.Base;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Pqc.Crypto.Crystals.Dilithium;

namespace Cryptography.Algorithms.Signature;

public class MlDsa87 : MlDsaAlgorithmBase
{
    public MlDsa87() : base(MLDsaParameters.ml_dsa_87, false, "ML-DSA-87") { }
}

public class HashMlDsa87 : MlDsaAlgorithmBase
{
    public HashMlDsa87() : base(MLDsaParameters.ml_dsa_87_with_sha512, true, "HASHML-DSA-87") { }
}