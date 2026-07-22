using Org.BouncyCastle.Pqc.Crypto.Falcon;

using Cryptography.Algorithms.Signature.Base;

namespace Cryptography.Algorithms.Signature;

public sealed class FnDsa1024 : FnDsaAlgorithmBase
{
    public FnDsa1024() : base(FalconParameters.falcon_1024, "FN-DSA-1024") { }
}
