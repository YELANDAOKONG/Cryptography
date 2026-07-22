using Org.BouncyCastle.Pqc.Crypto.Falcon;

using Cryptography.Algorithms.Signature.Base;

namespace Cryptography.Algorithms.Signature;

public sealed class FnDsa512 : FnDsaAlgorithmBase
{
    public FnDsa512() : base(FalconParameters.falcon_512, "FN-DSA-512") { }
}
