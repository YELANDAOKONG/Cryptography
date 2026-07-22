using Cryptography.Algorithms.Digest.Base;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;

namespace Cryptography.Algorithms.Digest;

public class Sha3384 : BouncyDigestAlgorithmBase
{
    public override string Identifier => "SHA3-384";

    protected override IDigest CreateDigest() => new Sha3Digest(384);
}
