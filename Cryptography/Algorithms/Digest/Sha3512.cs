using Cryptography.Algorithms.Digest.Base;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;

namespace Cryptography.Algorithms.Digest;

public class Sha3512 : BouncyDigestAlgorithmBase
{
    public override string Identifier => "SHA3-512";

    protected override IDigest CreateDigest() => new Sha3Digest(512);
}
