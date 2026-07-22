using Cryptography.Algorithms.Digest.Base;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;

namespace Cryptography.Algorithms.Digest;

public class Sha3256 : BouncyDigestAlgorithmBase
{
    public override string Identifier => "SHA3-256";

    protected override IDigest CreateDigest() => new Sha3Digest(256);
}
