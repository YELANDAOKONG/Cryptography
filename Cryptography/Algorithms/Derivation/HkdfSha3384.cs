using Cryptography.Algorithms.Derivation.Base;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;

namespace Cryptography.Algorithms.Derivation;

public class HkdfSha3384 : HkdfBase
{
    public override string Identifier => "HKDF/SHA3-384";
    protected override IDigest CreateDigest() => new Sha3Digest(384);
}
