using Cryptography.Algorithms.Derivation.Base;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;

namespace Cryptography.Algorithms.Derivation;

public class HkdfSha3256 : HkdfBase
{
    public override string Identifier => "HKDF/SHA3-256";
    protected override IDigest CreateDigest() => new Sha3Digest(256);
}
