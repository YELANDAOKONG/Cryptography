using Cryptography.Algorithms.Derivation.Base;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;

namespace Cryptography.Algorithms.Derivation;

public class HkdfSha384 : HkdfBase
{
    public override string Identifier => "HKDF/SHA-384";
    
    protected override IDigest CreateDigest() => new Sha384Digest();
}
