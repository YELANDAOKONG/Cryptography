using System.Security.Cryptography;
using Cryptography.Algorithms.Digest.Base;

namespace Cryptography.Algorithms.Digest;

public class Sha256 : DigestAlgorithmBase
{
    public override string Identifier() => "SHA-256";

    protected override HashAlgorithm CreateHashAlgorithm() => SHA256.Create();
}