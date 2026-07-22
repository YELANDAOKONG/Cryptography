using System.Security.Cryptography;
using Cryptography.Algorithms.Digest.Base;

namespace Cryptography.Algorithms.Digest;

public class Sha512 : DigestAlgorithmBase
{
    public override string Identifier() => "SHA-512";

    protected override HashAlgorithm CreateHashAlgorithm() => SHA512.Create();
}