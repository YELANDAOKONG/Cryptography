using Cryptography.Algorithms.Authentication.Base;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Macs;

namespace Cryptography.Algorithms.Authentication;

public sealed class Aes192Cmac : FixedKeyMacAlgorithmBase
{
    public Aes192Cmac() : base("AES-192-CMAC", 24, 8, static () => new CMac(AesUtilities.CreateEngine())) { }
}
