using Cryptography.Algorithms.Authentication.Base;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Macs;

namespace Cryptography.Algorithms.Authentication;

public sealed class Aes256Cmac : FixedKeyMacAlgorithmBase
{
    public Aes256Cmac() : base("AES-256-CMAC", 32, 8, static () => new CMac(AesUtilities.CreateEngine())) { }
}
