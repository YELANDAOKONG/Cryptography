namespace Cryptography.Models;

public enum AlgorithmType : int
{
    Unknown = 0,
    Authentication = 1,
    Derivation = 2,
    Digest = 3,
    Encapsulation = 4,
    Encoding = 5,
    Encryption = 6,
    Exchange = 7,
    Signature = 8,
    AsymmetricEncryption = 9,
}
