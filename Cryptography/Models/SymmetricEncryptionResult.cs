namespace Cryptography.Models;

public sealed record SymmetricEncryptionResult(byte[] CipherText, byte[] Iv);
