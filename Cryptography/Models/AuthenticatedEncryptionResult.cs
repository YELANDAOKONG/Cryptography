namespace Cryptography.Models;

public sealed record AuthenticatedEncryptionResult(byte[] CipherText, byte[] Tag, byte[] Nonce);
