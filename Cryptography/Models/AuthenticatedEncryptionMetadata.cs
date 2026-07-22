namespace Cryptography.Models;

public sealed record AuthenticatedEncryptionMetadata(byte[] Tag, byte[] Nonce);
