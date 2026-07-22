using Cryptography.Entities;
using Cryptography.Enums;
using Cryptography.Factory;
using Cryptography.Interfaces;
using Cryptography.Models;
using Cryptography.Tools;

namespace Cryptography.Tests.Tools;

public class KeyWrapperTests
{
    private static byte[] CreatePassword() => "test-password-12345"u8.ToArray();
    private static byte[] CreatePlaintextKey() => new byte[32] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32 };

    [Fact]
    public void Encrypt_And_Decrypt_ShouldRoundTrip()
    {
        var storage = new PrivateKeyStorage { KeyId = Guid.NewGuid() };
        var plaintext = CreatePlaintextKey();
        var password = CreatePassword();

        KeyWrapper.Encrypt(storage, plaintext, password);

        Assert.True(storage.IsEncrypted);
        Assert.NotEqual(plaintext, storage.KeyData);
        Assert.NotEmpty(storage.Salt);
        Assert.NotEmpty(storage.Iv);

        var decrypted = KeyWrapper.Decrypt(storage, password);

        Assert.Equal(plaintext, decrypted);
    }

    [Fact]
    public void Decrypt_WithWrongPassword_ShouldThrow()
    {
        var storage = new PrivateKeyStorage { KeyId = Guid.NewGuid() };
        var plaintext = CreatePlaintextKey();
        var password = CreatePassword();

        KeyWrapper.Encrypt(storage, plaintext, password);

        Assert.ThrowsAny<Exception>(() =>
            KeyWrapper.Decrypt(storage, "wrong-password"u8.ToArray()));
    }

    [Fact]
    public void Decrypt_WhenNotEncrypted_ShouldReturnKeyDataDirectly()
    {
        var plaintext = CreatePlaintextKey();
        var storage = new PrivateKeyStorage
        {
            KeyId = Guid.NewGuid(),
            KeyData = plaintext,
            IsEncrypted = false
        };

        var result = KeyWrapper.Decrypt(storage, CreatePassword());

        Assert.Equal(plaintext, result);
    }

    [Fact]
    public void Encrypt_ShouldPopulateEncryptionMetadata()
    {
        var storage = new PrivateKeyStorage { KeyId = Guid.NewGuid() };
        var plaintext = CreatePlaintextKey();

        KeyWrapper.Encrypt(
            storage, plaintext, CreatePassword(),
            EncryptionAlgorithms.Aes256Gcm,
            DerivationAlgorithms.Argon2Id);

        Assert.Equal(EncryptionAlgorithms.Aes256Gcm, storage.EncryptionAlgorithm);
        Assert.Equal(DerivationAlgorithms.Argon2Id, storage.KdfAlgorithm);
        Assert.True(storage.IsEncrypted);
    }

    [Fact]
    public void Encrypt_WithAes128Gcm_ShouldRoundTrip()
    {
        var storage = new PrivateKeyStorage { KeyId = Guid.NewGuid() };
        var plaintext = CreatePlaintextKey();

        KeyWrapper.Encrypt(
            storage, plaintext, CreatePassword(),
            EncryptionAlgorithms.Aes128Gcm,
            DerivationAlgorithms.Pbkdf2Sha256);

        var decrypted = KeyWrapper.Decrypt(storage, CreatePassword());

        Assert.Equal(plaintext, decrypted);
    }

    [Fact]
    public void Encrypt_WithChaCha20_ShouldRoundTrip()
    {
        var storage = new PrivateKeyStorage { KeyId = Guid.NewGuid() };
        var plaintext = CreatePlaintextKey();

        KeyWrapper.Encrypt(
            storage, plaintext, CreatePassword(),
            EncryptionAlgorithms.ChaCha20Poly1305,
            DerivationAlgorithms.Scrypt);

        var decrypted = KeyWrapper.Decrypt(storage, CreatePassword());

        Assert.Equal(plaintext, decrypted);
    }

    [Fact]
    public void Encrypt_WithEmptyPlaintext_ShouldRoundTrip()
    {
        var storage = new PrivateKeyStorage { KeyId = Guid.NewGuid() };
        var plaintext = Array.Empty<byte>();

        KeyWrapper.Encrypt(storage, plaintext, CreatePassword());

        var decrypted = KeyWrapper.Decrypt(storage, CreatePassword());

        Assert.Equal(plaintext, decrypted);
    }

    [Fact]
    public void DecryptAll_ShouldDecryptAllKeys()
    {
        var password = CreatePassword();
        var plaintextMaster = new byte[] { 10, 20, 30 };
        var plaintextSub = new byte[] { 40, 50, 60 };

        var masterStorage = new PrivateKeyStorage { KeyId = Guid.NewGuid() };
        var subStorage = new PrivateKeyStorage { KeyId = Guid.NewGuid() };

        KeyWrapper.Encrypt(masterStorage, plaintextMaster, password);
        KeyWrapper.Encrypt(subStorage, plaintextSub, password);

        var priv = new PrivateCertificate
        {
            CertificateId = Guid.NewGuid(),
            MasterKey = masterStorage,
            SubKeys = new List<PrivateKeyStorage> { subStorage }
        };

        KeyWrapper.DecryptAll(priv, password);

        Assert.False(priv.MasterKey.IsEncrypted);
        Assert.Equal(plaintextMaster, priv.MasterKey.KeyData);
        Assert.False(priv.SubKeys[0].IsEncrypted);
        Assert.Equal(plaintextSub, priv.SubKeys[0].KeyData);
    }

    [Fact]
    public void Encrypt_WithNullStorage_ShouldThrow()
    {
        Assert.Throws<ArgumentNullException>(() =>
            KeyWrapper.Encrypt(null!, CreatePlaintextKey(), CreatePassword()));
    }

    [Fact]
    public void Decrypt_WithNullStorage_ShouldThrow()
    {
        Assert.Throws<ArgumentNullException>(() =>
            KeyWrapper.Decrypt(null!, CreatePassword()));
    }
}