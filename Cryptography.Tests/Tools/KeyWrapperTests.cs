using System.Security.Cryptography;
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
        Assert.Equal(1, storage.FormatVersion);
        Assert.NotEmpty(storage.KdfParameters);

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

        Assert.ThrowsAny<CryptographicException>(() =>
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
    public void Encrypt_WithEmptyPlaintext_ShouldThrow()
    {
        var storage = new PrivateKeyStorage { KeyId = Guid.NewGuid() };
        var plaintext = Array.Empty<byte>();

        Assert.Throws<ArgumentException>(() =>
            KeyWrapper.Encrypt(storage, plaintext, CreatePassword()));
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
    public void Decrypt_SubKeyFoundById_ShouldReturnPlaintext()
    {
        var password = CreatePassword();
        var plaintext = "sub-key-material"u8.ToArray();
        var subKey = new PrivateKeyStorage { KeyId = Guid.NewGuid() };
        KeyWrapper.Encrypt(subKey, plaintext, password);
        var privateCertificate = new PrivateCertificate
        {
            MasterKey = new PrivateKeyStorage { KeyId = Guid.NewGuid() },
            SubKeys = [subKey]
        };

        var found = privateCertificate.FindKey(subKey.KeyId);

        Assert.NotNull(found);
        Assert.Equal(plaintext, KeyWrapper.Decrypt(found, password));
    }

    [Fact]
    public void DecryptAll_WhenOneSubKeyFails_ShouldNotModifyCertificate()
    {
        var password = CreatePassword();
        var master = new PrivateKeyStorage { KeyId = Guid.NewGuid() };
        var firstSubKey = new PrivateKeyStorage { KeyId = Guid.NewGuid() };
        var secondSubKey = new PrivateKeyStorage { KeyId = Guid.NewGuid() };
        KeyWrapper.Encrypt(master, "master"u8.ToArray(), password);
        KeyWrapper.Encrypt(firstSubKey, "first"u8.ToArray(), password);
        KeyWrapper.Encrypt(secondSubKey, "second"u8.ToArray(), password);
        secondSubKey.Tag![0] ^= 0x01;
        var privateCertificate = new PrivateCertificate
        {
            MasterKey = master,
            SubKeys = [firstSubKey, secondSubKey]
        };
        var masterCipherText = master.KeyData.ToArray();
        var firstCipherText = firstSubKey.KeyData.ToArray();

        Assert.ThrowsAny<CryptographicException>(() =>
            KeyWrapper.DecryptAll(privateCertificate, password));

        Assert.Same(master, privateCertificate.MasterKey);
        Assert.Same(firstSubKey, privateCertificate.SubKeys[0]);
        Assert.True(privateCertificate.MasterKey.IsEncrypted);
        Assert.True(privateCertificate.SubKeys[0].IsEncrypted);
        Assert.Equal(masterCipherText, privateCertificate.MasterKey.KeyData);
        Assert.Equal(firstCipherText, privateCertificate.SubKeys[0].KeyData);
    }

    [Fact]
    public void Encrypt_WithCbc_ShouldRejectUnauthenticatedWrapping()
    {
        var storage = new PrivateKeyStorage { KeyId = Guid.NewGuid() };

        Assert.Throws<NotSupportedException>(() => KeyWrapper.Encrypt(
            storage,
            CreatePlaintextKey(),
            CreatePassword(),
            EncryptionAlgorithms.Aes256Cbc));
    }

    [Fact]
    public void Encrypt_WithHkdf_ShouldRejectNonPasswordDerivation()
    {
        var storage = new PrivateKeyStorage { KeyId = Guid.NewGuid() };

        Assert.Throws<NotSupportedException>(() => KeyWrapper.Encrypt(
            storage,
            CreatePlaintextKey(),
            CreatePassword(),
            derivationAlgorithm: DerivationAlgorithms.HkdfSha256));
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

    [Fact]
    public void Decrypt_AfterKeyIdTampering_ShouldThrow()
    {
        var storage = new PrivateKeyStorage { KeyId = Guid.NewGuid() };
        KeyWrapper.Encrypt(storage, CreatePlaintextKey(), CreatePassword());
        storage.KeyId = Guid.NewGuid();

        Assert.ThrowsAny<CryptographicException>(() =>
            KeyWrapper.Decrypt(storage, CreatePassword()));
    }

    [Fact]
    public void Decrypt_AfterKdfParameterTampering_ShouldThrow()
    {
        var storage = new PrivateKeyStorage { KeyId = Guid.NewGuid() };
        KeyWrapper.Encrypt(storage, CreatePlaintextKey(), CreatePassword());
        storage.KdfParameters[PasswordDerivationParameterNames.Iterations]++;

        Assert.ThrowsAny<CryptographicException>(() =>
            KeyWrapper.Decrypt(storage, CreatePassword()));
    }

    [Fact]
    public void Decrypt_AfterEnvelopeDowngrade_ShouldRequireLegacyOptIn()
    {
        var storage = new PrivateKeyStorage { KeyId = Guid.NewGuid() };
        KeyWrapper.Encrypt(storage, CreatePlaintextKey(), CreatePassword());
        storage.FormatVersion = 0;
        storage.EncryptionAlgorithm = EncryptionAlgorithms.Aes256Cbc;

        Assert.ThrowsAny<CryptographicException>(() =>
            KeyWrapper.Decrypt(storage, CreatePassword()));
    }

    [Fact]
    public void Decrypt_WithLegacyEnvelopeOptIn_ShouldRoundTrip()
    {
        var plaintext = CreatePlaintextKey();
        var password = CreatePassword();
        var derivation = (IPasswordDerivationAlgorithm)AlgorithmFactory.GetAlgorithm(
            AlgorithmType.Derivation,
            DerivationAlgorithms.Pbkdf2Sha256);
        var encryption = (ICbcEncryptionAlgorithm)AlgorithmFactory.GetAlgorithm(
            AlgorithmType.Encryption,
            EncryptionAlgorithms.Aes256Cbc);
        var salt = derivation.GenerateSalt();
        var wrappingKey = derivation.DeriveKey(password, salt, encryption.KeySizeBytes);

        try
        {
            var encrypted = encryption.Encrypt(plaintext, wrappingKey);
            var storage = new PrivateKeyStorage
            {
                KeyId = Guid.NewGuid(),
                FormatVersion = 0,
                IsEncrypted = true,
                KeyData = encrypted.CipherText,
                EncryptionAlgorithm = EncryptionAlgorithms.Aes256Cbc,
                KdfAlgorithm = DerivationAlgorithms.Pbkdf2Sha256,
                Salt = salt,
                Iv = encrypted.Iv
            };

            Assert.ThrowsAny<CryptographicException>(() =>
                KeyWrapper.Decrypt(storage, password));
            Assert.Equal(
                plaintext,
                KeyWrapper.Decrypt(storage, password, allowLegacyFormat: true));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(wrappingKey);
            CryptographicOperations.ZeroMemory(password);
        }
    }

    [Fact]
    public void Decrypt_WithExcessiveKdfCost_ShouldRejectBeforeDerivation()
    {
        var storage = new PrivateKeyStorage { KeyId = Guid.NewGuid() };
        KeyWrapper.Encrypt(storage, CreatePlaintextKey(), CreatePassword());
        storage.KdfParameters[PasswordDerivationParameterNames.MemorySizeKiB] = long.MaxValue;

        Assert.ThrowsAny<CryptographicException>(() =>
            KeyWrapper.Decrypt(storage, CreatePassword()));
    }
}
