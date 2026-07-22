using System.Security.Cryptography;

using Cryptography.Entities;
using Cryptography.Interfaces;

namespace Cryptography.Tools;

public static class KeyPairValidator
{
    private const int ChallengeSizeBytes = 32;

    public static bool Matches(KeyMaterial publicKey, byte[] privateKey)
    {
        ArgumentNullException.ThrowIfNull(publicKey);
        ArgumentNullException.ThrowIfNull(privateKey);

        try
        {
            return publicKey.GetAlgorithm() switch
            {
                ISignatureAlgorithm signature => MatchesSignature(signature, publicKey.PublicKey, privateKey),
                IExchangeAlgorithm exchange => MatchesExchange(exchange, publicKey.PublicKey, privateKey),
                IEncapsulationAlgorithm encapsulation => MatchesEncapsulation(
                    encapsulation,
                    publicKey.PublicKey,
                    privateKey),
                IAsymmetricEncryptionAlgorithm encryption => MatchesEncryption(
                    encryption,
                    publicKey.PublicKey,
                    privateKey),
                _ => false
            };
        }
        catch (CryptographicException)
        {
            return false;
        }
        catch (ArgumentException)
        {
            return false;
        }
        catch (InvalidCastException)
        {
            return false;
        }
        catch (NotSupportedException)
        {
            return false;
        }
    }

    private static bool MatchesSignature(
        ISignatureAlgorithm algorithm,
        byte[] publicKey,
        byte[] privateKey)
    {
        var challenge = RandomNumberGenerator.GetBytes(ChallengeSizeBytes);
        try
        {
            var signature = algorithm.Sign(challenge, privateKey);
            return algorithm.Verify(challenge, signature, publicKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(challenge);
        }
    }

    private static bool MatchesExchange(
        IExchangeAlgorithm algorithm,
        byte[] publicKey,
        byte[] privateKey)
    {
        var (peerPublicKey, peerPrivateKey) = algorithm.GenerateKeyPair();
        byte[]? firstSecret = null;
        byte[]? secondSecret = null;

        try
        {
            firstSecret = algorithm.DeriveSharedSecret(privateKey, peerPublicKey);
            secondSecret = algorithm.DeriveSharedSecret(peerPrivateKey, publicKey);
            return CryptographicOperations.FixedTimeEquals(firstSecret, secondSecret);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(peerPrivateKey);
            ZeroMemory(firstSecret);
            ZeroMemory(secondSecret);
        }
    }

    private static bool MatchesEncapsulation(
        IEncapsulationAlgorithm algorithm,
        byte[] publicKey,
        byte[] privateKey)
    {
        var (cipherText, encapsulatedSecret) = algorithm.Encapsulate(publicKey);
        byte[]? decapsulatedSecret = null;

        try
        {
            decapsulatedSecret = algorithm.Decapsulate(cipherText, privateKey);
            return CryptographicOperations.FixedTimeEquals(encapsulatedSecret, decapsulatedSecret);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(encapsulatedSecret);
            ZeroMemory(decapsulatedSecret);
        }
    }

    private static bool MatchesEncryption(
        IAsymmetricEncryptionAlgorithm algorithm,
        byte[] publicKey,
        byte[] privateKey)
    {
        var plaintextLength = Math.Min(ChallengeSizeBytes, algorithm.MaxPlaintextSizeBytes);
        var plaintext = RandomNumberGenerator.GetBytes(plaintextLength);
        byte[]? decrypted = null;

        try
        {
            var cipherText = algorithm.Encrypt(plaintext, publicKey);
            decrypted = algorithm.Decrypt(cipherText, privateKey);
            return CryptographicOperations.FixedTimeEquals(plaintext, decrypted);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
            ZeroMemory(decrypted);
        }
    }

    private static void ZeroMemory(byte[]? value)
    {
        if (value is not null)
        {
            CryptographicOperations.ZeroMemory(value);
        }
    }
}
