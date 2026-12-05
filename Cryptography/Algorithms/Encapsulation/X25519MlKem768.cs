using System.Security.Cryptography;
using Cryptography.Interfaces;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace Cryptography.Algorithms.Encapsulation;

/// <summary>Provides the X25519MLKEM768 key agreement primitive for TLS 1.3 (RFC 10024).</summary>
public sealed class X25519MlKem768 : IEncapsulationAlgorithm
{
    private const int MlKemPublicKeySize = 1184;
    private const int MlKemCipherTextSize = 1088;
    private const int MlKemSeedSize = 64;
    private const int MlKemSecretSize = 32;
    private static readonly MLKemParameters Parameters = MLKemParameters.ml_kem_768;

    public string Identifier => "X25519MLKEM768";
    public int PublicKeySizeBytes => MlKemPublicKeySize + X25519PublicKeyParameters.KeySize;
    public int PrivateKeySizeBytes => MlKemSeedSize + X25519PrivateKeyParameters.KeySize;
    public int CipherTextSizeBytes => MlKemCipherTextSize + X25519PublicKeyParameters.KeySize;
    public int SharedSecretSizeBytes => MlKemSecretSize + X25519PrivateKeyParameters.SecretSize;

    public (byte[] PublicKey, byte[] PrivateKey) GenerateKeyPair()
    {
        var random = new SecureRandom();
        var generator = new MLKemKeyPairGenerator();
        generator.Init(new MLKemKeyGenerationParameters(random, Parameters));
        var mlKemKeyPair = generator.GenerateKeyPair();
        var x25519Key = new X25519PrivateKeyParameters(random);

        var publicKey = new byte[PublicKeySizeBytes];
        ((MLKemPublicKeyParameters)mlKemKeyPair.Public).GetEncoded().CopyTo(publicKey, 0);
        x25519Key.GeneratePublicKey().Encode(publicKey, MlKemPublicKeySize);

        var seed = ((MLKemPrivateKeyParameters)mlKemKeyPair.Private).GetSeed();
        try
        {
            var privateKey = new byte[PrivateKeySizeBytes];
            seed.CopyTo(privateKey, 0);
            x25519Key.Encode(privateKey, MlKemSeedSize);
            return (publicKey, privateKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    public (byte[] CipherText, byte[] SharedSecret) Encapsulate(byte[] publicKey)
    {
        ArgumentNullException.ThrowIfNull(publicKey);
        if (publicKey.Length != PublicKeySizeBytes)
        {
            throw new ArgumentException("The public share must be 1216 bytes.", nameof(publicKey));
        }

        var random = new SecureRandom();
        var mlKemKey = MLKemPublicKeyParameters.FromEncoding(Parameters, publicKey[..MlKemPublicKeySize]);
        var x25519Peer = new X25519PublicKeyParameters(publicKey.AsSpan(MlKemPublicKeySize));
        var x25519Key = new X25519PrivateKeyParameters(random);
        var encapsulator = new MLKemEncapsulator(Parameters);
        encapsulator.Init(new ParametersWithRandom(mlKemKey, random));

        var cipherText = new byte[CipherTextSizeBytes];
        var sharedSecret = new byte[SharedSecretSizeBytes];
        try
        {
            DeriveX25519Secret(x25519Key, x25519Peer, sharedSecret.AsSpan(MlKemSecretSize));
            encapsulator.Encapsulate(cipherText.AsSpan(0, MlKemCipherTextSize), sharedSecret.AsSpan(0, MlKemSecretSize));
            x25519Key.GeneratePublicKey().Encode(cipherText, MlKemCipherTextSize);
            return (cipherText, sharedSecret);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(sharedSecret);
            throw;
        }
    }

    public byte[] Decapsulate(byte[] cipherText, byte[] privateKey)
    {
        ArgumentNullException.ThrowIfNull(cipherText);
        ArgumentNullException.ThrowIfNull(privateKey);
        if (cipherText.Length != CipherTextSizeBytes)
        {
            throw new ArgumentException("The server share must be 1120 bytes.", nameof(cipherText));
        }

        if (privateKey.Length != PrivateKeySizeBytes)
        {
            throw new ArgumentException("The private key must be 96 bytes.", nameof(privateKey));
        }

        var x25519Key = new X25519PrivateKeyParameters(privateKey.AsSpan(MlKemSeedSize));
        var x25519Peer = new X25519PublicKeyParameters(cipherText.AsSpan(MlKemCipherTextSize));
        var seed = privateKey[..MlKemSeedSize];
        var sharedSecret = new byte[SharedSecretSizeBytes];
        try
        {
            DeriveX25519Secret(x25519Key, x25519Peer, sharedSecret.AsSpan(MlKemSecretSize));
            var decapsulator = new MLKemDecapsulator(Parameters);
            decapsulator.Init(MLKemPrivateKeyParameters.FromSeed(Parameters, seed));
            decapsulator.Decapsulate(
                cipherText.AsSpan(0, MlKemCipherTextSize), sharedSecret.AsSpan(0, MlKemSecretSize));
            return sharedSecret;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(sharedSecret);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    private static void DeriveX25519Secret(
        X25519PrivateKeyParameters privateKey, X25519PublicKeyParameters publicKey, Span<byte> sharedSecret)
    {
        try
        {
            privateKey.GenerateSecret(publicKey, sharedSecret);
        }
        catch (InvalidOperationException exception)
        {
            throw new CryptographicException("X25519 rejected the peer share.", exception);
        }
    }
}
