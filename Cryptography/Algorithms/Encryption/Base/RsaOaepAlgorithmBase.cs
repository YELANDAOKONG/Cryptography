using System.Security.Cryptography;

using Cryptography.Interfaces;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Encodings;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;

namespace Cryptography.Algorithms.Encryption.Base;

public abstract class RsaOaepAlgorithmBase : IAsymmetricEncryptionAlgorithm
{
    private const int PublicExponent = 65537;
    private const int Certainty = 25;

    private readonly Func<IDigest> _digestFactory;

    protected RsaOaepAlgorithmBase(int keySizeBits, Func<IDigest> digestFactory)
    {
        KeySizeBits = keySizeBits;
        _digestFactory = digestFactory;
    }

    public abstract string Identifier { get; }

    public int KeySizeBits { get; }

    public int MaxPlaintextSizeBytes
    {
        get
        {
            var digestSize = _digestFactory().GetDigestSize();
            return (KeySizeBits / 8) - (2 * digestSize) - 2;
        }
    }

    public (byte[] PublicKey, byte[] PrivateKey) GenerateKeyPair()
    {
        var generator = new RsaKeyPairGenerator();
        var parameters = new RsaKeyGenerationParameters(
            Org.BouncyCastle.Math.BigInteger.ValueOf(PublicExponent),
            new SecureRandom(),
            KeySizeBits,
            Certainty);
        generator.Init(parameters);

        var keyPair = generator.GenerateKeyPair();
        var publicKey = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(keyPair.Public).GetEncoded();
        var privateKey = PrivateKeyInfoFactory.CreatePrivateKeyInfo(keyPair.Private).GetEncoded();
        return (publicKey, privateKey);
    }

    public byte[] Encrypt(byte[] plaintext, byte[] publicKey)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        ArgumentNullException.ThrowIfNull(publicKey);

        if (plaintext.Length > MaxPlaintextSizeBytes)
        {
            throw new ArgumentException(
                $"Plaintext cannot exceed {MaxPlaintextSizeBytes} bytes for {Identifier}.",
                nameof(plaintext));
        }

        var keyParameters = PublicKeyFactory.CreateKey(publicKey);
        if (keyParameters is not RsaKeyParameters { IsPrivate: false })
        {
            throw new ArgumentException("A public RSA key is required.", nameof(publicKey));
        }

        var cipher = CreateCipher();
        cipher.Init(true, new ParametersWithRandom(keyParameters, new SecureRandom()));
        return cipher.ProcessBlock(plaintext, 0, plaintext.Length);
    }

    public byte[] Decrypt(byte[] cipherText, byte[] privateKey)
    {
        ArgumentNullException.ThrowIfNull(cipherText);
        ArgumentNullException.ThrowIfNull(privateKey);

        if (cipherText.Length != KeySizeBits / 8)
        {
            throw new CryptographicException(
                $"RSA ciphertext must be exactly {KeySizeBits / 8} bytes.");
        }

        var keyParameters = PrivateKeyFactory.CreateKey(privateKey);
        if (keyParameters is not RsaKeyParameters { IsPrivate: true })
        {
            throw new ArgumentException("A private RSA key is required.", nameof(privateKey));
        }

        var cipher = CreateCipher();
        cipher.Init(false, keyParameters);

        try
        {
            return cipher.ProcessBlock(cipherText, 0, cipherText.Length);
        }
        catch (Exception exception) when (exception is InvalidCipherTextException or DataLengthException)
        {
            throw new CryptographicException("RSA-OAEP decryption failed.", exception);
        }
    }

    private OaepEncoding CreateCipher()
    {
        return new OaepEncoding(
            new RsaEngine(),
            _digestFactory(),
            _digestFactory(),
            encodingParams: null);
    }
}
