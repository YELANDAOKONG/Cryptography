using System.Buffers.Binary;
using System.Security.Cryptography;

using Org.BouncyCastle.Pqc.Crypto.Falcon;
using Org.BouncyCastle.Security;

using Cryptography.Interfaces;

namespace Cryptography.Algorithms.Signature.Base;

public abstract class FnDsaAlgorithmBase : ISignatureAlgorithm
{
    private const byte PrivateKeyEncodingVersion = 1;
    private const int PrivateKeyHeaderLength = 10;
    private const int ComponentLengthSize = sizeof(int);
    private const int PrivateKeyComponentCount = 4;

    private static ReadOnlySpan<byte> PrivateKeyMagic => "FNDSAKEY"u8;

    private readonly FalconParameters _parameters;

    protected FnDsaAlgorithmBase(FalconParameters parameters, string identifier)
    {
        _parameters = parameters;
        Identifier = identifier;
    }

    public string Identifier { get; }

    public (byte[] PublicKey, byte[] PrivateKey) GenerateKeyPair()
    {
        var generator = new FalconKeyPairGenerator();
        generator.Init(new FalconKeyGenerationParameters(new SecureRandom(), _parameters));
        var keyPair = generator.GenerateKeyPair();

        var publicKey = (FalconPublicKeyParameters)keyPair.Public;
        var privateKey = (FalconPrivateKeyParameters)keyPair.Private;

        return (publicKey.GetEncoded(), EncodePrivateKey(privateKey));
    }

    public byte[] Sign(byte[] data, byte[] privateKey)
    {
        ArgumentNullException.ThrowIfNull(data);
        ArgumentNullException.ThrowIfNull(privateKey);

        var (parameters, components) = DecodePrivateKey(privateKey);
        try
        {
            var signer = new FalconSigner();
            signer.Init(true, parameters);
            return signer.GenerateSignature(data);
        }
        finally
        {
            ClearComponents(components);
        }
    }

    public bool Verify(byte[] data, byte[] signature, byte[] publicKey)
    {
        ArgumentNullException.ThrowIfNull(data);
        ArgumentNullException.ThrowIfNull(signature);
        ArgumentNullException.ThrowIfNull(publicKey);

        try
        {
            var signer = new FalconSigner();
            signer.Init(false, new FalconPublicKeyParameters(_parameters, publicKey));
            return signer.VerifySignature(data, signature);
        }
        catch
        {
            return false;
        }
    }

    private byte[] EncodePrivateKey(FalconPrivateKeyParameters privateKey)
    {
        byte[][] components =
        [
            privateKey.GetSpolyLittleF(),
            privateKey.GetG(),
            privateKey.GetSpolyBigF(),
            privateKey.GetPublicKey()
        ];

        try
        {
            var encodedLength = checked(
                PrivateKeyHeaderLength
                + (PrivateKeyComponentCount * ComponentLengthSize)
                + components.Sum(component => component.Length));
            var encoded = new byte[encodedLength];
            PrivateKeyMagic.CopyTo(encoded);
            encoded[PrivateKeyMagic.Length] = PrivateKeyEncodingVersion;
            encoded[PrivateKeyMagic.Length + 1] = checked((byte)_parameters.LogN);

            var offset = PrivateKeyHeaderLength;
            foreach (var component in components)
            {
                BinaryPrimitives.WriteInt32BigEndian(
                    encoded.AsSpan(offset, ComponentLengthSize),
                    component.Length);
                offset += ComponentLengthSize;
                component.CopyTo(encoded, offset);
                offset += component.Length;
            }

            return encoded;
        }
        finally
        {
            ClearComponents(components);
        }
    }

    private (FalconPrivateKeyParameters Parameters, byte[][] Components) DecodePrivateKey(byte[] privateKey)
    {
        var minimumLength = PrivateKeyHeaderLength + (PrivateKeyComponentCount * ComponentLengthSize);
        if (privateKey.Length < minimumLength
            || !privateKey.AsSpan(0, PrivateKeyMagic.Length).SequenceEqual(PrivateKeyMagic)
            || privateKey[PrivateKeyMagic.Length] != PrivateKeyEncodingVersion
            || privateKey[PrivateKeyMagic.Length + 1] != _parameters.LogN)
        {
            throw new ArgumentException("Private key has an invalid FN-DSA encoding.", nameof(privateKey));
        }

        var offset = PrivateKeyHeaderLength;
        var (littleF, littleFOffset) = ReadComponent(privateKey, offset);
        var (g, gOffset) = ReadComponent(privateKey, littleFOffset);
        var (bigF, bigFOffset) = ReadComponent(privateKey, gOffset);
        var (publicKey, publicKeyOffset) = ReadComponent(privateKey, bigFOffset);

        if (publicKeyOffset != privateKey.Length)
        {
            throw new ArgumentException("Private key has trailing FN-DSA data.", nameof(privateKey));
        }

        byte[][] components = [littleF, g, bigF, publicKey];
        var parameters = new FalconPrivateKeyParameters(_parameters, littleF, g, bigF, publicKey);
        return (parameters, components);
    }

    private static (byte[] Component, int NextOffset) ReadComponent(byte[] privateKey, int offset)
    {
        if (offset > privateKey.Length - ComponentLengthSize)
        {
            throw new ArgumentException(
                "Private key contains a truncated FN-DSA component.",
                nameof(privateKey));
        }

        var componentLength = BinaryPrimitives.ReadInt32BigEndian(
            privateKey.AsSpan(offset, ComponentLengthSize));
        offset += ComponentLengthSize;

        if (componentLength <= 0 || componentLength > privateKey.Length - offset)
        {
            throw new ArgumentException(
                "Private key contains an invalid FN-DSA component length.",
                nameof(privateKey));
        }

        var component = privateKey.AsSpan(offset, componentLength).ToArray();
        return (component, offset + componentLength);
    }

    private static void ClearComponents(IEnumerable<byte[]> components)
    {
        foreach (var component in components)
        {
            CryptographicOperations.ZeroMemory(component);
        }
    }
}
