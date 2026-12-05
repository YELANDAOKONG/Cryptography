using Cryptography.Core;
using Cryptography.Entities;
using Cryptography.Enums;

namespace Cryptography.Tools;

public static class PrivateCertificateSerializer
{
    private const string PrivateCertificateMagic = "CRYPTOGRAPHY-PRIVATE-CERTIFICATE";
    private const int FormatVersion = 2;
    private const int MaximumKeyCount = 4096;

    public static byte[] Serialize(PrivateCertificate privateCertificate)
    {
        ArgumentNullException.ThrowIfNull(privateCertificate);
        ArgumentNullException.ThrowIfNull(privateCertificate.MasterKey);
        ArgumentNullException.ThrowIfNull(privateCertificate.SubKeys);
        if (privateCertificate.SubKeys.Count > MaximumKeyCount)
        {
            throw new ArgumentException(
                "Private subkey count exceeds the supported maximum.",
                nameof(privateCertificate));
        }

        var writer = new CanonicalWriter();
        writer.WriteString(PrivateCertificateMagic);
        writer.WriteInt32(FormatVersion);
        writer.WriteGuid(privateCertificate.CertificateId);
        WriteStorage(writer, privateCertificate.MasterKey);
        writer.WriteInt32(privateCertificate.SubKeys.Count);
        foreach (var subKey in privateCertificate.SubKeys)
        {
            WriteStorage(writer, subKey);
        }

        return writer.ToArray();
    }

    public static PrivateCertificate Deserialize(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);

        var reader = new CanonicalReader(data);
        if (reader.ReadString() != PrivateCertificateMagic)
        {
            throw new FormatException("The data is not a supported private-certificate encoding.");
        }

        if (reader.ReadInt32() != FormatVersion)
        {
            throw new FormatException("The private-certificate encoding version is not supported.");
        }

        var certificateId = reader.ReadGuid();
        var masterKey = ReadStorage(reader);
        var keyCount = reader.ReadInt32();
        if (keyCount < 0 || keyCount > MaximumKeyCount)
        {
            throw new FormatException("Invalid private subkey count.");
        }

        var subKeys = new List<PrivateKeyStorage>(keyCount);
        for (var index = 0; index < keyCount; index++)
        {
            subKeys.Add(ReadStorage(reader));
        }

        reader.EnsureEnd();
        return new PrivateCertificate
        {
            CertificateId = certificateId,
            MasterKey = masterKey,
            SubKeys = subKeys
        };
    }

    private static void WriteStorage(CanonicalWriter writer, PrivateKeyStorage storage)
    {
        ArgumentNullException.ThrowIfNull(storage);
        if (storage.KeyData is not { Length: > 0 } || storage.Encryption is { IsComplete: false })
        {
            throw new ArgumentException("The private-key record is incomplete.", nameof(storage));
        }

        writer.WriteGuid(storage.KeyId);
        writer.WriteDateTimeOffset(storage.LastAccessed);
        writer.WriteBoolean(storage.IsEncrypted);
        writer.WriteBytes(storage.KeyData);
        if (storage.Encryption is { } encryption)
        {
            writer.WriteInt32((int)encryption.Algorithm);
            writer.WriteInt32((int)encryption.KdfAlgorithm);
            writer.WriteDictionary(
                encryption.KdfParameters, PrivateKeyEncryption.MaximumParameterCount, writer.WriteInt64);
            writer.WriteBytes(encryption.Salt);
            writer.WriteBytes(encryption.Nonce);
            writer.WriteBytes(encryption.Tag);
        }
    }

    private static PrivateKeyStorage ReadStorage(CanonicalReader reader)
    {
        var storage = new PrivateKeyStorage
        {
            KeyId = reader.ReadGuid(),
            LastAccessed = reader.ReadDateTimeOffset()
        };
        var isEncrypted = reader.ReadBoolean();
        storage.KeyData = reader.ReadBytes();
        if (storage.KeyData.Length == 0)
        {
            throw new FormatException("The private-key record has no key data.");
        }

        if (isEncrypted)
        {
            storage.Encryption = new PrivateKeyEncryption
            {
                Algorithm = (EncryptionAlgorithms)reader.ReadInt32(),
                KdfAlgorithm = (DerivationAlgorithms)reader.ReadInt32(),
                KdfParameters = reader.ReadDictionary(PrivateKeyEncryption.MaximumParameterCount, reader.ReadInt64),
                Salt = reader.ReadBytes(),
                Nonce = reader.ReadBytes(),
                Tag = reader.ReadBytes()
            };
            if (!storage.Encryption.IsComplete)
            {
                throw new FormatException("The encrypted private-key record has incomplete metadata.");
            }
        }

        return storage;
    }
}
