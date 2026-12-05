using Cryptography.Core;
using Cryptography.Entities;
using Cryptography.Enums;
using Cryptography.Models;

namespace Cryptography.Tools;

public static class CertificateSerializer
{
    private const string CertificateMagic = "CRYPTOGRAPHY-CERTIFICATE";
    private const string CertificatePayloadDomain = "CRYPTOGRAPHY-CERTIFICATE-PAYLOAD";
    private const string CertificateSignatureDomain = "CRYPTOGRAPHY-CERTIFICATE-SIGNATURE";
    private const string SubkeyBindingDomain = "CRYPTOGRAPHY-SUBKEY-BINDING";
    private const int FormatVersion = 2;
    private const int MaximumEncodedLength = CanonicalWriter.MaximumByteArrayLength;
    private const int MaximumCollectionCount = 4096;

    public static byte[] Serialize(Certificate certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);

        var writer = new CanonicalWriter(MaximumEncodedLength);
        writer.WriteString(CertificateMagic);
        writer.WriteInt32(FormatVersion);
        WriteCertificateCore(writer, certificate);
        writer.WriteBytes(certificate.Fingerprint);
        WriteSignatures(writer, certificate.Signatures);
        return writer.ToArray();
    }

    public static Certificate Deserialize(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);
        if (data.Length > MaximumEncodedLength)
        {
            throw new FormatException("Certificate encoding exceeds the supported size.");
        }

        var reader = new CanonicalReader(data);
        if (reader.ReadString() != CertificateMagic)
        {
            throw new FormatException("The data is not a supported certificate encoding.");
        }

        if (reader.ReadInt32() != FormatVersion)
        {
            throw new FormatException("The certificate encoding version is not supported.");
        }

        var certificate = ReadCertificateCore(reader);
        certificate.Fingerprint = reader.ReadBytes();
        certificate.Signatures = ReadSignatures(reader);
        reader.EnsureEnd();
        return certificate;
    }

    public static byte[] GetUnsignedPayload(Certificate certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);

        // The longer payload domain accounts for the two length fields omitted here.
        var writer = new CanonicalWriter(MaximumEncodedLength);
        writer.WriteString(CertificatePayloadDomain);
        writer.WriteInt32(FormatVersion);
        WriteCertificateCore(writer, certificate);
        return writer.ToArray();
    }

    public static byte[] GetSigningPayload(
        Certificate certificate,
        CertificateSignature signature)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        ArgumentNullException.ThrowIfNull(signature);

        var writer = new CanonicalWriter();
        if (signature.Type == SignatureType.SubkeyBinding)
        {
            var subkey = certificate.FindUniqueSubkey(signature.TargetKeyId)
                ?? throw new ArgumentException("The binding must identify one subkey.", nameof(signature));
            writer.WriteString(SubkeyBindingDomain);
            writer.WriteInt32(FormatVersion);
            writer.WriteGuid(certificate.Serial);
            WriteKeyMaterial(writer, certificate.MasterKey);
            WriteKeyMaterial(writer, subkey);
            WriteSignatureMetadata(writer, signature);
            return writer.ToArray();
        }

        writer.WriteString(CertificateSignatureDomain);
        writer.WriteInt32(FormatVersion);
        writer.WriteBytes(GetUnsignedPayload(certificate));
        WriteSignatureMetadata(writer, signature);
        return writer.ToArray();
    }

    private static void WriteCertificateCore(CanonicalWriter writer, Certificate certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate.MasterKey);
        ArgumentNullException.ThrowIfNull(certificate.SubKeys);
        ArgumentNullException.ThrowIfNull(certificate.Extensions);
        ArgumentNullException.ThrowIfNull(certificate.Data);

        writer.WriteInt64(certificate.Version);
        writer.WriteInt64(certificate.Level);
        writer.WriteGuid(certificate.Serial);
        writer.WriteString(certificate.Subject);
        writer.WriteNullableString(certificate.Title);
        writer.WriteNullableString(certificate.Link);
        writer.WriteNullableString(certificate.Email);
        writer.WriteNullableString(certificate.Description);
        writer.WriteDateTimeOffset(certificate.ValidFrom);
        writer.WriteDateTimeOffset(certificate.ValidTo);
        writer.WriteInt32((int)certificate.FingerprintAlgorithm);
        WriteKeyMaterial(writer, certificate.MasterKey);
        WriteKeys(writer, certificate.SubKeys);
        writer.WriteDictionary(certificate.Extensions, MaximumCollectionCount, writer.WriteString);
        writer.WriteDictionary(certificate.Data, MaximumCollectionCount, writer.WriteString);
    }

    private static Certificate ReadCertificateCore(CanonicalReader reader)
    {
        return new Certificate
        {
            Version = reader.ReadInt64(),
            Level = reader.ReadInt64(),
            Serial = reader.ReadGuid(),
            Subject = reader.ReadString(),
            Title = reader.ReadNullableString(),
            Link = reader.ReadNullableString(),
            Email = reader.ReadNullableString(),
            Description = reader.ReadNullableString(),
            ValidFrom = reader.ReadDateTimeOffset(),
            ValidTo = reader.ReadDateTimeOffset(),
            FingerprintAlgorithm = (DigestAlgorithms)reader.ReadInt32(),
            MasterKey = ReadKeyMaterial(reader),
            SubKeys = ReadKeys(reader),
            Extensions = reader.ReadDictionary(MaximumCollectionCount, reader.ReadString),
            Data = reader.ReadDictionary(MaximumCollectionCount, reader.ReadString)
        };
    }

    private static void WriteKeys(CanonicalWriter writer, IReadOnlyCollection<KeyMaterial> keys)
    {
        ArgumentNullException.ThrowIfNull(keys);
        EnsureCount(keys.Count, "key");

        writer.WriteInt32(keys.Count);
        foreach (var key in keys)
        {
            WriteKeyMaterial(writer, key);
        }
    }

    private static List<KeyMaterial> ReadKeys(CanonicalReader reader)
    {
        var count = ReadCount(reader, "key");
        var keys = new List<KeyMaterial>(count);
        for (var index = 0; index < count; index++)
        {
            keys.Add(ReadKeyMaterial(reader));
        }

        return keys;
    }

    private static void WriteKeyMaterial(CanonicalWriter writer, KeyMaterial key)
    {
        ArgumentNullException.ThrowIfNull(key);

        writer.WriteGuid(key.KeyId);
        writer.WriteBytes(key.Fingerprint);
        writer.WriteInt32((int)key.FingerprintAlgorithm);
        writer.WriteDateTimeOffset(key.CreationTime);
        writer.WriteInt32((int)key.Type);
        writer.WriteString(key.AlgorithmIdentifier);
        writer.WriteInt32((int)key.Usage);
        writer.WriteBytes(key.PublicKey);
    }

    private static KeyMaterial ReadKeyMaterial(CanonicalReader reader)
    {
        return new KeyMaterial
        {
            KeyId = reader.ReadGuid(),
            Fingerprint = reader.ReadBytes(),
            FingerprintAlgorithm = (DigestAlgorithms)reader.ReadInt32(),
            CreationTime = reader.ReadDateTimeOffset(),
            Type = (AlgorithmType)reader.ReadInt32(),
            AlgorithmIdentifier = reader.ReadString(),
            Usage = (KeyUsage)reader.ReadInt32(),
            PublicKey = reader.ReadBytes()
        };
    }

    private static void WriteSignatures(
        CanonicalWriter writer,
        IReadOnlyCollection<CertificateSignature> signatures)
    {
        ArgumentNullException.ThrowIfNull(signatures);
        EnsureCount(signatures.Count, "signature");

        writer.WriteInt32(signatures.Count);
        foreach (var signature in signatures)
        {
            WriteSignatureMetadata(writer, signature);
            writer.WriteBytes(signature.SignatureData);
        }
    }

    private static List<CertificateSignature> ReadSignatures(CanonicalReader reader)
    {
        var count = ReadCount(reader, "signature");
        var signatures = new List<CertificateSignature>(count);
        for (var index = 0; index < count; index++)
        {
            var signature = ReadSignatureMetadata(reader);
            signature.SignatureData = reader.ReadBytes();
            signatures.Add(signature);
        }

        return signatures;
    }

    private static void WriteSignatureMetadata(
        CanonicalWriter writer,
        CertificateSignature signature)
    {
        ArgumentNullException.ThrowIfNull(signature);

        writer.WriteGuid(signature.Id);
        writer.WriteInt32((int)signature.Type);
        writer.WriteGuid(signature.IssuerCertificateId);
        writer.WriteGuid(signature.IssuerKeyId);
        if (signature.Type == SignatureType.SubkeyBinding)
        {
            if (signature.TargetKeyId is not Guid targetKeyId || targetKeyId == Guid.Empty
                || signature.IssuerFingerprint is not null)
            {
                throw new ArgumentException("Invalid subkey-binding signature metadata.", nameof(signature));
            }

            writer.WriteGuid(targetKeyId);
        }
        else if (signature.TargetKeyId is not null)
        {
            throw new ArgumentException("Only subkey-binding signatures can identify a target key.", nameof(signature));
        }

        writer.WriteNullableBytes(signature.IssuerFingerprint);
        writer.WriteInt32((int)signature.Algorithm);
        writer.WriteDateTimeOffset(signature.CreationTime);
        writer.WriteNullableDateTimeOffset(signature.ExpirationTime);
    }

    private static CertificateSignature ReadSignatureMetadata(CanonicalReader reader)
    {
        var signature = new CertificateSignature
        {
            Id = reader.ReadGuid(),
            Type = (SignatureType)reader.ReadInt32(),
            IssuerCertificateId = reader.ReadGuid(),
            IssuerKeyId = reader.ReadGuid()
        };
        if (signature.Type == SignatureType.SubkeyBinding)
        {
            signature.TargetKeyId = reader.ReadGuid();
            if (signature.TargetKeyId == Guid.Empty)
            {
                throw new FormatException("The subkey-binding target cannot be empty.");
            }
        }

        signature.IssuerFingerprint = reader.ReadNullableBytes();
        if (signature.Type == SignatureType.SubkeyBinding && signature.IssuerFingerprint is not null)
        {
            throw new FormatException("A subkey binding identifies its issuer by the signed master key.");
        }

        signature.Algorithm = (SignatureAlgorithms)reader.ReadInt32();
        signature.CreationTime = reader.ReadDateTimeOffset();
        signature.ExpirationTime = reader.ReadNullableDateTimeOffset();
        return signature;
    }

    private static int ReadCount(CanonicalReader reader, string valueName)
    {
        var count = reader.ReadInt32();
        if (count < 0 || count > MaximumCollectionCount)
        {
            throw new FormatException($"Invalid canonical {valueName} count.");
        }

        return count;
    }

    private static void EnsureCount(int count, string valueName)
    {
        if (count > MaximumCollectionCount)
        {
            throw new ArgumentException($"Canonical {valueName} count exceeds the supported maximum.");
        }
    }
}
