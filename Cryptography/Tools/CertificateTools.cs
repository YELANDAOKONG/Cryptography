using System.Buffers.Binary;
using System.Text;
using Cryptography.Entities;
using Cryptography.Enums;
using Cryptography.Factory;
using Cryptography.Interfaces;
using Cryptography.Models;

namespace Cryptography.Tools;

public static class CertificateTools
{
    // ---- Canonical representation ----

    /// <summary>
    /// Produces a deterministic binary representation of a certificate
    /// suitable for signing. Fields are serialized in a fixed order.
    /// Signatures and Data dictionaries are excluded.
    /// </summary>
    public static byte[] ToCanonicalBytes(Certificate cert)
    {
        ArgumentNullException.ThrowIfNull(cert);

        using var ms = new MemoryStream();
        using var w = new BinaryWriter(ms, Encoding.UTF8, leaveOpen: true);

        WriteInt64BE(w, cert.Version);
        w.Write(cert.Serial.ToByteArray());
        WriteString(w, cert.Subject);
        WriteOptionalString(w, cert.Title);
        WriteOptionalString(w, cert.Link);
        WriteOptionalString(w, cert.Email);
        WriteOptionalString(w, cert.Description);

        WriteKeyMaterialCanonical(w, cert.MasterKey);

        WriteInt32BE(w, cert.SubKeys.Count);
        foreach (var sk in cert.SubKeys)
            WriteKeyMaterialCanonical(w, sk);

        WriteInt64BE(w, cert.ValidFrom.Ticks);
        WriteInt64BE(w, cert.ValidTo.Ticks);

        var sortedExtensions = cert.Extensions.OrderBy(kv => kv.Key, StringComparer.Ordinal).ToList();
        WriteInt32BE(w, sortedExtensions.Count);
        foreach (var kv in sortedExtensions)
        {
            WriteString(w, kv.Key);
            WriteString(w, kv.Value);
        }

        w.Flush();
        return ms.ToArray();
    }

    /// <summary>
    /// Produces a deterministic binary representation of a key material entry.
    /// </summary>
    public static byte[] ToCanonicalBytes(KeyMaterial key)
    {
        ArgumentNullException.ThrowIfNull(key);

        using var ms = new MemoryStream();
        using var w = new BinaryWriter(ms, Encoding.UTF8, leaveOpen: true);
        WriteKeyMaterialCanonical(w, key);
        w.Flush();
        return ms.ToArray();
    }

    /// <summary>
    /// Computes the fingerprint of a certificate using the specified digest algorithm.
    /// Returns a lowercase hex string.
    /// </summary>
    public static string ComputeFingerprint(Certificate cert, DigestAlgorithms digestAlgo = DigestAlgorithms.Sha256)
    {
        var canonical = ToCanonicalBytes(cert);
        return ComputeDigestHex(canonical, digestAlgo);
    }

    /// <summary>
    /// Computes the fingerprint of a key material entry.
    /// </summary>
    public static string ComputeFingerprint(KeyMaterial key, DigestAlgorithms digestAlgo = DigestAlgorithms.Sha256)
    {
        var canonical = ToCanonicalBytes(key);
        return ComputeDigestHex(canonical, digestAlgo);
    }

    // ---- Data signature ----

    /// <summary>
    /// Signs arbitrary data using a specific key in the certificate.
    /// The caller must ensure the private key data is already decrypted.
    /// </summary>
    public static byte[] SignData(Certificate cert, PrivateCertificate priv, Guid keyId, byte[] data)
    {
        ArgumentNullException.ThrowIfNull(cert);
        ArgumentNullException.ThrowIfNull(priv);
        ArgumentNullException.ThrowIfNull(data);

        var keyMaterial = ResolveKey(cert, keyId);
        var privateKeyData = ResolvePrivateKey(priv, keyId);
        var algo = GetSignatureAlgorithm(keyMaterial);

        return algo.Sign(data, privateKeyData);
    }

    /// <summary>
    /// Verifies a data signature against a specific key in the certificate.
    /// </summary>
    public static bool VerifyData(Certificate cert, Guid keyId, byte[] data, byte[] signature)
    {
        ArgumentNullException.ThrowIfNull(cert);
        ArgumentNullException.ThrowIfNull(data);
        ArgumentNullException.ThrowIfNull(signature);

        var keyMaterial = ResolveKey(cert, keyId);
        var algo = GetSignatureAlgorithm(keyMaterial);

        return algo.Verify(data, signature, keyMaterial.PublicKey);
    }

    /// <summary>
    /// Verifies a data signature by trying every key in the certificate
    /// that has the Signature or Authentication usage flag.
    /// Returns (true, keyId) on first success, or (false, null).
    /// </summary>
    public static (bool IsValid, Guid? KeyId) VerifyData(Certificate cert, byte[] data, byte[] signature)
    {
        ArgumentNullException.ThrowIfNull(cert);
        ArgumentNullException.ThrowIfNull(data);
        ArgumentNullException.ThrowIfNull(signature);

        foreach (var key in EnumerateSigningKeys(cert))
        {
            var algo = GetSignatureAlgorithm(key);
            if (algo.Verify(data, signature, key.PublicKey))
                return (true, key.KeyId);
        }

        return (false, null);
    }

    // ---- Certificate certification ----

    /// <summary>
    /// Signs one certificate with another certificate's key, producing a
    /// Certification-type signature. The resulting CertificateSignature should
    /// be added to targetCert.Signatures by the caller.
    /// </summary>
    public static CertificateSignature SignCertificate(
        Certificate signerCert, PrivateCertificate signerPriv,
        Guid signerKeyId, Certificate targetCert)
    {
        ArgumentNullException.ThrowIfNull(signerCert);
        ArgumentNullException.ThrowIfNull(signerPriv);
        ArgumentNullException.ThrowIfNull(targetCert);

        var signingKey = ResolveKey(signerCert, signerKeyId);
        var privateKeyData = ResolvePrivateKey(signerPriv, signerKeyId);
        var algo = GetSignatureAlgorithm(signingKey);

        var canonicalTarget = ToCanonicalBytes(targetCert);
        var signatureBytes = algo.Sign(canonicalTarget, privateKeyData);

        var sigAlgoEnum = AlgorithmFactory.GetAlgorithmEnum<SignatureAlgorithms>(
            AlgorithmType.Signature, signingKey.AlgorithmIdentifier);
        var digest = TryParseDigestFromIdentifier(signingKey.AlgorithmIdentifier);

        return new CertificateSignature
        {
            Type = SignatureType.Certification,
            IssuerKeyId = signerKeyId,
            IssuerFingerprint = signerCert.MasterKey.Fingerprint,
            Algorithm = sigAlgoEnum,
            Digest = digest,
            SignatureData = signatureBytes,
            CreationTime = DateTime.UtcNow
        };
    }

    /// <summary>
    /// Verifies a certification signature on a target certificate.
    /// </summary>
    public static bool VerifyCertificateSignature(
        Certificate targetCert, Certificate signerCert, CertificateSignature signature)
    {
        ArgumentNullException.ThrowIfNull(targetCert);
        ArgumentNullException.ThrowIfNull(signerCert);
        ArgumentNullException.ThrowIfNull(signature);

        var signingKey = signerCert.FindKey(signature.IssuerKeyId);
        if (signingKey == null)
            return false;

        try
        {
            var algo = GetSignatureAlgorithm(signingKey);
            var canonicalTarget = ToCanonicalBytes(targetCert);
            return algo.Verify(canonicalTarget, signature.SignatureData, signingKey.PublicKey);
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Creates a self-signature (certification by the certificate's own master key).
    /// The resulting signature binds the identity and key material.
    /// </summary>
    public static CertificateSignature SelfSign(
        Certificate cert, PrivateCertificate priv, Guid keyId)
    {
        return SignCertificate(cert, priv, keyId, cert);
    }

    // ---- Subkey binding ----

    /// <summary>
    /// Creates a subkey binding signature. The master key signs the subkey's
    /// canonical representation to authorize it for use.
    /// </summary>
    public static CertificateSignature BindSubKey(
        Certificate masterCert, PrivateCertificate masterPriv,
        Guid masterKeyId, KeyMaterial subKey)
    {
        ArgumentNullException.ThrowIfNull(masterCert);
        ArgumentNullException.ThrowIfNull(masterPriv);
        ArgumentNullException.ThrowIfNull(subKey);

        var signingKey = ResolveKey(masterCert, masterKeyId);
        var privateKeyData = ResolvePrivateKey(masterPriv, masterKeyId);
        var algo = GetSignatureAlgorithm(signingKey);

        var canonicalSubKey = ToCanonicalBytes(subKey);
        var signatureBytes = algo.Sign(canonicalSubKey, privateKeyData);

        var sigAlgoEnum = AlgorithmFactory.GetAlgorithmEnum<SignatureAlgorithms>(
            AlgorithmType.Signature, signingKey.AlgorithmIdentifier);
        var digest = TryParseDigestFromIdentifier(signingKey.AlgorithmIdentifier);

        return new CertificateSignature
        {
            Type = SignatureType.SubkeyBinding,
            IssuerKeyId = masterKeyId,
            IssuerFingerprint = masterCert.MasterKey.Fingerprint,
            Algorithm = sigAlgoEnum,
            Digest = digest,
            SignatureData = signatureBytes,
            CreationTime = DateTime.UtcNow
        };
    }

    /// <summary>
    /// Verifies a subkey binding signature.
    /// </summary>
    public static bool VerifySubKeyBinding(
        Certificate masterCert, KeyMaterial subKey, CertificateSignature signature)
    {
        ArgumentNullException.ThrowIfNull(masterCert);
        ArgumentNullException.ThrowIfNull(subKey);
        ArgumentNullException.ThrowIfNull(signature);

        var signingKey = ResolveKey(masterCert, signature.IssuerKeyId);
        var algo = GetSignatureAlgorithm(signingKey);

        var canonicalSubKey = ToCanonicalBytes(subKey);
        return algo.Verify(canonicalSubKey, signature.SignatureData, signingKey.PublicKey);
    }

    // ---- Revocation ----

    /// <summary>
    /// Generates a revocation entry for a target certificate.
    /// The revoker must hold a key with the Revocation usage flag.
    /// </summary>
    public static CertificateRevocation GenerateRevocation(
        Certificate revokerCert, PrivateCertificate revokerPriv,
        Guid revokerKeyId, Certificate targetCert,
        RevocationReason reason, string? explanation = null)
    {
        ArgumentNullException.ThrowIfNull(revokerCert);
        ArgumentNullException.ThrowIfNull(revokerPriv);
        ArgumentNullException.ThrowIfNull(targetCert);

        var revokingKey = ResolveKey(revokerCert, revokerKeyId);
        var privateKeyData = ResolvePrivateKey(revokerPriv, revokerKeyId);
        var algo = GetSignatureAlgorithm(revokingKey);

        var revocationData = BuildRevocationCanonicalData(targetCert.Serial, reason, explanation);
        var signatureBytes = algo.Sign(revocationData, privateKeyData);

        var sigAlgoEnum = AlgorithmFactory.GetAlgorithmEnum<SignatureAlgorithms>(
            AlgorithmType.Signature, revokingKey.AlgorithmIdentifier);
        var digest = TryParseDigestFromIdentifier(revokingKey.AlgorithmIdentifier);

        return new CertificateRevocation
        {
            CertificateSerial = targetCert.Serial,
            Reason = reason,
            Explanation = explanation,
            RevocationTime = DateTime.UtcNow,
            RevokerKeyId = revokerKeyId,
            RevokerFingerprint = revokerCert.MasterKey.Fingerprint,
            RevocationSignature = new CertificateSignature
            {
                Type = SignatureType.Revocation,
                IssuerKeyId = revokerKeyId,
                IssuerFingerprint = revokerCert.MasterKey.Fingerprint,
                Algorithm = sigAlgoEnum,
                Digest = digest,
                SignatureData = signatureBytes,
                CreationTime = DateTime.UtcNow
            }
        };
    }

    /// <summary>
    /// Verifies a revocation entry against the revoker's certificate.
    /// </summary>
    public static bool VerifyRevocation(
        Certificate targetCert, CertificateRevocation revocation, Certificate revokerCert)
    {
        ArgumentNullException.ThrowIfNull(targetCert);
        ArgumentNullException.ThrowIfNull(revocation);
        ArgumentNullException.ThrowIfNull(revokerCert);

        var signingKey = revokerCert.FindKey(revocation.RevokerKeyId);
        if (signingKey == null)
            return false;

        try
        {
            var algo = GetSignatureAlgorithm(signingKey);
            var revocationData = BuildRevocationCanonicalData(
                targetCert.Serial, revocation.Reason, revocation.Explanation);
            return algo.Verify(revocationData, revocation.RevocationSignature.SignatureData, signingKey.PublicKey);
        }
        catch
        {
            return false;
        }
    }

    // ---- Chain validation ----

    /// <summary>
    /// Validates a certificate chain by verifying that each certificate (except the root)
    /// has at least one valid certification signature from the next certificate in the chain.
    /// Returns a list of indices where the chain breaks.
    /// An empty list means the chain is structurally valid.
    /// </summary>
    public static List<int> ValidateChain(CertificateChain chain)
    {
        ArgumentNullException.ThrowIfNull(chain);

        var failed = new List<int>();

        for (var i = 0; i < chain.Certificates.Count - 1; i++)
        {
            var target = chain.Certificates[i];
            var signer = chain.Certificates[i + 1];

            var verified = target.Signatures
                .Where(s => s.Type == SignatureType.Certification)
                .Any(s => VerifyCertificateSignature(target, signer, s));

            if (!verified)
                failed.Add(i);
        }

        return failed;
    }

    // ---- Key helpers ----

    /// <summary>
    /// Extracts the public key bytes from a certificate by key ID.
    /// </summary>
    public static byte[] ExtractPublicKey(Certificate cert, Guid keyId)
    {
        var key = ResolveKey(cert, keyId);
        return key.PublicKey;
    }

    /// <summary>
    /// Extracts the private key bytes from a private certificate by key ID.
    /// </summary>
    public static byte[] ExtractPrivateKey(PrivateCertificate priv, Guid keyId)
    {
        var storage = ResolvePrivateKeyStorage(priv, keyId);
        return storage.KeyData;
    }

    // ---- Private helpers ----

    private static void WriteKeyMaterialCanonical(BinaryWriter w, KeyMaterial key)
    {
        w.Write(key.KeyId.ToByteArray());
        w.Write(key.Fingerprint);
        WriteInt32BE(w, (int)key.FingerprintAlgorithm);
        WriteInt64BE(w, key.CreationTime.Ticks);
        WriteInt32BE(w, (int)key.Type);
        WriteString(w, key.AlgorithmIdentifier);
        WriteInt32BE(w, (int)key.Usage);
        WriteInt32BE(w, key.PublicKey.Length);
        w.Write(key.PublicKey);
    }

    private static void WriteString(BinaryWriter w, string s)
    {
        var bytes = Encoding.UTF8.GetBytes(s);
        WriteInt32BE(w, bytes.Length);
        w.Write(bytes);
    }

    private static void WriteOptionalString(BinaryWriter w, string? s)
    {
        w.Write(s != null);
        if (s != null)
            WriteString(w, s);
    }

    private static string ComputeDigestHex(byte[] data, DigestAlgorithms digestAlgo)
    {
        var digest = (IDigestAlgorithm)AlgorithmFactory.GetAlgorithm(
            AlgorithmType.Digest, digestAlgo);
        var hash = digest.Compute(data);
        return Convert.ToHexStringLower(hash);
    }

    private static byte[] BuildRevocationCanonicalData(
        Guid certificateSerial, RevocationReason reason, string? explanation)
    {
        using var ms = new MemoryStream();
        using var w = new BinaryWriter(ms, Encoding.UTF8, leaveOpen: true);
        w.Write(certificateSerial.ToByteArray());
        WriteInt32BE(w, (int)reason);
        WriteOptionalString(w, explanation);
        w.Flush();
        return ms.ToArray();
    }

    private static KeyMaterial ResolveKey(Certificate cert, Guid keyId)
    {
        var key = cert.FindKey(keyId);
        if (key == null)
            throw new ArgumentException($"Key with ID {keyId} not found in certificate {cert.Serial}.");
        return key;
    }

    private static byte[] ResolvePrivateKey(PrivateCertificate priv, Guid keyId)
    {
        var storage = ResolvePrivateKeyStorage(priv, keyId);
        if (storage.IsEncrypted)
            throw new InvalidOperationException(
                $"Private key {keyId} is encrypted. Decrypt it before use.");
        return storage.KeyData;
    }

    private static PrivateKeyStorage ResolvePrivateKeyStorage(PrivateCertificate priv, Guid keyId)
    {
        var storage = priv.FindKey(keyId);
        if (storage == null)
            throw new ArgumentException($"Private key with ID {keyId} not found.");
        return storage;
    }

    private static ISignatureAlgorithm GetSignatureAlgorithm(KeyMaterial key)
    {
        if (key.Type != AlgorithmType.Signature)
            throw new InvalidOperationException(
                $"Key {key.KeyId} is of type {key.Type}, not Signature.");

        var algo = AlgorithmFactory.GetAlgorithm<ISignatureAlgorithm>(
            AlgorithmType.Signature, key.AlgorithmIdentifier);
        return algo;
    }

    private static IEnumerable<KeyMaterial> EnumerateSigningKeys(Certificate cert)
    {
        var candidates = new List<KeyMaterial>();
        if (HasSigningUsage(cert.MasterKey))
            candidates.Add(cert.MasterKey);
        candidates.AddRange(cert.SubKeys.Where(HasSigningUsage));
        return candidates;
    }

    private static bool HasSigningUsage(KeyMaterial key)
    {
        return key.Type == AlgorithmType.Signature
            && (key.Usage.HasFlag(KeyUsage.Signature)
                || key.Usage.HasFlag(KeyUsage.Certification)
                || key.Usage.HasFlag(KeyUsage.Authentication)
                || key.Usage.HasFlag(KeyUsage.Revocation));
    }

    /// <summary>
    /// Attempts to parse a DigestAlgorithms value from a signature algorithm identifier string.
    /// Returns DigestAlgorithms.Null if unrecognized.
    /// </summary>
    private static DigestAlgorithms TryParseDigestFromIdentifier(string identifier)
    {
        var upper = identifier.ToUpperInvariant();

        return upper switch
        {
            { } s when s.EndsWith("/SHA-256") || s.Contains("SHA-256") => DigestAlgorithms.Sha256,
            { } s when s.EndsWith("/SHA-384") || s.Contains("SHA-384") => DigestAlgorithms.Sha384,
            { } s when s.EndsWith("/SHA-512") || s.Contains("SHA-512") => DigestAlgorithms.Sha512,
            { } s when s.EndsWith("/SHA3-256") || s.Contains("SHA3-256") => DigestAlgorithms.Sha3256,
            { } s when s.EndsWith("/SHA3-384") || s.Contains("SHA3-384") => DigestAlgorithms.Sha3384,
            { } s when s.EndsWith("/SHA3-512") || s.Contains("SHA3-512") => DigestAlgorithms.Sha3512,
            "ED25519" => DigestAlgorithms.Sha512,
            "ED448" => DigestAlgorithms.Shake256,
            _ => DigestAlgorithms.Null
        };
    }

    private static void WriteInt32BE(BinaryWriter w, int value)
    {
        Span<byte> buf = stackalloc byte[4];
        BinaryPrimitives.WriteInt32BigEndian(buf, value);
        w.Write(buf);
    }

    private static void WriteInt64BE(BinaryWriter w, long value)
    {
        Span<byte> buf = stackalloc byte[8];
        BinaryPrimitives.WriteInt64BigEndian(buf, value);
        w.Write(buf);
    }
}