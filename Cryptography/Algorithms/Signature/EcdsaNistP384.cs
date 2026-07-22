using Cryptography.Algorithms.Signature.Base;
using Org.BouncyCastle.Crypto.Digests;

namespace Cryptography.Algorithms.Signature;

// NIST P-384 (secp384r1) Variants

public class EcdsaNistP384Sha256 : EcdsaAlgorithmBase { public EcdsaNistP384Sha256() : base("secp384r1", () => new Sha256Digest(), "ECDSA-NIST-P384/SHA-256") { } }
public class EcdsaNistP384Sha384 : EcdsaAlgorithmBase { public EcdsaNistP384Sha384() : base("secp384r1", () => new Sha384Digest(), "ECDSA-NIST-P384/SHA-384") { } }
public class EcdsaNistP384Sha512 : EcdsaAlgorithmBase { public EcdsaNistP384Sha512() : base("secp384r1", () => new Sha512Digest(), "ECDSA-NIST-P384/SHA-512") { } }

public class EcdsaNistP384Sha3256 : EcdsaAlgorithmBase { public EcdsaNistP384Sha3256() : base("secp384r1", () => new Sha3Digest(256), "ECDSA-NIST-P384/SHA3-256") { } }
public class EcdsaNistP384Sha3384 : EcdsaAlgorithmBase { public EcdsaNistP384Sha3384() : base("secp384r1", () => new Sha3Digest(384), "ECDSA-NIST-P384/SHA3-384") { } }
public class EcdsaNistP384Sha3512 : EcdsaAlgorithmBase { public EcdsaNistP384Sha3512() : base("secp384r1", () => new Sha3Digest(512), "ECDSA-NIST-P384/SHA3-512") { } }

// Raw / Pre-hashed
public class EcdsaNistP384 : EcdsaAlgorithmBase { public EcdsaNistP384() : base("secp384r1", () => new NullDigest(), "ECDSA-NIST-P384") { } }