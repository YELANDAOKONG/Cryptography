using Cryptography.Algorithms.Signature.Base;
using Org.BouncyCastle.Crypto.Digests;

namespace Cryptography.Algorithms.Signature;

// Brainpool P-256 Variants

public class EcdsaBrainpoolP256Sha256 : EcdsaAlgorithmBase { public EcdsaBrainpoolP256Sha256() : base("brainpoolP256r1", () => new Sha256Digest(), "ECDSA-BRAINPOOL-P256/SHA-256") { } }
public class EcdsaBrainpoolP256Sha384 : EcdsaAlgorithmBase { public EcdsaBrainpoolP256Sha384() : base("brainpoolP256r1", () => new Sha384Digest(), "ECDSA-BRAINPOOL-P256/SHA-384") { } }
public class EcdsaBrainpoolP256Sha512 : EcdsaAlgorithmBase { public EcdsaBrainpoolP256Sha512() : base("brainpoolP256r1", () => new Sha512Digest(), "ECDSA-BRAINPOOL-P256/SHA-512") { } }

public class EcdsaBrainpoolP256Sha3256 : EcdsaAlgorithmBase { public EcdsaBrainpoolP256Sha3256() : base("brainpoolP256r1", () => new Sha3Digest(256), "ECDSA-BRAINPOOL-P256/SHA3-256") { } }
public class EcdsaBrainpoolP256Sha3384 : EcdsaAlgorithmBase { public EcdsaBrainpoolP256Sha3384() : base("brainpoolP256r1", () => new Sha3Digest(384), "ECDSA-BRAINPOOL-P256/SHA3-384") { } }
public class EcdsaBrainpoolP256Sha3512 : EcdsaAlgorithmBase { public EcdsaBrainpoolP256Sha3512() : base("brainpoolP256r1", () => new Sha3Digest(512), "ECDSA-BRAINPOOL-P256/SHA3-512") { } }

public class EcdsaBrainpoolP256 : EcdsaAlgorithmBase { public EcdsaBrainpoolP256() : base("brainpoolP256r1", () => new NullDigest(), "ECDSA-BRAINPOOL-P256") { } }