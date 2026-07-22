using Cryptography.Algorithms.Signature.Base;
using Org.BouncyCastle.Crypto.Digests;

namespace Cryptography.Algorithms.Signature;

// Brainpool P-384 Variants

public class EcdsaBrainpoolP384Sha256 : EcdsaAlgorithmBase { public EcdsaBrainpoolP384Sha256() : base("brainpoolP384r1", () => new Sha256Digest(), "ECDSA-BRAINPOOL-P384/SHA-256") { } }
public class EcdsaBrainpoolP384Sha384 : EcdsaAlgorithmBase { public EcdsaBrainpoolP384Sha384() : base("brainpoolP384r1", () => new Sha384Digest(), "ECDSA-BRAINPOOL-P384/SHA-384") { } }
public class EcdsaBrainpoolP384Sha512 : EcdsaAlgorithmBase { public EcdsaBrainpoolP384Sha512() : base("brainpoolP384r1", () => new Sha512Digest(), "ECDSA-BRAINPOOL-P384/SHA-512") { } }

public class EcdsaBrainpoolP384Sha3256 : EcdsaAlgorithmBase { public EcdsaBrainpoolP384Sha3256() : base("brainpoolP384r1", () => new Sha3Digest(256), "ECDSA-BRAINPOOL-P384/SHA3-256") { } }
public class EcdsaBrainpoolP384Sha3384 : EcdsaAlgorithmBase { public EcdsaBrainpoolP384Sha3384() : base("brainpoolP384r1", () => new Sha3Digest(384), "ECDSA-BRAINPOOL-P384/SHA3-384") { } }
public class EcdsaBrainpoolP384Sha3512 : EcdsaAlgorithmBase { public EcdsaBrainpoolP384Sha3512() : base("brainpoolP384r1", () => new Sha3Digest(512), "ECDSA-BRAINPOOL-P384/SHA3-512") { } }

public class EcdsaBrainpoolP384 : EcdsaAlgorithmBase { public EcdsaBrainpoolP384() : base("brainpoolP384r1", () => new NullDigest(), "ECDSA-BRAINPOOL-P384") { } }