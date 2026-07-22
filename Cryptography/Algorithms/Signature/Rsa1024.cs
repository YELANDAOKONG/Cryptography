using Cryptography.Algorithms.Signature.Base;
using Org.BouncyCastle.Crypto.Digests;

namespace Cryptography.Algorithms.Signature;

// PKCS1 Variants
public class Rsa1024Pkcs1Sha256 : RsaAlgorithmBase { public Rsa1024Pkcs1Sha256() : base(1024, () => new Sha256Digest(), false, "RSA-1024-PKCS1/SHA-256") { } }
public class Rsa1024Pkcs1Sha384 : RsaAlgorithmBase { public Rsa1024Pkcs1Sha384() : base(1024, () => new Sha384Digest(), false, "RSA-1024-PKCS1/SHA-384") { } }
public class Rsa1024Pkcs1Sha512 : RsaAlgorithmBase { public Rsa1024Pkcs1Sha512() : base(1024, () => new Sha512Digest(), false, "RSA-1024-PKCS1/SHA-512") { } }
public class Rsa1024Pkcs1Sha3256 : RsaAlgorithmBase { public Rsa1024Pkcs1Sha3256() : base(1024, () => new Sha3Digest(256), false, "RSA-1024-PKCS1/SHA3-256") { } }
public class Rsa1024Pkcs1Sha3384 : RsaAlgorithmBase { public Rsa1024Pkcs1Sha3384() : base(1024, () => new Sha3Digest(384), false, "RSA-1024-PKCS1/SHA3-384") { } }
public class Rsa1024Pkcs1Sha3512 : RsaAlgorithmBase { public Rsa1024Pkcs1Sha3512() : base(1024, () => new Sha3Digest(512), false, "RSA-1024-PKCS1/SHA3-512") { } }

// PSS Variants
public class Rsa1024PssSha256 : RsaAlgorithmBase { public Rsa1024PssSha256() : base(1024, () => new Sha256Digest(), true, "RSA-1024-PSS/SHA-256") { } }
public class Rsa1024PssSha384 : RsaAlgorithmBase { public Rsa1024PssSha384() : base(1024, () => new Sha384Digest(), true, "RSA-1024-PSS/SHA-384") { } }
public class Rsa1024PssSha512 : RsaAlgorithmBase { public Rsa1024PssSha512() : base(1024, () => new Sha512Digest(), true, "RSA-1024-PSS/SHA-512") { } }
public class Rsa1024PssSha3256 : RsaAlgorithmBase { public Rsa1024PssSha3256() : base(1024, () => new Sha3Digest(256), true, "RSA-1024-PSS/SHA3-256") { } }
public class Rsa1024PssSha3384 : RsaAlgorithmBase { public Rsa1024PssSha3384() : base(1024, () => new Sha3Digest(384), true, "RSA-1024-PSS/SHA3-384") { } }
public class Rsa1024PssSha3512 : RsaAlgorithmBase { public Rsa1024PssSha3512() : base(1024, () => new Sha3Digest(512), true, "RSA-1024-PSS/SHA3-512") { } }
