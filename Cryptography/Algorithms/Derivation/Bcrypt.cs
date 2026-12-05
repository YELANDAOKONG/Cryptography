using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Cryptography.Interfaces;
using Org.BouncyCastle.Crypto.Generators;

namespace Cryptography.Algorithms.Derivation;

/// <summary>Creates OpenBSD-compatible bcrypt hashes and verifies supported bcrypt versions.</summary>
public sealed class Bcrypt : IPasswordHashAlgorithm
{
    private const int SaltSizeBytes = 16;
    private const int MaximumPasswordBytes = 72;
    private const int MinimumCost = 4;
    private const int MaximumCost = 31;
    private static readonly UTF8Encoding PasswordEncoding = new(false, true);

    public string Identifier => "BCRYPT";
    public int DefaultCost => Math.Min(12, MaximumVerificationCost);
    public int MaximumVerificationCost { get; }

    public Bcrypt() : this(16) { }

    public Bcrypt(int maximumVerificationCost)
    {
        ValidateCost(maximumVerificationCost, nameof(maximumVerificationCost));
        MaximumVerificationCost = maximumVerificationCost;
    }

    public string Hash(ReadOnlySpan<char> password) => Hash(password, DefaultCost);

    public string Hash(ReadOnlySpan<char> password, int cost) =>
        Hash(password, RandomNumberGenerator.GetBytes(SaltSizeBytes), cost);

    public string Hash(ReadOnlySpan<char> password, byte[] salt, int cost)
    {
        ArgumentNullException.ThrowIfNull(salt);
        if (salt.Length != SaltSizeBytes)
        {
            throw new ArgumentException("The salt must be 16 bytes.", nameof(salt));
        }

        ValidateCost(cost, nameof(cost));
        ArgumentOutOfRangeException.ThrowIfGreaterThan(cost, MaximumVerificationCost);
        ValidatePassword(password);
        var characters = password.ToArray();
        try
        {
            return OpenBsdBCrypt.Generate("2b", characters, salt, cost);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(characters.AsSpan()));
        }
    }

    public bool Verify(ReadOnlySpan<char> password, string encodedHash)
    {
        ArgumentNullException.ThrowIfNull(encodedHash);
        if (encodedHash.Length != 60
            || encodedHash[0] != '$' || encodedHash[1] != '2' || encodedHash[2] is not ('a' or 'b' or 'y')
            || encodedHash[3] != '$' || encodedHash[6] != '$'
            || !int.TryParse(encodedHash.AsSpan(4, 2), NumberStyles.None, CultureInfo.InvariantCulture, out var cost)
            || cost < MinimumCost || cost > MaximumVerificationCost)
        {
            return false;
        }

        try
        {
            ValidatePassword(password);
            var characters = password.ToArray();
            try
            {
                return OpenBsdBCrypt.CheckPassword(encodedHash, characters);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(characters.AsSpan()));
            }
        }
        catch (ArgumentException)
        {
            return false;
        }
    }

    private static void ValidateCost(int cost, string parameterName)
    {
        if (cost is < MinimumCost or > MaximumCost)
        {
            throw new ArgumentOutOfRangeException(parameterName, "The bcrypt cost must be between 4 and 31.");
        }
    }

    private static void ValidatePassword(ReadOnlySpan<char> password)
    {
        if (password.Contains('\0') || PasswordEncoding.GetByteCount(password) > MaximumPasswordBytes)
        {
            throw new ArgumentException("The password must be at most 72 UTF-8 bytes and contain no NUL.", nameof(password));
        }
    }
}
