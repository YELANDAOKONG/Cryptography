using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Cryptography.Core;

public class TextFormatter
{
    private const int MinimumChecksumDataLength = 12;
    private const int MaximumHashSize = 128; // Support larger hashes like SHA512 (64 bytes)
    
    /// <summary>
    /// Converts binary data to a formatted string with header and footer
    /// </summary>
    public static string? Format(byte[] data, string title = "DATA", bool throwExceptions = false)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(data);
            
            var base64Data = Convert.ToBase64String(data);
            var headerLine = $"--------- {title} @S ---------";
            var lineLength = headerLine.Length;
            
            var result = new StringBuilder();
            result.AppendLine(headerLine);
            
            // Handle empty data case
            if (string.IsNullOrEmpty(base64Data))
            {
                result.AppendLine(string.Empty);
            }
            else
            {
                for (var i = 0; i < base64Data.Length; i += lineLength)
                {
                    var chunkSize = Math.Min(lineLength, base64Data.Length - i);
                    result.AppendLine(base64Data.Substring(i, chunkSize));
                }
            }
            
            result.AppendLine($"--------- {title} @E ---------");
            return result.ToString();
        }
        catch (Exception) when (!throwExceptions)
        {
            return null;
        }
    }

    /// <summary>
    /// Formats multiple data blocks into a single string
    /// </summary>
    public static string? FormatMultiple(IEnumerable<(byte[] data, string title)> dataBlocks, bool throwExceptions = false)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(dataBlocks);
            
            var result = new StringBuilder();
            foreach (var (data, title) in dataBlocks)
            {
                var formatted = Format(data, title, throwExceptions: true);
                if (formatted != null)
                {
                    result.Append(formatted);
                }
            }
            
            return result.ToString();
        }
        catch (Exception) when (!throwExceptions)
        {
            return null;
        }
    }

    /// <summary>
    /// Formats a string with header and footer
    /// </summary>
    public static string? FormatString(string data, string title = "DATA", bool throwExceptions = false)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(data);
            return Format(Encoding.UTF8.GetBytes(data), title, throwExceptions);
        }
        catch (Exception) when (!throwExceptions)
        {
            return null;
        }
    }

    /// <summary>
    /// Formats multiple strings into a single formatted string
    /// </summary>
    public static string? FormatMultipleStrings(IEnumerable<(string data, string title)> dataBlocks, bool throwExceptions = false)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(dataBlocks);
            
            var byteBlocks = dataBlocks.Select(block => 
                (data: Encoding.UTF8.GetBytes(block.data), title: block.title));
            
            return FormatMultiple(byteBlocks, throwExceptions);
        }
        catch (Exception) when (!throwExceptions)
        {
            return null;
        }
    }

    /// <summary>
    /// Formats data with a checksum for integrity verification
    /// </summary>
    /// <param name="data">The binary data to format</param>
    /// <param name="title">The title to use in the header and footer</param>
    /// <param name="hashAlgorithmFactory">Factory function to create hash algorithm instances (defaults to SHA256 if null)</param>
    /// <param name="throwExceptions">Whether to throw exceptions or return null</param>
    public static string? FormatWithChecksum(
        byte[] data, 
        string title = "DATA",
        Func<HashAlgorithm>? hashAlgorithmFactory = null,
        bool throwExceptions = false)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(data);
            
            hashAlgorithmFactory ??= SHA256.Create;
            
            using var hasher = hashAlgorithmFactory();
            var checksum = hasher.ComputeHash(data);
            
            using var ms = new MemoryStream();
            using var writer = new BinaryWriter(ms);
            
            writer.Write(checksum.Length);
            writer.Write(checksum);
            writer.Write(data.Length);
            writer.Write(data);
            
            return Format(ms.ToArray(), title, throwExceptions);
        }
        catch (Exception) when (!throwExceptions)
        {
            return null;
        }
    }

    /// <summary>
    /// Formats multiple data blocks with checksums
    /// </summary>
    public static string? FormatMultipleWithChecksum(
        IEnumerable<(byte[] data, string title)> dataBlocks,
        Func<HashAlgorithm>? hashAlgorithmFactory = null,
        bool throwExceptions = false)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(dataBlocks);
            
            var result = new StringBuilder();
            foreach (var (data, title) in dataBlocks)
            {
                var formatted = FormatWithChecksum(data, title, hashAlgorithmFactory, throwExceptions: true);
                if (formatted != null)
                {
                    result.Append(formatted);
                }
            }
            
            return result.ToString();
        }
        catch (Exception) when (!throwExceptions)
        {
            return null;
        }
    }

    /// <summary>
    /// Formats a string with a checksum for integrity verification
    /// </summary>
    public static string? FormatStringWithChecksum(
        string data, 
        string title = "DATA",
        Func<HashAlgorithm>? hashAlgorithmFactory = null,
        bool throwExceptions = false)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(data);
            return FormatWithChecksum(Encoding.UTF8.GetBytes(data), title, hashAlgorithmFactory, throwExceptions);
        }
        catch (Exception) when (!throwExceptions)
        {
            return null;
        }
    }

    /// <summary>
    /// Formats multiple strings with checksums
    /// </summary>
    public static string? FormatMultipleStringsWithChecksum(
        IEnumerable<(string data, string title)> dataBlocks,
        Func<HashAlgorithm>? hashAlgorithmFactory = null,
        bool throwExceptions = false)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(dataBlocks);
            
            var byteBlocks = dataBlocks.Select(block => 
                (data: Encoding.UTF8.GetBytes(block.data), title: block.title));
            
            return FormatMultipleWithChecksum(byteBlocks, hashAlgorithmFactory, throwExceptions);
        }
        catch (Exception) when (!throwExceptions)
        {
            return null;
        }
    }

    /// <summary>
    /// Extracts the title and binary data from a formatted string (first occurrence only)
    /// </summary>
    public static (string title, byte[] data)? Parse(string formattedData, bool throwExceptions = false)
    {
        try
        {
            if (string.IsNullOrEmpty(formattedData))
                throw new ArgumentException("Input data cannot be null or empty", nameof(formattedData));
            
            var pattern = @"--------- (.*?) @S ---------\r?\n(.*?)\r?\n--------- \1 @E ---------";
            var match = Regex.Match(formattedData, pattern, RegexOptions.Singleline);
            
            if (!match.Success)
                throw new FormatException("The input string does not match the expected format");
            
            return ParseMatch(match);
        }
        catch (Exception) when (!throwExceptions)
        {
            return null;
        }
    }

    /// <summary>
    /// Extracts all title and binary data pairs from a formatted string
    /// </summary>
    public static List<(string title, byte[] data)>? ParseAll(string formattedData, bool throwExceptions = false)
    {
        try
        {
            if (string.IsNullOrEmpty(formattedData))
                throw new ArgumentException("Input data cannot be null or empty", nameof(formattedData));
            
            var pattern = @"--------- (.*?) @S ---------\r?\n(.*?)\r?\n--------- \1 @E ---------";
            var matches = Regex.Matches(formattedData, pattern, RegexOptions.Singleline);
            
            if (matches.Count == 0)
                throw new FormatException("The input string does not contain any valid formatted data");
            
            var results = new List<(string title, byte[] data)>();
            
            foreach (Match match in matches)
            {
                var parsed = ParseMatch(match);
                results.Add(parsed);
            }
            
            return results;
        }
        catch (Exception) when (!throwExceptions)
        {
            return null;
        }
    }

    /// <summary>
    /// Extracts the title and string data from a formatted string (first occurrence only)
    /// </summary>
    public static (string title, string data)? ParseToString(string formattedData, bool throwExceptions = false)
    {
        var result = Parse(formattedData, throwExceptions);
        if (result == null) return null;
        
        return (result.Value.title, Encoding.UTF8.GetString(result.Value.data));
    }

    /// <summary>
    /// Extracts all title and string data pairs from a formatted string
    /// </summary>
    public static List<(string title, string data)>? ParseAllToString(string formattedData, bool throwExceptions = false)
    {
        var results = ParseAll(formattedData, throwExceptions);
        if (results == null) return null;
        
        return results.Select(r => (r.title, Encoding.UTF8.GetString(r.data))).ToList();
    }

    /// <summary>
    /// Extracts and verifies data with checksum from a formatted string (first occurrence only)
    /// </summary>
    /// <param name="formattedData">The formatted string containing the encoded data</param>
    /// <param name="hashAlgorithmFactory">Factory function to create hash algorithm instances (defaults to SHA256 if null)</param>
    /// <param name="throwExceptions">Whether to throw exceptions or return null</param>
    public static (string title, byte[] data)? ParseWithChecksum(
        string formattedData,
        Func<HashAlgorithm>? hashAlgorithmFactory = null,
        bool throwExceptions = false)
    {
        try
        {
            var result = Parse(formattedData, throwExceptions: true);
            if (result == null) return null;
            
            return VerifyAndExtractChecksumData(result.Value.title, result.Value.data, hashAlgorithmFactory, throwExceptions);
        }
        catch (Exception) when (!throwExceptions)
        {
            return null;
        }
    }

    /// <summary>
    /// Extracts and verifies all data blocks with checksums from a formatted string
    /// </summary>
    public static List<(string title, byte[] data)>? ParseAllWithChecksum(
        string formattedData,
        Func<HashAlgorithm>? hashAlgorithmFactory = null,
        bool throwExceptions = false)
    {
        try
        {
            var results = ParseAll(formattedData, throwExceptions: true);
            if (results == null) return null;
            
            var verifiedResults = new List<(string title, byte[] data)>();
            
            foreach (var (title, packedData) in results)
            {
                var verified = VerifyAndExtractChecksumData(title, packedData, hashAlgorithmFactory, throwExceptions: true);
                if (verified.HasValue)
                {
                    verifiedResults.Add(verified.Value);
                }
            }
            
            return verifiedResults;
        }
        catch (Exception) when (!throwExceptions)
        {
            return null;
        }
    }

    /// <summary>
    /// Extracts and verifies string data with checksum from a formatted string (first occurrence only)
    /// </summary>
    public static (string title, string data)? ParseStringWithChecksum(
        string formattedData,
        Func<HashAlgorithm>? hashAlgorithmFactory = null,
        bool throwExceptions = false)
    {
        var result = ParseWithChecksum(formattedData, hashAlgorithmFactory, throwExceptions);
        if (result == null) return null;
        
        return (result.Value.title, Encoding.UTF8.GetString(result.Value.data));
    }

    /// <summary>
    /// Extracts and verifies all string data blocks with checksums from a formatted string
    /// </summary>
    public static List<(string title, string data)>? ParseAllStringsWithChecksum(
        string formattedData,
        Func<HashAlgorithm>? hashAlgorithmFactory = null,
        bool throwExceptions = false)
    {
        var results = ParseAllWithChecksum(formattedData, hashAlgorithmFactory, throwExceptions);
        if (results == null) return null;
        
        return results.Select(r => (r.title, Encoding.UTF8.GetString(r.data))).ToList();
    }

    private static (string title, byte[] data) ParseMatch(Match match)
    {
        var title = match.Groups[1].Value.Trim();
        var base64Data = match.Groups[2].Value.Trim();
        
        // Handle empty data case
        if (string.IsNullOrEmpty(base64Data))
        {
            return (title, Array.Empty<byte>());
        }
        
        // Remove all whitespace and newlines for proper Base64 decoding
        base64Data = Regex.Replace(base64Data, @"\s+", "");
        
        try
        {
            var data = Convert.FromBase64String(base64Data);
            return (title, data);
        }
        catch (FormatException)
        {
            throw new FormatException("The encoded content is not valid Base64");
        }
    }

    private static (string title, byte[] data)? VerifyAndExtractChecksumData(
        string title, 
        byte[] packedData,
        Func<HashAlgorithm>? hashAlgorithmFactory,
        bool throwExceptions)
    {
        if (packedData.Length < MinimumChecksumDataLength)
        {
            if (throwExceptions) 
                throw new FormatException("Data too short to contain checksum structure");
            return null;
        }
        
        using var ms = new MemoryStream(packedData);
        using var reader = new BinaryReader(ms);
        
        // Read and validate checksum
        var checksumLength = reader.ReadInt32();
        if (checksumLength <= 0 || checksumLength > MaximumHashSize)
        {
            if (throwExceptions) 
                throw new FormatException("Invalid checksum length");
            return null;
        }
        
        // Check if we have enough data for the checksum
        if (ms.Position + checksumLength > ms.Length)
        {
            if (throwExceptions) 
                throw new FormatException("Data too short to contain checksum");
            return null;
        }
        
        var storedChecksum = reader.ReadBytes(checksumLength);
        if (storedChecksum.Length != checksumLength)
        {
            if (throwExceptions) 
                throw new FormatException("Could not read complete checksum");
            return null;
        }
        
        // Check if we have enough data for the data length field
        if (ms.Position + sizeof(int) > ms.Length)
        {
            if (throwExceptions) 
                throw new FormatException("Data too short to contain data length");
            return null;
        }
        
        // Read and validate data
        var dataLength = reader.ReadInt32();
        if (dataLength < 0 || ms.Position + dataLength > ms.Length)
        {
            if (throwExceptions) 
                throw new FormatException("Invalid data length");
            return null;
        }
        
        // Special case for empty data
        if (dataLength == 0)
        {
            var data = Array.Empty<byte>();
            
            // Verify checksum using the provided hash algorithm
            hashAlgorithmFactory ??= SHA256.Create;
            
            using var hashAlgorithm = hashAlgorithmFactory();
            var calculatedChecksumData = hashAlgorithm.ComputeHash(data);
            
            if (!CryptographicOperations.FixedTimeEquals(calculatedChecksumData, storedChecksum))
            {
                if (throwExceptions) 
                    throw new CryptographicException("Checksum validation failed");
                return null;
            }
            
            return (title, data);
        }
        
        var actualData = reader.ReadBytes(dataLength);
        if (actualData.Length != dataLength)
        {
            if (throwExceptions) 
                throw new FormatException("Could not read complete data");
            return null;
        }
        
        // Verify checksum using the provided hash algorithm
        hashAlgorithmFactory ??= SHA256.Create;
        
        using var hasher = hashAlgorithmFactory();
        var calculatedChecksum = hasher.ComputeHash(actualData);
        
        if (!CryptographicOperations.FixedTimeEquals(calculatedChecksum, storedChecksum))
        {
            if (throwExceptions) 
                throw new CryptographicException("Checksum validation failed");
            return null;
        }
        
        return (title, actualData);
    }
}
