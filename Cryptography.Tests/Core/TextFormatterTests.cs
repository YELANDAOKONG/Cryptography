using System.Security.Cryptography;
using System.Text;
using Cryptography.Core;

namespace Cryptography.Tests.Core;

public class TextFormatterTests
{
    private readonly byte[] _testData = Encoding.UTF8.GetBytes("Hello, World!");
    private readonly string _testString = "Hello, World!";
    private const string TestTitle = "TEST_DATA";

    [Fact]
    public void Format_WithValidData_ReturnsFormattedString()
    {
        // Act
        var result = TextFormatter.Format(_testData, TestTitle);

        // Assert
        Assert.NotNull(result);
        Assert.Contains($"--------- {TestTitle} @S ---------", result);
        Assert.Contains($"--------- {TestTitle} @E ---------", result);
        Assert.Contains(Convert.ToBase64String(_testData), result);
    }

    [Fact]
    public void Format_WithNullData_ThrowsArgumentNullException()
    {
        // Act & Assert
        Assert.Throws<ArgumentNullException>(() => TextFormatter.Format(null!, TestTitle, true));
    }

    [Fact]
    public void Format_WithNullDataAndNoThrow_ReturnsNull()
    {
        // Act
        var result = TextFormatter.Format(null!, TestTitle, false);

        // Assert
        Assert.Null(result);
    }

    [Fact]
    public void FormatString_WithValidString_ReturnsFormattedString()
    {
        // Act
        var result = TextFormatter.FormatString(_testString, TestTitle);

        // Assert
        Assert.NotNull(result);
        Assert.Contains($"--------- {TestTitle} @S ---------", result);
        Assert.Contains($"--------- {TestTitle} @E ---------", result);
    }

    [Fact]
    public void Parse_WithFormattedData_ReturnsOriginalData()
    {
        // Arrange
        var formatted = TextFormatter.Format(_testData, TestTitle, true);

        // Act
        var result = TextFormatter.Parse(formatted!, true);

        // Assert
        Assert.NotNull(result);
        Assert.Equal(TestTitle, result.Value.title);
        Assert.Equal(_testData, result.Value.data);
    }

    [Fact]
    public void Parse_WithInvalidFormat_ThrowsFormatException()
    {
        // Arrange
        var invalidData = "Invalid formatted data";

        // Act & Assert
        Assert.Throws<FormatException>(() => TextFormatter.Parse(invalidData, true));
    }

    [Fact]
    public void ParseToString_WithFormattedString_ReturnsOriginalString()
    {
        // Arrange
        var formatted = TextFormatter.FormatString(_testString, TestTitle);

        // Act
        var result = TextFormatter.ParseToString(formatted!, true);

        // Assert
        Assert.NotNull(result);
        Assert.Equal(TestTitle, result.Value.title);
        Assert.Equal(_testString, result.Value.data);
    }

    [Fact]
    public void FormatWithChecksum_WithValidData_ReturnsFormattedString()
    {
        // Act
        var result = TextFormatter.FormatWithChecksum(_testData, TestTitle);

        // Assert
        Assert.NotNull(result);
        Assert.Contains($"--------- {TestTitle} @S ---------", result);
        Assert.Contains($"--------- {TestTitle} @E ---------", result);
    }

    [Fact]
    public void FormatWithChecksum_WithCustomHashAlgorithm_UsesProvidedAlgorithm()
    {
        // Act
        var result = TextFormatter.FormatWithChecksum(_testData, TestTitle, SHA512.Create);

        // Assert
        Assert.NotNull(result);
    }

    [Fact]
    public void ParseWithChecksum_WithValidChecksumData_ReturnsOriginalData()
    {
        // Arrange
        var formatted = TextFormatter.FormatWithChecksum(_testData, TestTitle, null, true);

        // Act
        var result = TextFormatter.ParseWithChecksum(formatted!, null, true);

        // Assert
        Assert.NotNull(result);
        Assert.Equal(TestTitle, result.Value.title);
        Assert.Equal(_testData, result.Value.data);
    }

    [Fact]
    public void ParseWithChecksum_WithTamperedData_ThrowsFormatException()
    {
        // Arrange
        var formatted = TextFormatter.FormatWithChecksum(_testData, TestTitle, null, true);
        // Tamper with the data by replacing a character
        var tampered = formatted!.Replace('A', 'B');

        // Act & Assert
        Assert.Throws<FormatException>(() => 
            TextFormatter.ParseWithChecksum(tampered, null, true));
    }

    [Fact]
    public void ParseWithChecksum_WithCustomHashAlgorithm_ValidatesCorrectly()
    {
        // Arrange
        var formatted = TextFormatter.FormatWithChecksum(_testData, TestTitle, SHA512.Create, true);

        // Act
        var result = TextFormatter.ParseWithChecksum(formatted!, SHA512.Create, true);

        // Assert
        Assert.NotNull(result);
        Assert.Equal(TestTitle, result.Value.title);
        Assert.Equal(_testData, result.Value.data);
    }

    [Fact]
    public void FormatMultiple_WithMultipleBlocks_ReturnsCombinedFormattedString()
    {
        // Arrange
        var blocks = new[]
        {
            (Encoding.UTF8.GetBytes("First block"), "BLOCK1"),
            (Encoding.UTF8.GetBytes("Second block"), "BLOCK2"),
            (Encoding.UTF8.GetBytes("Third block"), "BLOCK3")
        };

        // Act
        var result = TextFormatter.FormatMultiple(blocks, true);

        // Assert
        Assert.NotNull(result);
        Assert.Contains("--------- BLOCK1 @S ---------", result);
        Assert.Contains("--------- BLOCK2 @S ---------", result);
        Assert.Contains("--------- BLOCK3 @S ---------", result);
        Assert.Contains("--------- BLOCK1 @E ---------", result);
        Assert.Contains("--------- BLOCK2 @E ---------", result);
        Assert.Contains("--------- BLOCK3 @E ---------", result);
    }

    [Fact]
    public void ParseAll_WithMultipleBlocks_ReturnsAllDataBlocks()
    {
        // Arrange
        var blocks = new[]
        {
            (Encoding.UTF8.GetBytes("First data"), "BLOCK1"),
            (Encoding.UTF8.GetBytes("Second data"), "BLOCK2")
        };
        var formatted = TextFormatter.FormatMultiple(blocks, true);

        // Act
        var results = TextFormatter.ParseAll(formatted!, true);

        // Assert
        Assert.NotNull(results);
        Assert.Equal(2, results.Count);
        
        Assert.Equal("BLOCK1", results[0].title);
        Assert.Equal("First data", Encoding.UTF8.GetString(results[0].data));
        
        Assert.Equal("BLOCK2", results[1].title);
        Assert.Equal("Second data", Encoding.UTF8.GetString(results[1].data));
    }

    [Fact]
    public void ParseAllToString_WithMultipleStringBlocks_ReturnsAllStringBlocks()
    {
        // Arrange
        var blocks = new[]
        {
            ("First string", "STRING1"),
            ("Second string", "STRING2")
        };
        var formatted = TextFormatter.FormatMultipleStrings(blocks, true);

        // Act
        var results = TextFormatter.ParseAllToString(formatted!, true);

        // Assert
        Assert.NotNull(results);
        Assert.Equal(2, results.Count);
        
        Assert.Equal("STRING1", results[0].title);
        Assert.Equal("First string", results[0].data);
        
        Assert.Equal("STRING2", results[1].title);
        Assert.Equal("Second string", results[1].data);
    }

    [Fact]
    public void FormatMultipleWithChecksum_WithMultipleBlocks_ReturnsFormattedBlocksWithChecksums()
    {
        // Arrange
        var blocks = new[]
        {
            (Encoding.UTF8.GetBytes("Secure data 1"), "SECURE1"),
            (Encoding.UTF8.GetBytes("Secure data 2"), "SECURE2")
        };

        // Act
        var result = TextFormatter.FormatMultipleWithChecksum(blocks, null, true);

        // Assert
        Assert.NotNull(result);
        Assert.Contains("--------- SECURE1 @S ---------", result);
        Assert.Contains("--------- SECURE2 @S ---------", result);
    }

    [Fact]
    public void ParseAllWithChecksum_WithMultipleSecureBlocks_ReturnsAllValidatedBlocks()
    {
        // Arrange
        var blocks = new[]
        {
            (Encoding.UTF8.GetBytes("Protected 1"), "PROT1"),
            (Encoding.UTF8.GetBytes("Protected 2"), "PROT2")
        };
        var formatted = TextFormatter.FormatMultipleWithChecksum(blocks, null, true);

        // Act
        var results = TextFormatter.ParseAllWithChecksum(formatted!, null, true);

        // Assert
        Assert.NotNull(results);
        Assert.Equal(2, results.Count);
        
        Assert.Equal("PROT1", results[0].title);
        Assert.Equal("Protected 1", Encoding.UTF8.GetString(results[0].data));
        
        Assert.Equal("PROT2", results[1].title);
        Assert.Equal("Protected 2", Encoding.UTF8.GetString(results[1].data));
    }

    [Fact]
    public void ParseAllStringsWithChecksum_WithMultipleSecureStrings_ReturnsAllValidatedStrings()
    {
        // Arrange
        var blocks = new[]
        {
            ("Secure string 1", "SECSTR1"),
            ("Secure string 2", "SECSTR2")
        };
        var formatted = TextFormatter.FormatMultipleStringsWithChecksum(blocks, null, true);

        // Act
        var results = TextFormatter.ParseAllStringsWithChecksum(formatted!, null, true);

        // Assert
        Assert.NotNull(results);
        Assert.Equal(2, results.Count);
        
        Assert.Equal("SECSTR1", results[0].title);
        Assert.Equal("Secure string 1", results[0].data);
        
        Assert.Equal("SECSTR2", results[1].title);
        Assert.Equal("Secure string 2", results[1].data);
    }

    [Fact]
    public void RoundTrip_WithChecksumAndCustomHashAlgorithm_PreservesDataIntegrity()
    {
        // Arrange
        var originalData = Encoding.UTF8.GetBytes("Important data that must not be corrupted");
        var customHasher = () => { return SHA512.Create(); };

        // Act
        var formatted = TextFormatter.FormatWithChecksum(originalData, "IMPORTANT", customHasher, true);
        var parsed = TextFormatter.ParseWithChecksum(formatted!, customHasher, true);

        // Assert
        Assert.NotNull(parsed);
        Assert.Equal("IMPORTANT", parsed.Value.title);
        Assert.Equal(originalData, parsed.Value.data);
    }

    [Fact]
    public void ParseWithChecksum_WithMismatchedHashAlgorithm_ThrowsCryptographicException()
    {
        // Arrange
        var formatted = TextFormatter.FormatWithChecksum(_testData, TestTitle, SHA512.Create, true);

        // Act & Assert - Using SHA256 to parse data that was hashed with SHA512
        Assert.Throws<CryptographicException>(() => 
            TextFormatter.ParseWithChecksum(formatted!, SHA256.Create, true));
    }

    [Fact]
    public void Format_WithEmptyData_ReturnsValidFormat()
    {
        // Arrange
        var emptyData = Array.Empty<byte>();

        // Act
        var result = TextFormatter.Format(emptyData, "EMPTY", true);

        // Assert
        Assert.NotNull(result);
        Assert.Contains("--------- EMPTY @S ---------", result);
        Assert.Contains("--------- EMPTY @E ---------", result);
    }

    [Fact]
    public void Parse_WithEmptyFormattedData_ReturnsEmptyData()
    {
        // Arrange
        var emptyData = Array.Empty<byte>();
        var formatted = TextFormatter.Format(emptyData, "EMPTY", true);

        // Act
        var result = TextFormatter.Parse(formatted!, true);

        // Assert
        Assert.NotNull(result);
        Assert.Equal("EMPTY", result.Value.title);
        Assert.Empty(result.Value.data);
    }

    [Fact]
    public void FormatWithChecksum_WithEmptyData_ReturnsValidFormat()
    {
        // Arrange
        var emptyData = Array.Empty<byte>();

        // Act
        var result = TextFormatter.FormatWithChecksum(emptyData, "EMPTY", null, true);

        // Assert
        Assert.NotNull(result);
    }

    [Fact]
    public void ParseWithChecksum_WithEmptyFormattedData_ReturnsEmptyData()
    {
        // Arrange
        var emptyData = Array.Empty<byte>();
        var formatted = TextFormatter.FormatWithChecksum(emptyData, "EMPTY", null, true);

        // Act
        var result = TextFormatter.ParseWithChecksum(formatted!, null, true);

        // Assert
        Assert.NotNull(result);
        Assert.Equal("EMPTY", result.Value.title);
        Assert.Empty(result.Value.data);
    }

    [Fact]
    public void ParseAll_WithSingleBlock_ReturnsSingleResult()
    {
        // Arrange
        var formatted = TextFormatter.Format(_testData, TestTitle, true);

        // Act
        var results = TextFormatter.ParseAll(formatted!, true);

        // Assert
        Assert.NotNull(results);
        Assert.Single(results);
        Assert.Equal(TestTitle, results[0].title);
        Assert.Equal(_testData, results[0].data);
    }

    [Fact]
    public void ParseAllWithChecksum_WithSingleSecureBlock_ReturnsSingleValidatedResult()
    {
        // Arrange
        var formatted = TextFormatter.FormatWithChecksum(_testData, TestTitle, null, true);

        // Act
        var results = TextFormatter.ParseAllWithChecksum(formatted!, null, true);

        // Assert
        Assert.NotNull(results);
        Assert.Single(results);
        Assert.Equal(TestTitle, results[0].title);
        Assert.Equal(_testData, results[0].data);
    }
}
