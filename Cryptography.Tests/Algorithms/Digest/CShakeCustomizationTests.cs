using Cryptography.Algorithms.Digest;

namespace Cryptography.Tests.Algorithms.Digest;

// Specific tests for Customization features
public class CShakeCustomizationTests
{
    [Fact]
    public void CShake128_WithCustomization_ShouldProduceDifferentOutput()
    {
        // Arrange
        var data = System.Text.Encoding.UTF8.GetBytes("Hello World");
        var defaultAlgo = new CShake128(); // No customization
        
        var name = System.Text.Encoding.UTF8.GetBytes("MyFunction");
        var custom = System.Text.Encoding.UTF8.GetBytes("MyCustomString");
        var customAlgo = new CShake128(name, custom);

        // Act
        var resultDefault = defaultAlgo.Compute(data, defaultAlgo.DefaultOutputSizeBytes);
        var resultCustom = customAlgo.Compute(data, customAlgo.DefaultOutputSizeBytes);

        // Assert
        Assert.Equal(resultDefault.Length, resultCustom.Length);
        Assert.NotEqual(resultDefault, resultCustom); // Must be different
    }

    [Fact]
    public void CShake256_DifferentCustomizations_ShouldProduceDifferentOutputs()
    {
        // Arrange
        var data = new byte[32];
        var algo1 = new CShake256(null, System.Text.Encoding.UTF8.GetBytes("User A"));
        var algo2 = new CShake256(null, System.Text.Encoding.UTF8.GetBytes("User B"));

        // Act
        var result1 = algo1.Compute(data, algo1.DefaultOutputSizeBytes);
        var result2 = algo2.Compute(data, algo2.DefaultOutputSizeBytes);

        // Assert
        Assert.NotEqual(result1, result2);
    }
}
