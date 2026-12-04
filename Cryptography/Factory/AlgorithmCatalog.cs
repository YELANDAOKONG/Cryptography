using System.Diagnostics.CodeAnalysis;

using Cryptography.Models;

namespace Cryptography.Factory;

/// <summary>
/// Provides read-only metadata for the built-in algorithm registrations.
/// </summary>
public static class AlgorithmCatalog
{
    /// <summary>
    /// Lists registered algorithms in category and ordinal identifier order.
    /// </summary>
    public static IReadOnlyList<AlgorithmDescriptor> List() => AlgorithmRegistry.Descriptors;

    /// <summary>
    /// Lists algorithms in the requested category, or returns an empty list for an unknown category.
    /// </summary>
    public static IReadOnlyList<AlgorithmDescriptor> List(AlgorithmType type) =>
        AlgorithmRegistry.DescriptorsByType.TryGetValue(type, out var descriptors) ? descriptors : [];

    /// <summary>
    /// Looks up an algorithm by category and exact, case-sensitive identifier.
    /// </summary>
    public static bool TryGetDescriptor(
        AlgorithmType type,
        string? identifier,
        [NotNullWhen(true)] out AlgorithmDescriptor? descriptor)
    {
        if (identifier is not null
            && AlgorithmRegistry.ByIdentifier.TryGetValue((type, identifier), out var registration))
        {
            descriptor = registration.Descriptor;
            return true;
        }

        descriptor = null;
        return false;
    }
}
