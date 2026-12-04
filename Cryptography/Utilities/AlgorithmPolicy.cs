using Cryptography.Models;

namespace Cryptography.Utilities;

/// <summary>
/// A central policy container that manages filters for different algorithm types.
/// </summary>
public class AlgorithmPolicy
{
    private readonly Dictionary<Type, Func<Enum, bool>> _filters = new();

    /// <summary>
    /// Registers a filter for a specific algorithm enum type.
    /// </summary>
    public void SetFilter<TEnum>(AlgorithmFilter<TEnum> filter) where TEnum : struct, Enum
    {
        ArgumentNullException.ThrowIfNull(filter);
        _filters[typeof(TEnum)] = value => filter.IsAllowed((TEnum)value);
    }

    /// <summary>
    /// Checks if a specific algorithm is allowed.
    /// If no filter is registered for this type, it defaults to allowed (open policy).
    /// </summary>
    public bool IsAllowed<TEnum>(TEnum algorithm) where TEnum : struct, Enum => IsAllowedValue(algorithm);

    /// <summary>
    /// Applies the configured filters to a catalog entry without creating the algorithm.
    /// </summary>
    public bool IsAllowed(AlgorithmDescriptor descriptor)
    {
        ArgumentNullException.ThrowIfNull(descriptor);
        return IsAllowedValue(descriptor.Value);
    }
    
    /// <summary>
    /// Throws an exception if the algorithm is not allowed.
    /// </summary>
    public void ThrowIfNotAllowed<TEnum>(TEnum algorithm) where TEnum : struct, Enum
    {
        if (!IsAllowed(algorithm))
        {
            throw new NotSupportedException($"The algorithm {algorithm} is not allowed by the current security policy.");
        }
    }

    private bool IsAllowedValue(Enum algorithm) =>
        !_filters.TryGetValue(algorithm.GetType(), out var filter) || filter(algorithm);
}
