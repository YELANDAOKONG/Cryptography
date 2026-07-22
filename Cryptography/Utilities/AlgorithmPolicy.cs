using Cryptography.Enums;

namespace Cryptography.Utilities;

/// <summary>
/// A central policy container that manages filters for different algorithm types.
/// </summary>
public class AlgorithmPolicy
{
    private readonly Dictionary<Type, object> _filters = new();

    /// <summary>
    /// Registers a filter for a specific algorithm enum type.
    /// </summary>
    public void SetFilter<TEnum>(AlgorithmFilter<TEnum> filter) where TEnum : struct, Enum
    {
        ArgumentNullException.ThrowIfNull(filter);
        _filters[typeof(TEnum)] = filter;
    }

    /// <summary>
    /// Checks if a specific algorithm is allowed.
    /// If no filter is registered for this type, it defaults to allowed (open policy).
    /// </summary>
    public bool IsAllowed<TEnum>(TEnum algorithm) where TEnum : struct, Enum
    {
        if (_filters.TryGetValue(typeof(TEnum), out var filterObj))
        {
            var filter = (AlgorithmFilter<TEnum>)filterObj;
            return filter.IsAllowed(algorithm);
        }

        // Default behavior: If no filter is defined, assume usage is permitted.
        // Change to 'false' if you prefer a "Closed by Default" security model.
        return true;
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
}