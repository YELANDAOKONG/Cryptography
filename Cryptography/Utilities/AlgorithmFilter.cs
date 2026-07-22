using Cryptography.Enums;
using Cryptography.Models;

namespace Cryptography.Utilities;

/// <summary>
/// A generic filter to allow or deny specific algorithms based on an Enum type.
/// </summary>
/// <typeparam name="TEnum">The specific algorithm enum type (e.g. SignatureAlgorithms).</typeparam>
public class AlgorithmFilter<TEnum> where TEnum : struct, Enum
{
    private readonly HashSet<TEnum> _items;
    private readonly AlgorithmFilterMode _mode;

    /// <summary>
    /// Initializes a new instance of the filter.
    /// </summary>
    /// <param name="mode">The filtering mode (AllowList or BlockList).</param>
    /// <param name="algorithms">The initial list of algorithms.</param>
    public AlgorithmFilter(AlgorithmFilterMode mode, IEnumerable<TEnum> algorithms)
    {
        _mode = mode;
        _items = new HashSet<TEnum>(algorithms);
    }

    /// <summary>
    /// Checks if the specified algorithm is allowed by the current policy.
    /// </summary>
    public bool IsAllowed(TEnum algorithm)
    {
        var isListed = _items.Contains(algorithm);

        return _mode switch
        {
            AlgorithmFilterMode.AllowList => isListed,
            AlgorithmFilterMode.BlockList => !isListed,
            _ => throw new InvalidOperationException("Unknown filter mode.")
        };
    }

    /// <summary>
    /// Creates a filter that only allows the specified algorithms.
    /// </summary>
    public static AlgorithmFilter<TEnum> CreateAllowList(params TEnum[] algorithms)
    {
        return new AlgorithmFilter<TEnum>(AlgorithmFilterMode.AllowList, algorithms);
    }

    /// <summary>
    /// Creates a filter that allows everything EXCEPT the specified algorithms.
    /// </summary>
    public static AlgorithmFilter<TEnum> CreateBlockList(params TEnum[] algorithms)
    {
        return new AlgorithmFilter<TEnum>(AlgorithmFilterMode.BlockList, algorithms);
    }
}