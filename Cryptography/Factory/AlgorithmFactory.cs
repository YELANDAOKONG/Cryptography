using Cryptography.Interfaces;
using Cryptography.Models;

namespace Cryptography.Factory;

public static class AlgorithmFactory
{
    /// <summary>
    /// Creates a new algorithm instance for the given category and enum value.
    /// </summary>
    public static IAlgorithm GetAlgorithm(AlgorithmType type, Enum algorithmEnum)
    {
        ArgumentNullException.ThrowIfNull(algorithmEnum);
        if (!AlgorithmRegistry.TryGetCategory(algorithmEnum.GetType(), out var category) || category != type)
        {
            throw new ArgumentException(
                $"Undefined combination of type {type} and algorithm {algorithmEnum}.",
                nameof(algorithmEnum));
        }

        if (!AlgorithmRegistry.ByValue.TryGetValue(algorithmEnum, out var registration))
        {
            throw new ArgumentOutOfRangeException(nameof(algorithmEnum), algorithmEnum, "Unsupported algorithm.");
        }

        return registration.Create();
    }

    /// <summary>
    /// Creates a new algorithm instance for the given category and exact identifier.
    /// </summary>
    public static IAlgorithm GetAlgorithm(AlgorithmType type, string identifier) =>
        Resolve(type, identifier).Create();

    /// <summary>
    /// Creates a new algorithm instance that supports the requested interface or implementation type.
    /// </summary>
    public static TAlgorithm GetAlgorithm<TAlgorithm>(AlgorithmType type, string identifier)
        where TAlgorithm : class, IAlgorithm
    {
        var registration = Resolve(type, identifier);
        if (!registration.Descriptor.Supports<TAlgorithm>())
        {
            throw new InvalidCastException(
                $"Algorithm '{identifier}' (Type: {type}) is not assignable to {typeof(TAlgorithm).Name}.");
        }

        return (TAlgorithm)registration.Create();
    }

    /// <summary>
    /// Resolves the enum value for the given category and exact identifier.
    /// </summary>
    public static Enum GetAlgorithmEnum(AlgorithmType type, string identifier) =>
        Resolve(type, identifier).Descriptor.Value;

    /// <summary>
    /// Resolves an identifier in the category represented by the requested enum type.
    /// </summary>
    public static TEnum GetAlgorithmEnum<TEnum>(string identifier) where TEnum : struct, Enum
    {
        var enumType = typeof(TEnum);
        if (!AlgorithmRegistry.TryGetCategory(enumType, out var category))
        {
            throw new ArgumentException($"'{enumType.Name}' is not a registered algorithm enum.");
        }

        var value = Resolve(category, identifier).Descriptor.Value;
        if (value is TEnum typedValue)
        {
            return typedValue;
        }

        throw new InvalidOperationException($"Algorithm '{identifier}' has an invalid enum registration.");
    }

    private static AlgorithmRegistry.Registration Resolve(AlgorithmType type, string identifier)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(identifier);
        if (AlgorithmRegistry.ByIdentifier.TryGetValue((type, identifier), out var registration))
        {
            return registration;
        }

        if (!AlgorithmRegistry.IsKnownCategory(type))
        {
            throw new ArgumentOutOfRangeException(nameof(type), type, "Unknown algorithm type.");
        }

        throw new NotSupportedException($"Algorithm with identifier '{identifier}' is not supported for type {type}.");
    }
}
