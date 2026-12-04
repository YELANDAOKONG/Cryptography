using Cryptography.Interfaces;

namespace Cryptography.Models;

/// <summary>
/// Describes a registered algorithm without creating an instance.
/// </summary>
public sealed class AlgorithmDescriptor
{
    internal AlgorithmDescriptor(AlgorithmType type, Enum value, string identifier, Type implementationType)
    {
        Type = type;
        Value = value;
        Identifier = identifier;
        ImplementationType = implementationType;
    }

    public AlgorithmType Type { get; }

    public Enum Value { get; }

    public string Identifier { get; }

    public Type ImplementationType { get; }

    /// <summary>
    /// Determines whether the registered implementation is assignable to the requested algorithm type.
    /// </summary>
    public bool Supports<TAlgorithm>() where TAlgorithm : IAlgorithm =>
        typeof(TAlgorithm).IsAssignableFrom(ImplementationType);
}
