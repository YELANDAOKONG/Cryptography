namespace Cryptography.Models;

public enum AlgorithmFilterMode
{
    /// <summary>
    /// Only algorithms explicitly added to the list are allowed (Whitelist).
    /// </summary>
    AllowList,
    
    /// <summary>
    /// All algorithms are allowed except those explicitly added to the list (Blacklist).
    /// </summary>
    BlockList,
}