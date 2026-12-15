#nullable enable

namespace KmipKit.Verify;

/// <summary>The table of the report a check belongs to.</summary>
public enum Area
{
    Operation,
    Message,
    Connection,
    ObjectType,
    BaseObject,
    TransparentKey,
    KeyFormat,
    KeyGeneration,
    KeyPair,
    Encryption,
    Signature,
    Mac,
    Hash,
    Derivation,
    Wrapping,
    Attribute,
    Version,
    Agility,
}
