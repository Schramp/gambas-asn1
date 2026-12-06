package io.github.schramp.gambasasn1.wire.spec;

/**
 * An ENUMERATED item of a newer schema version (X.680 §52.1), as far as its
 * codec carried it. Only an extensible ENUMERATED holds one.
 *
 * <p>An unsupported extension, kept for inspection only: only the
 * runtime's decoders create one (the factories refuse
 * any other caller), and no encoder writes it — every encode of it fails,
 * the codec it came from included. Passing such an item on needs an
 * application built from the newer schema.
 */
public final class EnumUnknown {

    /** Which part of an unknown item a codec carries. */
    public enum Kind {
        /** BER: the number on the wire (also a JER or XER bare number). */
        VALUE,
        /** PER: the extension ordinal past the known items (X.691 §14). */
        ORDINAL,
        /** XER/JER: an identifier the type does not define (X.693 §8.6.4); the name is not kept. */
        IDENTIFIER
    }

    private final Kind kind;
    private final long value;

    private EnumUnknown(Kind kind, long value) {
        this.kind = kind;
        this.value = value;
    }

    /** Which part of the item its codec carried. */
    public Kind kind() {
        return kind;
    }

    /** The number ({@link Kind#VALUE}), the extension ordinal ({@link Kind#ORDINAL}), or 0. */
    public long value() {
        return value;
    }

    /** A number that is no item, read from BER or a JER/XER bare number. Decoders only ({@link RuntimeKey}). */
    public static EnumUnknown ofValue(RuntimeKey key, long v) {
        RuntimeKey.require(key, "EnumUnknown.ofValue");
        return new EnumUnknown(Kind.VALUE, v);
    }

    /** An extension ordinal past the known items, read from PER. Decoders only ({@link RuntimeKey}). */
    public static EnumUnknown ofOrdinal(RuntimeKey key, long ordinal) {
        RuntimeKey.require(key, "EnumUnknown.ofOrdinal");
        return new EnumUnknown(Kind.ORDINAL, ordinal);
    }

    /** An identifier the type does not define, read from XER or JER. Decoders only ({@link RuntimeKey}). */
    public static EnumUnknown ofIdentifier(RuntimeKey key) {
        RuntimeKey.require(key, "EnumUnknown.ofIdentifier");
        return new EnumUnknown(Kind.IDENTIFIER, 0);
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof EnumUnknown u && u.kind == kind && u.value == value;
    }

    @Override
    public int hashCode() {
        return 31 * kind.hashCode() + Long.hashCode(value);
    }

    @Override
    public String toString() {
        return "EnumUnknown[" + kind + ", " + value + "]";
    }

    /**
     * The encode error for this item, which no encoder writes, e.g.
     * "ENUMERATED Color: extension item #3 of a newer schema version has no BER encoding".
     *
     * @param spec  the type's table, for its name
     * @param codec the encoding codec's name
     * @return the message
     */
    public String encodeError(EnumSpec spec, String codec) {
        String what = switch (kind) {
            case VALUE -> "value " + value;
            case ORDINAL -> "extension item #" + value;
            case IDENTIFIER -> "an unknown identifier";
        };
        return "ENUMERATED " + spec.name() + ": " + what + " of a newer schema version has no " + codec + " encoding";
    }

    /**
     * Stores a decoded number: an item as is, any other number of an
     * extensible type as an unknown {@link Kind#VALUE}, which only the
     * runtime's decoders may create (refused without the {@link RuntimeKey},
     * like the factories); a non-extensible type refuses it.
     *
     * @param key  the runtime's key, needed only to store an unknown item
     * @param slot the destination value
     * @param spec the type's table
     * @param v    the decoded number
     * @return false when the slot refused the number
     */
    public static boolean setNumber(RuntimeKey key, EnumSlot slot, EnumSpec spec, long v) {
        if (slot.enumSet(v)) return true;
        if (!spec.extensible()) return false;
        RuntimeKey.require(key, "EnumUnknown.setNumber");
        return slot.enumSetUnknown(new EnumUnknown(Kind.VALUE, v));
    }
}
