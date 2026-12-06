package io.github.schramp.gambasasn1.wire.spec;

import io.github.schramp.gambasasn1.wire.ber.Tag;

/** A CHOICE value: one selected alternative, or an unknown extension kept as raw bytes. */
public interface Asn1Choice {

    /**
     * An alternative of a newer schema version (X.680 §52.1), kept as its
     * codec carried it for inspection. BER carries the TLV: {@link #tag()}
     * and {@link #bytes()}, its contents octets. PER carries the extension
     * index past the known alternatives (X.691 §23.8) and the open-type
     * octets. Each codec carries only one of tag and index, so {@link #tag()}
     * is present for a BER alternative only and {@link #index()} for a PER
     * one only: no placeholder can be read as a real tag or index.
     *
     * <p>An unsupported extension, kept for inspection only: only the
     * runtime's decoders create one (the factories require the
     * {@link RuntimeKey}), and no encoder writes it. A SEQUENCE/SET
     * member holding it is left out where the member is OPTIONAL, DEFAULT or
     * an extension addition; anywhere else the encode fails.
     */
    final class UnknownExtension {

        /** Codec an unknown alternative was read from. */
        public enum Origin { BER, PER }

        private final Origin origin;
        private final Tag tag;      // BER only, else null
        private final long index;   // PER only, else unused
        private final byte[] bytes;

        private UnknownExtension(Origin origin, Tag tag, long index, byte[] bytes) {
            this.origin = origin;
            this.tag = tag;
            this.index = index;
            this.bytes = bytes;
        }

        /**
         * A BER alternative: its TLV's tag and contents octets. Decoders only;
         * takes ownership of {@code bytes}, which the decoder allocated for it.
         */
        public static UnknownExtension ber(RuntimeKey key, Tag tag, byte[] bytes) {
            RuntimeKey.require(key, "UnknownExtension.ber");
            return new UnknownExtension(Origin.BER, java.util.Objects.requireNonNull(tag), 0, bytes);
        }

        /**
         * A PER alternative: its extension index and open-type octets.
         * Decoders only; takes ownership of {@code bytes}, which the decoder
         * allocated for it.
         */
        public static UnknownExtension per(RuntimeKey key, long index, byte[] bytes) {
            RuntimeKey.require(key, "UnknownExtension.per");
            return new UnknownExtension(Origin.PER, null, index, bytes);
        }

        /** Codec it was read from. */
        public Origin origin() {
            return origin;
        }

        /** BER: the TLV's tag (X.690 §8.1.2); empty for a PER alternative. */
        public java.util.Optional<Tag> tag() {
            return java.util.Optional.ofNullable(tag);
        }

        /** PER: extension index past the known alternatives (X.691 §23); empty for a BER alternative. */
        public java.util.OptionalLong index() {
            return origin == Origin.PER ? java.util.OptionalLong.of(index) : java.util.OptionalLong.empty();
        }

        /** BER contents octets / PER open-type octets (a copy). */
        public byte[] bytes() {
            return bytes.clone();
        }

        @Override
        public boolean equals(Object o) {
            return o instanceof UnknownExtension u && u.origin == origin && java.util.Objects.equals(u.tag, tag) && u.index == index
                    && java.util.Arrays.equals(u.bytes, bytes);
        }

        @Override
        public int hashCode() {
            return java.util.Objects.hash(origin, tag, index) * 31 + java.util.Arrays.hashCode(bytes);
        }
    }

    /**
     * The encode error for a CHOICE with no known alternative to write:
     * nothing selected, or an alternative of a newer schema version, which is
     * an unsupported extension.
     *
     * @param ch    the CHOICE
     * @param codec the encoding codec's name
     * @return the message
     */
    static String noAlternativeError(Asn1Choice ch, String codec) {
        UnknownExtension ext = ch.unknownExtension();
        if (ext == null) {
            return "CHOICE " + ch.spec().name() + ": no alternative selected";
        }
        return "CHOICE " + ch.spec().name() + ": extension alternative of a newer schema version, read from "
                + ext.origin() + ", has no " + codec + " encoding";
    }

    ChoiceSpec spec();

    /** Index of the selected alternative, or -1 when none is selected. */
    int activeIndex();

    /** The selected alternative's value. */
    MemberRef getActive();

    /** Selects alternative {@code index} with a default value and returns it. */
    MemberRef select(int index);

    /**
     * Keeps an unknown extension alternative as raw bytes. Called by the
     * decoders; an {@link UnknownExtension} cannot be created elsewhere.
     */
    void setUnknownExtension(UnknownExtension ext);

    /** The unknown extension alternative this value holds, or null. */
    UnknownExtension unknownExtension();
}
