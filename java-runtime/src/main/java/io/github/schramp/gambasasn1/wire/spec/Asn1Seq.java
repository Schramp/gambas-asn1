package io.github.schramp.gambasasn1.wire.spec;

/** A SEQUENCE or SET value, reached member by member through its table. */
public interface Asn1Seq {
    SequenceSpec spec();

    /** Member {@code index}, or {@link MemberRef#ABSENT} for a missing OPTIONAL member. */
    MemberRef getMember(int index);

    /** Makes member {@code index} present (allocating a default value when needed) and returns it. */
    MemberRef presentMember(int index);

    /** Sets member {@code index} to its DEFAULT, or to absent when it has none (X.680 §25.6). */
    void setDefault(int index);

    /** Whether member {@code index} equals its DEFAULT value, so DER leaves it out (X.690 §11.5). */
    boolean isDefaultEqual(int index);

    /** Constraint check of member {@code index}: 0 when valid, otherwise the signed distance to the bound. */
    long validate(int index);

    /**
     * Member {@code index} of {@code s} as every encoder sees it: also
     * {@link MemberRef#ABSENT} for an OPTIONAL, DEFAULT or extension-addition
     * member holding a CHOICE alternative of a newer schema version. Such an
     * alternative is an unsupported extension (X.680 §52.1), so encoders leave the member
     * out; where the CHOICE is mandatory its own encoder fails.
     *
     * @param s     the SEQUENCE/SET
     * @param index the member
     * @return the member, or ABSENT
     */
    static MemberRef encodedMember(Asn1Seq s, int index) {
        MemberRef m = s.getMember(index);
        SequenceSpec spec = s.spec();
        boolean omittable = spec.members().get(index).optional() || (spec.extAt() >= 0 && index >= spec.extAt());
        if (omittable && m instanceof MemberRef.Choice(Asn1Choice c) && c.unknownExtension() != null) {
            return MemberRef.ABSENT;
        }
        return m;
    }
}
