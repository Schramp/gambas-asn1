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
     * out; where the CHOICE is mandatory its own encoder fails. A mandatory
     * member of an extension addition group counts as mandatory: a present
     * group carries all of them (X.680 §24.12), so the encode fails rather
     * than writing a partial group.
     *
     * @param s     the SEQUENCE/SET
     * @param index the member
     * @return the member, or ABSENT
     */
    static MemberRef encodedMember(Asn1Seq s, int index) {
        MemberRef m = s.getMember(index);
        SequenceSpec spec = s.spec();
        boolean omittable = spec.members().get(index).optional() || (spec.extAt() >= 0 && index >= spec.extAt());
        if (omittable && m instanceof MemberRef.Choice(Asn1Choice c) && c.unknownExtension() != null
                && !mandatoryGroupMember(spec, index)) {
            return MemberRef.ABSENT;
        }
        return m;
    }

    /**
     * Whether member {@code index} is declared without OPTIONAL/DEFAULT
     * inside an extension addition group (X.680 §24.12). Walks the
     * {@code extUnits} table, which starts at {@code extAt}.
     *
     * @param spec  the SEQUENCE/SET table
     * @param index the member
     * @return true for a mandatory group member
     */
    private static boolean mandatoryGroupMember(SequenceSpec spec, int index) {
        if (spec.extUnits().isEmpty() || spec.extAt() < 0 || index >= spec.groupMemberOptional().size()
                || spec.groupMemberOptional().get(index)) {
            return false;
        }
        int begin = spec.extAt();
        for (ExtUnit u : spec.extUnits()) {
            if (index >= begin && index < u.end()) {
                return u.group();
            }
            begin = u.end();
        }
        return false;
    }
}
