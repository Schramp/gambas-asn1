package legs;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import gen.choice_ber.Ext;
import gen.choice_ber.ExtRoot;
import io.github.schramp.gambasasn1.wire.ber.BerObject;
import io.github.schramp.gambasasn1.wire.io.DecodeException;
import io.github.schramp.gambasasn1.wire.io.EncodeException;
import io.github.schramp.gambasasn1.wire.per.PerObject;
import io.github.schramp.gambasasn1.wire.spec.Asn1Choice;
import java.util.HexFormat;
import java.util.Set;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * Unaligned PER leg of CHOICE (X.691 §23): the root index in the fewest
 * bits, extension alternatives as open types, alternatives in the canonical
 * order of their tags, against asn1c's UPER; also the SEQUENCE and SET
 * vectors that hold a CHOICE.
 */
class ChoicePerTest {
    static Stream<Vectors.Vector> choice() {
        return PerLeg.withUper(ChoiceBerTest.vectors(), ChoiceBerTest.TYPES.keySet());
    }

    static Stream<Vectors.Vector> refs() {
        return PerLeg.withUper(SequenceBerTest.vectors(), Set.of("Refs"));
    }

    static Stream<Vectors.Vector> mixed() {
        return PerLeg.withUper(SetBerTest.vectors(), Set.of("Mixed"));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("choice")
    void choiceSchema(Vectors.Vector vec) throws DecodeException {
        PerLeg.check(vec, ChoiceBerTest.TYPES);
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("refs")
    void sequenceHoldingChoice(Vectors.Vector vec) throws DecodeException {
        PerLeg.check(vec, SequenceBerTest.TYPES);
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("mixed")
    void setHoldingChoice(Vectors.Vector vec) throws DecodeException {
        PerLeg.check(vec, SetBerTest.TYPES);
    }

    /**
     * X.691 §23.8: an earlier version keeps an extension alternative it does
     * not know (asn1c's Ext {@code b TRUE}) as its extension index and
     * open-type contents, for inspection only: no encoder writes it (X.680 §52.1).
     */
    @Test
    void earlierVersionKeepsUnknownAlternative() throws DecodeException {
        ExtRoot v = new ExtRoot();
        PerObject.decode(v, HexFormat.of().parseHex("800180"));
        assertEquals(-1, v.activeIndex());
        assertEquals(Asn1Choice.UnknownExtension.Origin.PER, v.unknownExtension().origin());
        assertEquals(java.util.OptionalLong.of(0), v.unknownExtension().index());
        assertTrue(v.unknownExtension().tag().isEmpty());
        assertArrayEquals(new byte[] {(byte) 0x80}, v.unknownExtension().bytes());
        assertThrows(EncodeException.class, () -> PerObject.encode(v));
        assertThrows(EncodeException.class, () -> BerObject.encode(v));
    }

    @Test
    void rootIndexBeyondTheRootFails() {
        // Plain has 3 alternatives in 2 bits; index 3 is none of them.
        assertThrows(DecodeException.class, () -> PerObject.decode(new gen.choice_ber.Plain(), new byte[] {(byte) 0xC0}));
    }

    /**
     * X.691 §11.2: a known extension alternative's open type holds one
     * complete encoding; octets after it (asn1c's Ext {@code b TRUE}, the
     * open type 2 octets longer) are an error unless relaxed.
     */
    @Test
    void trailingOctetsInAKnownAlternativesOpenTypeFail() throws DecodeException {
        byte[] longer = HexFormat.of().parseHex("800380FFFF");
        DecodeException e = assertThrows(DecodeException.class, () -> PerObject.decode(new Ext(), longer));
        assertEquals(true, e.getMessage().contains("PER: trailing data in an open type"), e.getMessage());
        Ext got = new Ext();
        PerObject.decode(got, longer, DecodeRelaxedTest.RELAXED);
        Ext want = new Ext();
        PerObject.decode(want, HexFormat.of().parseHex("800180"));
        assertEquals(want, got);
    }
}
