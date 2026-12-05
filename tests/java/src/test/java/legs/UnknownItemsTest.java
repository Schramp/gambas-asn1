package legs;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import gen.choice_unknown.ExtHolderV1;
import gen.choice_unknown.ExtHolderV2;
import gen.choice_unknown.GroupHolderV1;
import gen.choice_unknown.GroupHolderV2;
import gen.choice_unknown.HolderV1;
import gen.choice_unknown.HolderV2;
import gen.choice_unknown.ListV1;
import gen.choice_unknown.ListV2;
import gen.choice_unknown.MandatoryV1;
import gen.choice_unknown.MandatoryV2;
import gen.choice_unknown.MsgV1;
import gen.choice_unknown.MsgV2;
import gen.choice_unknown.MsgV2D;
import gen.enum_unknown.ColorV1;
import gen.enum_unknown.ColorV2;
import gen.enum_unknown.FixedColor;
import gen.enum_unknown.FixedPalette;
import gen.enum_unknown.PaletteV1;
import io.github.schramp.gambasasn1.wire.ber.BerObject;
import io.github.schramp.gambasasn1.wire.io.DecodeException;
import io.github.schramp.gambasasn1.wire.io.EncodeException;
import io.github.schramp.gambasasn1.wire.jer.JerObject;
import io.github.schramp.gambasasn1.wire.per.PerObject;
import io.github.schramp.gambasasn1.wire.spec.Asn1Choice;
import io.github.schramp.gambasasn1.wire.spec.EnumUnknown;
import io.github.schramp.gambasasn1.wire.spec.RuntimeKey;
import io.github.schramp.gambasasn1.wire.types.Asn1Boolean;
import io.github.schramp.gambasasn1.wire.types.Asn1Integer;
import io.github.schramp.gambasasn1.wire.xer.XerObject;
import org.junit.jupiter.api.Test;

/**
 * Items of a newer schema version (X.680 §52.1; enum_unknown_test.asn1,
 * choice_unknown_test.asn1): a version-2 value decoded with the version-1
 * type is an unsupported extension, kept for inspection only: every encoder fails on it,
 * the codec it came from included, with the same message as the C++ and
 * Rust runtimes. A SEQUENCE member holding an unknown CHOICE alternative is
 * left out where it is OPTIONAL or an extension addition; elsewhere the
 * encode fails.
 */
class UnknownItemsTest {
    private static ColorV2 v2(ColorV2.Value item) {
        ColorV2 c = new ColorV2();
        c.set(item);
        return c;
    }

    @Test
    void perUnknownOrdinalIsKeptReadOnly() throws DecodeException {
        byte[] wire = PerObject.encode(v2(ColorV2.Value.yellow));
        ColorV1 v1 = new ColorV1();
        PerObject.decode(v1, wire);
        assertEquals(EnumUnknown.Kind.ORDINAL, v1.unknown().kind());
        assertEquals(2, v1.unknown().value());
        assertNull(v1.get());
        assertEquals("ENUMERATED ColorV1: extension item #2 of a newer schema version has no PER encoding",
                assertThrows(EncodeException.class, () -> PerObject.encode(v1)).getMessage());
        assertEquals("ENUMERATED ColorV1: extension item #2 of a newer schema version has no BER encoding",
                assertThrows(EncodeException.class, () -> BerObject.encode(v1)).getMessage());
        assertThrows(EncodeException.class, () -> XerObject.encode(v1));
        assertThrows(EncodeException.class, () -> JerObject.encode(v1));
        v1.set(ColorV1.Value.green);
        assertNull(v1.unknown());
        assertEquals(ColorV1.Value.green, v1.get());
    }

    @Test
    void berUnknownValueIsKeptReadOnly() throws DecodeException {
        byte[] wire = BerObject.encode(v2(ColorV2.Value.magenta));
        ColorV1 v1 = new ColorV1();
        BerObject.decode(v1, wire);
        assertEquals(EnumUnknown.Kind.VALUE, v1.unknown().kind());
        assertEquals(10, v1.unknown().value());
        assertEquals("ENUMERATED ColorV1: value 10 of a newer schema version has no BER encoding",
                assertThrows(EncodeException.class, () -> BerObject.encode(v1)).getMessage());
        assertEquals("ENUMERATED ColorV1: value 10 of a newer schema version has no JER encoding",
                assertThrows(EncodeException.class, () -> JerObject.encode(v1)).getMessage());
        assertThrows(EncodeException.class, () -> XerObject.encode(v1));
        assertEquals("ENUMERATED ColorV1: value 10 of a newer schema version has no PER encoding",
                assertThrows(EncodeException.class, () -> PerObject.encode(v1)).getMessage());
        assertThrows(DecodeException.class, () -> BerObject.decode(new FixedColor(), wire));
    }

    /** Equal unknown items are equal whatever item the object held before decoding. */
    @Test
    void unknownItemEqualityIgnoresTheEarlierItem() throws DecodeException {
        byte[] wire = BerObject.encode(v2(ColorV2.Value.magenta));
        ColorV1 fresh = new ColorV1();
        BerObject.decode(fresh, wire);
        ColorV1 reused = new ColorV1();
        reused.set(ColorV1.Value.green);
        BerObject.decode(reused, wire);
        assertEquals(fresh.unknown(), reused.unknown());
        assertEquals(fresh, reused);
        assertEquals(fresh.hashCode(), reused.hashCode());
        ColorV1 green = new ColorV1();
        green.set(ColorV1.Value.green);
        assertFalse(reused.equals(green));
    }

    @Test
    void xerAndJerUnknownIdentifierIsKept() throws DecodeException {
        PaletteV1 p = new PaletteV1();
        XerObject.decode(p, "<PaletteV1><red/><yellow/></PaletteV1>".getBytes(UTF_8));
        assertEquals(2, p.size());
        assertEquals(EnumUnknown.Kind.IDENTIFIER, p.items().get(1).unknown().kind());
        assertEquals("ENUMERATED ColorV1: an unknown identifier of a newer schema version has no XER encoding",
                assertThrows(EncodeException.class, () -> XerObject.encode(p)).getMessage());
        ColorV1 j = new ColorV1();
        JerObject.decode(j, "\"yellow\"".getBytes(UTF_8));
        assertEquals(EnumUnknown.Kind.IDENTIFIER, j.unknown().kind());
        assertThrows(DecodeException.class, () -> XerObject.decode(new FixedColor(), "<FixedColor><yellow/></FixedColor>".getBytes(UTF_8)));
        assertThrows(DecodeException.class, () -> JerObject.decode(new FixedColor(), "\"yellow\"".getBytes(UTF_8)));
    }

    private static MsgV2 v2d() {
        MsgV2D d = new MsgV2D();
        d.x(new Asn1Integer(300));
        d.y(new Asn1Boolean(true));
        MsgV2 m = new MsgV2();
        m.d(d);
        return m;
    }

    @Test
    void unknownContentIsCreatedByTheDecodersOnly() {
        assertEquals("RuntimeKey: content of a newer schema version is created by the decoders only",
                assertThrows(UnsupportedOperationException.class, RuntimeKey::get).getMessage());
        assertEquals("EnumUnknown.ofValue: content of a newer schema version is created by the decoders only",
                assertThrows(UnsupportedOperationException.class, () -> EnumUnknown.ofValue(null, 10)).getMessage());
        ColorV1 c = new ColorV1();
        assertThrows(UnsupportedOperationException.class, () -> EnumUnknown.setNumber(null, c, ColorV1.ENUM_SPEC, 10));
        assertNull(c.unknown());
        assertTrue(EnumUnknown.setNumber(null, c, ColorV1.ENUM_SPEC, 2));
        assertThrows(UnsupportedOperationException.class, () -> Asn1Choice.UnknownExtension.per(null, 1, new byte[0]));
    }

    @Test
    void aNonExtensibleTypeHoldsItemsOnly() {
        // So XER, which names items only (X.693 §9.3), always has a form for it.
        assertFalse(new FixedColor().enumSet(7));
        assertThrows(DecodeException.class,
                () -> BerObject.decode(new FixedPalette(), new byte[] {0x30, 0x06, 0x0A, 0x01, 0x00, 0x0A, 0x01, 0x07}));
    }

    @Test
    void berUnknownAlternativeIsKeptReadOnly() throws DecodeException {
        byte[] wire = BerObject.encode(v2d());
        MsgV1 m = new MsgV1();
        BerObject.decode(m, wire);
        assertEquals(Asn1Choice.UnknownExtension.Origin.BER, m.unknownExtension().origin());
        assertEquals("CHOICE MsgV1: extension alternative of a newer schema version, read from BER, has no BER encoding",
                assertThrows(EncodeException.class, () -> BerObject.encode(m)).getMessage());
        assertEquals("CHOICE MsgV1: extension alternative of a newer schema version, read from BER, has no PER encoding",
                assertThrows(EncodeException.class, () -> PerObject.encode(m)).getMessage());
    }

    @Test
    void perUnknownAlternativeIsKeptReadOnly() throws DecodeException {
        byte[] wire = PerObject.encode(v2d());
        MsgV1 m = new MsgV1();
        PerObject.decode(m, wire);
        assertEquals(Asn1Choice.UnknownExtension.Origin.PER, m.unknownExtension().origin());
        assertEquals(java.util.OptionalLong.of(1), m.unknownExtension().index());
        assertEquals("CHOICE MsgV1: extension alternative of a newer schema version, read from PER, has no PER encoding",
                assertThrows(EncodeException.class, () -> PerObject.encode(m)).getMessage());
        assertEquals("CHOICE MsgV1: extension alternative of a newer schema version, read from PER, has no BER encoding",
                assertThrows(EncodeException.class, () -> BerObject.encode(m)).getMessage());
    }

    @Test
    void optionalMemberIsLeftOut() throws DecodeException {
        HolderV2 h2 = new HolderV2();
        h2.m(v2d());
        h2.n(new Asn1Integer(7));
        HolderV1 b = new HolderV1();
        BerObject.decode(b, BerObject.encode(h2));
        assertNotNull(b.m().unknownExtension());
        HolderV2 back = new HolderV2();
        BerObject.decode(back, BerObject.encode(b));
        assertNull(back.m());
        assertEquals(7, back.n().get());
        HolderV1 p = new HolderV1();
        PerObject.decode(p, PerObject.encode(h2));
        HolderV2 pback = new HolderV2();
        PerObject.decode(pback, PerObject.encode(p));
        assertNull(pback.m());
        String x = new String(XerObject.encode(b), UTF_8);
        assertFalse(x.contains("<m>"));
        assertTrue(x.contains("<n>7</n>"));
        String j = new String(JerObject.encode(b), UTF_8);
        assertFalse(j.contains("\"m\""));
    }

    @Test
    void extensionAdditionIsLeftOut() throws DecodeException {
        ExtHolderV2 e2 = new ExtHolderV2();
        e2.n(new Asn1Integer(7));
        e2.m(v2d());
        ExtHolderV1 b = new ExtHolderV1();
        BerObject.decode(b, BerObject.encode(e2));
        assertNotNull(b.m().unknownExtension());
        ExtHolderV2 back = new ExtHolderV2();
        BerObject.decode(back, BerObject.encode(b));
        assertNull(back.m());
        ExtHolderV1 p = new ExtHolderV1();
        PerObject.decode(p, PerObject.encode(e2));
        assertNotNull(p.m().unknownExtension());
        ExtHolderV2 pback = new ExtHolderV2();
        PerObject.decode(pback, PerObject.encode(p));
        assertNull(pback.m());
        assertEquals(7, pback.n().get());
    }

    @Test
    void mandatoryGroupMemberFailsEveryEncoder() throws DecodeException {
        // X.680 §24.12: a present group carries its mandatory members; none
        // of the encoders writes a partial group or drops the group.
        for (boolean withK : new boolean[] {false, true}) {
            GroupHolderV2 g2 = new GroupHolderV2();
            g2.n(new Asn1Integer(7));
            g2.m(v2d());
            if (withK) g2.k(new Asn1Integer(5));
            for (boolean per : new boolean[] {false, true}) {
                GroupHolderV1 g1 = new GroupHolderV1();
                if (per) PerObject.decode(g1, PerObject.encode(g2));
                else BerObject.decode(g1, BerObject.encode(g2));
                assertNotNull(g1.m().unknownExtension());
                assertEquals(withK, g1.k() != null);
                String expected = "CHOICE MsgV1: extension alternative of a newer schema version, read from "
                        + (per ? "PER" : "BER") + ", has no BER encoding";
                assertEquals(expected, assertThrows(EncodeException.class, () -> BerObject.encode(g1)).getMessage());
                assertThrows(EncodeException.class, () -> PerObject.encode(g1));
                assertThrows(EncodeException.class, () -> XerObject.encode(g1));
                assertThrows(EncodeException.class, () -> JerObject.encode(g1));
            }
        }
    }

    @Test
    void mandatoryPositionsFail() throws DecodeException {
        MandatoryV2 md2 = new MandatoryV2();
        md2.m(v2d());
        md2.n(new Asn1Integer(7));
        MandatoryV1 md1 = new MandatoryV1();
        BerObject.decode(md1, BerObject.encode(md2));
        assertNotNull(md1.m().unknownExtension());
        assertThrows(EncodeException.class, () -> BerObject.encode(md1));
        assertThrows(EncodeException.class, () -> PerObject.encode(md1));
        ListV2 l2 = new ListV2();
        MsgV2 a = new MsgV2();
        a.a(new Asn1Integer(1));
        l2.add(a);
        l2.add(v2d());
        ListV1 l1 = new ListV1();
        BerObject.decode(l1, BerObject.encode(l2));
        assertEquals(2, l1.size());
        assertThrows(EncodeException.class, () -> BerObject.encode(l1));
    }
}
