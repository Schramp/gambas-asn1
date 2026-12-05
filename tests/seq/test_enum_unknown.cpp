// ENUMERATED items of a newer schema version (X.680 §52.1).
// Schema: tests/asn1/enum_unknown_test.asn1
//   ColorV1 ::= ENUMERATED { red, green, ..., cyan }
//   ColorV2 ::= ENUMERATED { red, green, ..., cyan, magenta(10), yellow }
// A version-2 value decoded with the version-1 type is kept as an unknown
// item, an unsupported extension for inspection only: every encoder fails on it, the codec it came from
// included.
#include <cstdio>
#include <span>
#include <sstream>
#include <string>
#include <vector>
#include <asn1cpp/asn1cpp.hpp>
#include <asn1cpp/codec/PerCodec.hpp>
#include "ColorV1.hpp"
#include "ColorV2.hpp"
#include "FixedColor.hpp"
#include "PaletteV1.hpp"
#include "FixedPalette.hpp"

using namespace asn1;
static int failures = 0;

static void check(const char* name, bool cond) {
    if (cond) printf("  \033[32mPASS\033[0m  %s\n", name);
    else     { printf("  \033[31mFAIL\033[0m  %s\n", name); ++failures; }
}

static std::vector<uint8_t> ber_enc(const TypeDescriptor& def, const Asn1Object* v, bool* failed = nullptr) {
    std::vector<uint8_t> buf; BerWriter w{buf}; BerEncodeStream s{w};
    BerCodec::instance().encode(s, def, v);
    if (failed) *failed = s.encode_failed();
    return buf;
}
static bool ber_dec(const std::vector<uint8_t>& b, const TypeDescriptor& def, Asn1Object* out) {
    BerReader r{b}; BerDecodeStream s{r};
    return BerCodec::instance().decode(s, def, out).has_value();
}
static std::vector<uint8_t> per_enc(const TypeDescriptor& def, const Asn1Object* v, bool* failed = nullptr) {
    std::vector<uint8_t> buf; PerEncodeStream s{buf};
    PerCodec::instance().encode(s, def, v); s.flush();
    if (failed) *failed = s.encode_failed();
    return buf;
}
static bool per_dec(const std::vector<uint8_t>& b, const TypeDescriptor& def, Asn1Object* out) {
    PerDecodeStream s{std::span<const uint8_t>(b)};
    return PerCodec::instance().decode(s, def, out).has_value();
}
static std::string xer_enc(const TypeDescriptor& def, const Asn1Object* v, bool* failed) {
    std::ostringstream o; XerEncodeStream s{o};
    XerCodec::instance().encode(s, def, v);
    *failed = s.encode_failed();
    return o.str();
}
static bool xer_dec(const std::string& x, const TypeDescriptor& def, Asn1Object* out) {
    XerDecodeStream s{x};
    return XerCodec::instance().decode(s, def, out).has_value();
}
static std::string jer_enc(const TypeDescriptor& def, const Asn1Object* v, bool* failed) {
    std::ostringstream o; JerEncodeStream s{o};
    JerCodec::instance().encode(s, def, v);
    *failed = s.encode_failed();
    return o.str();
}
static bool jer_dec(const std::string& j, const TypeDescriptor& def, Asn1Object* out) {
    JerDecodeStream s{j};
    return JerCodec::instance().decode(s, def, out).has_value();
}

static void test_per() {
    printf("\n── PER: unknown extension ordinal ───────────────────────────────\n");
    ColorV2 v2{ColorV2::yellow};                       // extension ordinal 2
    auto wire = per_enc(ColorV2::asn_DEF, &v2);
    ColorV1 v1{};
    check("v1 decodes v2 yellow", per_dec(wire, ColorV1::asn_DEF, &v1));
    check("  ...as unknown ordinal 2", v1.unknown_kind() == EnumValue::Unknown::Ordinal && v1.value() == 2);
    check("  ...matches no item", !(v1 == ColorV1::red) && !(v1 == ColorV1::cyan));
    bool failed = false;
    per_enc(ColorV1::asn_DEF, &v1, &failed);
    check("  ...PER encode fails (unsupported extension)", failed);
    ber_enc(ColorV1::asn_DEF, &v1, &failed);
    check("  ...BER encode fails", failed);
    xer_enc(ColorV1::asn_DEF, &v1, &failed);
    check("  ...XER encode fails", failed);
    jer_enc(ColorV1::asn_DEF, &v1, &failed);
    check("  ...JER encode fails", failed);
    v1 = ColorV1::green;
    check("assigning an item clears unknown", !v1.is_unknown() && v1 == ColorV1::green);
}

static void test_ber() {
    printf("\n── BER: unknown value ───────────────────────────────────────────\n");
    ColorV2 v2{ColorV2::magenta};                      // value 10
    auto wire = ber_enc(ColorV2::asn_DEF, &v2);
    ColorV1 v1{};
    check("v1 decodes v2 magenta", ber_dec(wire, ColorV1::asn_DEF, &v1));
    check("  ...as unknown value 10", v1.unknown_kind() == EnumValue::Unknown::Value && v1.value() == 10);
    bool failed = false;
    ber_enc(ColorV1::asn_DEF, &v1, &failed);
    check("  ...BER encode fails (unsupported extension)", failed);
    per_enc(ColorV1::asn_DEF, &v1, &failed);
    check("  ...PER encode fails", failed);
    xer_enc(ColorV1::asn_DEF, &v1, &failed);
    check("  ...XER encode fails", failed);
    jer_enc(ColorV1::asn_DEF, &v1, &failed);
    check("  ...JER encode fails", failed);
    PaletteV1 p{};
    ColorV2 m{ColorV2::magenta};
    std::vector<uint8_t> pw{0x30, 0x06, 0x0A, 0x01, 0x00};
    auto mw = ber_enc(ColorV2::asn_DEF, &m);
    pw.insert(pw.end(), mw.begin(), mw.end());
    check("  v1 decodes a list holding it", ber_dec(pw, asn_DEF_PaletteV1, &p) && p.size() == 2 && p[1].is_unknown());
    xer_enc(asn_DEF_PaletteV1, &p, &failed);
    check("  ...XER list encode fails", failed);

    FixedColor f{};
    check("non-extensible keeps the number as today", ber_dec(wire, FixedColor::asn_DEF, &f) && !f.is_unknown());
    ber_enc(FixedColor::asn_DEF, &f, &failed);
    check("  ...BER writes it back (constraint violation, counted)", !failed);
    auto j = jer_enc(FixedColor::asn_DEF, &f, &failed);
    check("  ...JER writes the bare number", !failed && j == "10");
    xer_enc(FixedColor::asn_DEF, &f, &failed);
    check("  ...XER encode fails (no item to name)", failed);
    FixedPalette fp{};
    fp.push_back(FixedColor{FixedColor::red});
    fp.push_back(f);
    xer_enc(asn_DEF_FixedPalette, &fp, &failed);
    check("  ...XER list encode fails", failed);
}

static void test_text() {
    printf("\n── XER / JER: unknown identifier ────────────────────────────────\n");
    ColorV1 v1{};
    check("XER unknown identifier accepted", xer_dec("<ColorV1><yellow/></ColorV1>", ColorV1::asn_DEF, &v1)
                                             && v1.unknown_kind() == EnumValue::Unknown::Identifier);
    bool failed = false;
    xer_enc(ColorV1::asn_DEF, &v1, &failed);
    check("  ...XER re-encode fails (name not kept)", failed);
    ColorV1 j{};
    check("JER unknown identifier accepted", jer_dec("\"yellow\"", ColorV1::asn_DEF, &j)
                                             && j.unknown_kind() == EnumValue::Unknown::Identifier);
    FixedColor f{};
    check("non-extensible XER still rejects", !xer_dec("<FixedColor><yellow/></FixedColor>", FixedColor::asn_DEF, &f));
    check("non-extensible JER still rejects", !jer_dec("\"yellow\"", FixedColor::asn_DEF, &f));
    PaletteV1 p{};
    check("XER list with unknown item accepted",
          xer_dec("<PaletteV1><red/><yellow/></PaletteV1>", asn_DEF_PaletteV1, &p)
          && p.size() == 2 && p[1].is_unknown());
}

static void test_app_api() {
    printf("\n── Application API: no way to make or mistake an unknown item ───\n");
    ColorV2 v2{ColorV2::yellow};                       // extension ordinal 2
    ColorV1 v1{};
    per_dec(per_enc(ColorV2::asn_DEF, &v2), ColorV1::asn_DEF, &v1);
    check("PER unknown ordinal: present() is UnknownItem, not cyan",
          v1.present() == ColorV1::UnknownItem && v1.present() != ColorV1::cyan);
    check("  ...== UnknownItem", v1 == ColorV1::UnknownItem && !(v1 == ColorV1::cyan));
    ColorV1 x{};
    xer_dec("<ColorV1><yellow/></ColorV1>", ColorV1::asn_DEF, &x);
    check("XER unknown identifier: present() is UnknownItem, not red",
          x.present() == ColorV1::UnknownItem && x.present() != ColorV1::red);
    ColorV1 known{ColorV1::green};
    check("known item: present() and == unchanged",
          known.present() == ColorV1::green && known == ColorV1::green && !(known == ColorV1::UnknownItem));

    ColorV1 c{ColorV1::green};
    check("set(10) refuses a number that is no item", !c.set(10) && c == ColorV1::green && !c.is_unknown());
    check("set(2) takes item cyan", c.set(2) && c == ColorV1::cyan);
    FixedColor f{};
    check("non-extensible set(10) refuses too", !f.set(10));

    ColorV1 cast{static_cast<ColorV1::Enm>(10)};       // bypasses set(long)
    bool failed = false;
    ber_enc(ColorV1::asn_DEF, &cast, &failed);
    check("cast non-item: BER encode fails", failed);
    jer_enc(ColorV1::asn_DEF, &cast, &failed);
    check("  ...JER encode fails", failed);
    per_enc(ColorV1::asn_DEF, &cast, &failed);
    check("  ...PER encode fails", failed);
    xer_enc(ColorV1::asn_DEF, &cast, &failed);
    check("  ...XER encode fails", failed);
}

int main() {
    test_per();
    test_ber();
    test_text();
    test_app_api();
    printf("\n");
    if (failures) { printf("  %d test(s) FAILED\n", failures); return 1; }
    printf("  All tests passed.\n");
    return 0;
}
