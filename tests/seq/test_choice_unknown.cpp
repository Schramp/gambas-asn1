// CHOICE alternatives of a newer schema version (X.680 §52.1).
// Schema: tests/asn1/choice_unknown_test.asn1
//   MsgV1 ::= CHOICE { a INTEGER, b BOOLEAN, ... }
//   MsgV2 ::= CHOICE { a INTEGER, b BOOLEAN, ..., c IA5String, d SEQUENCE {...} }
// A version-2 alternative decoded with the version-1 type is an
// unsupported extension, kept for inspection only: no encoder writes it. In an OPTIONAL member or
// an extension addition the encoder leaves the member out; anywhere else
// (mandatory member, SEQUENCE OF element, top level) the encode fails.
#include <cstdio>
#include <span>
#include <sstream>
#include <string>
#include <vector>
#include <asn1cpp/asn1cpp.hpp>
#include <asn1cpp/codec/PerCodec.hpp>
#include "MsgV1.hpp"
#include "MsgV2.hpp"
#include "HolderV1.hpp"
#include "HolderV2.hpp"
#include "MandatoryV1.hpp"
#include "MandatoryV2.hpp"
#include "ListV1.hpp"
#include "ListV2.hpp"
#include "ExtHolderV1.hpp"
#include "ExtHolderV2.hpp"
#include "GroupHolderV1.hpp"
#include "GroupHolderV2.hpp"
#include "MixedHolderV1.hpp"
#include "MixedHolderV2.hpp"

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
static std::string jer_enc(const TypeDescriptor& def, const Asn1Object* v, bool* failed) {
    std::ostringstream o; JerEncodeStream s{o};
    JerCodec::instance().encode(s, def, v);
    *failed = s.encode_failed();
    return o.str();
}
static bool xer_fails(const TypeDescriptor& def, const Asn1Object* v) {
    bool failed = false; xer_enc(def, v, &failed); return failed;
}

static MsgV2 v2_d() {
    MsgV2 m;
    m.set_present(MsgV2::PR::d);
    m.d().x = Integer{300};
    m.d().y = Boolean{true};
    return m;
}

static void test_ber() {
    printf("\n── BER: unknown extension alternative ───────────────────────────\n");
    MsgV2 m2 = v2_d();
    auto wire = ber_enc(MsgV2::asn_DEF, &m2);
    MsgV1 m1;
    check("v1 decodes v2 alternative d", ber_dec(wire, MsgV1::asn_DEF, &m1));
    check("  ...nothing selected, extension kept",
          m1._present == 0 && m1.unknown_extension()
          && m1.unknown_extension()->origin() == ChoiceUnknownExtension::Origin::Ber);
    check("  ...BER origin: tag set, no index",
          m1.unknown_extension()->tag() && !m1.unknown_extension()->index());
    bool failed = false;
    ber_enc(MsgV1::asn_DEF, &m1, &failed);
    check("  ...BER encode fails (unsupported extension)", failed);
    per_enc(MsgV1::asn_DEF, &m1, &failed);
    check("  ...PER encode fails", failed);
    check("  ...XER encode fails", xer_fails(MsgV1::asn_DEF, &m1));
    MsgV1 copy = m1;
    check("  ...copy keeps it", copy.unknown_extension()
                                && copy.unknown_extension()->bytes().size() == m1.unknown_extension()->bytes().size());
    MsgV1 moved = std::move(copy);
    check("  ...move keeps it", moved.unknown_extension() && !copy.unknown_extension());
    m1.set_present(MsgV1::PR::a);
    check("selecting an alternative drops it", !m1.unknown_extension() && m1._present == 1);
}

static void test_per() {
    printf("\n── PER: unknown extension alternative ───────────────────────────\n");
    MsgV2 m2 = v2_d();
    auto wire = per_enc(MsgV2::asn_DEF, &m2);
    MsgV1 m1;
    check("v1 decodes v2 alternative d", per_dec(wire, MsgV1::asn_DEF, &m1));
    check("  ...kept as extension index 1",
          m1.unknown_extension() && m1.unknown_extension()->origin() == ChoiceUnknownExtension::Origin::Per
          && m1.unknown_extension()->index() == 1);
    check("  ...PER origin: no tag", !m1.unknown_extension()->tag());
    auto d_wire = per_enc(MsgV2D::asn_DEF, &m2.d());
    auto kept = m1.unknown_extension()->bytes();
    check("  ...kept octets are alternative d's open-type contents",
          std::vector<uint8_t>(kept.begin(), kept.end()) == d_wire);
    bool failed = false;
    per_enc(MsgV1::asn_DEF, &m1, &failed);
    check("  ...PER encode fails (unsupported extension)", failed);
    ber_enc(MsgV1::asn_DEF, &m1, &failed);
    check("  ...BER encode fails", failed);
    MsgV1 known;
    known.set_present(MsgV1::PR::b);
    known.b() = Boolean{true};
    auto kw = per_enc(MsgV1::asn_DEF, &known);
    check("known alternative after unknown decodes", per_dec(kw, MsgV1::asn_DEF, &m1)
                                                  && m1._present == 2 && !m1.unknown_extension());
    std::vector<uint8_t> cut(wire.begin(), wire.end() - 1);
    check("truncated unknown alternative fails to decode", !per_dec(cut, MsgV1::asn_DEF, &m1));
    check("  ...previous alternative left as it was",
          m1._present == 2 && !m1.unknown_extension() && m1.b() == Boolean{true});
}

static void test_positions() {
    printf("\n── Where an unknown alternative may be left out ─────────────────\n");
    bool failed = false;

    HolderV2 h2;
    h2.m = std::make_unique<MsgV2>(v2_d());
    h2.n = Integer{7};
    for (bool per : {false, true}) {
        const char* c = per ? "PER" : "BER";
        auto wire = per ? per_enc(HolderV2::asn_DEF, &h2) : ber_enc(HolderV2::asn_DEF, &h2);
        HolderV1 h1;
        bool ok = per ? per_dec(wire, HolderV1::asn_DEF, &h1) : ber_dec(wire, HolderV1::asn_DEF, &h1);
        printf("  [%s]\n", c);
        check("  OPTIONAL member: v1 decodes, m holds the unknown alternative",
              ok && h1.m && h1.m->unknown_extension());
        auto out = per ? per_enc(HolderV1::asn_DEF, &h1, &failed) : ber_enc(HolderV1::asn_DEF, &h1, &failed);
        HolderV2 back;
        bool ok2 = per ? per_dec(out, HolderV2::asn_DEF, &back) : ber_dec(out, HolderV2::asn_DEF, &back);
        check("  ...encode succeeds with m left out", !failed && ok2 && !back.m && back.n.value() == 7);
    }
    {
        HolderV1 h1;
        ber_dec(ber_enc(HolderV2::asn_DEF, &h2), HolderV1::asn_DEF, &h1);
        auto x = xer_enc(HolderV1::asn_DEF, &h1, &failed);
        check("  XER leaves m out", !failed && x.find("<m>") == std::string::npos && x.find("<n>7</n>") != std::string::npos);
        auto j = jer_enc(HolderV1::asn_DEF, &h1, &failed);
        check("  JER leaves m out", !failed && j.find("\"m\"") == std::string::npos && j.find("\"n\":7") != std::string::npos);
    }

    MandatoryV2 md2;
    md2.m = v2_d();
    md2.n = Integer{7};
    MandatoryV1 md1;
    check("mandatory member: v1 decodes", ber_dec(ber_enc(MandatoryV2::asn_DEF, &md2), MandatoryV1::asn_DEF, &md1)
                                          && md1.m.unknown_extension());
    ber_enc(MandatoryV1::asn_DEF, &md1, &failed);
    check("  ...BER encode fails", failed);
    per_enc(MandatoryV1::asn_DEF, &md1, &failed);
    check("  ...PER encode fails", failed);

    ListV2 l2;
    { MsgV2 a; a.set_present(MsgV2::PR::a); a.a() = Integer{1}; l2.push_back(std::move(a)); }
    l2.push_back(v2_d());
    ListV1 l1;
    check("SEQUENCE OF element: v1 decodes", ber_dec(ber_enc(asn_DEF_ListV2, &l2), asn_DEF_ListV1, &l1)
                                             && l1.size() == 2 && l1[1].unknown_extension());
    ber_enc(asn_DEF_ListV1, &l1, &failed);
    check("  ...BER encode fails", failed);

    ExtHolderV2 e2;
    e2.n = Integer{7};
    e2.m = std::make_unique<MsgV2>(v2_d());
    for (bool per : {false, true}) {
        const char* c = per ? "PER" : "BER";
        auto wire = per ? per_enc(ExtHolderV2::asn_DEF, &e2) : ber_enc(ExtHolderV2::asn_DEF, &e2);
        ExtHolderV1 e1;
        bool ok = per ? per_dec(wire, ExtHolderV1::asn_DEF, &e1) : ber_dec(wire, ExtHolderV1::asn_DEF, &e1);
        printf("  [%s]\n", c);
        check("  extension addition: v1 decodes, m holds the unknown alternative",
              ok && e1.m && e1.m->unknown_extension());
        auto out = per ? per_enc(ExtHolderV1::asn_DEF, &e1, &failed) : ber_enc(ExtHolderV1::asn_DEF, &e1, &failed);
        ExtHolderV2 back;
        bool ok2 = per ? per_dec(out, ExtHolderV2::asn_DEF, &back) : ber_dec(out, ExtHolderV2::asn_DEF, &back);
        check("  ...encode succeeds with m left out", !failed && ok2 && !back.m && back.n.value() == 7);
    }

    // X.680 §24.12: a present group carries its mandatory members, and the
    // unknown alternative has no encoding, so every encoder fails; none
    // writes a partial group or drops the group.
    for (bool with_k : {false, true}) {
        GroupHolderV2 g2;
        g2.n = Integer{7};
        g2.m = std::make_unique<MsgV2>(v2_d());
        if (with_k) g2.k = std::make_unique<Integer>(5);
        for (bool per : {false, true}) {
            auto wire = per ? per_enc(GroupHolderV2::asn_DEF, &g2) : ber_enc(GroupHolderV2::asn_DEF, &g2);
            GroupHolderV1 g1;
            bool ok = per ? per_dec(wire, GroupHolderV1::asn_DEF, &g1) : ber_dec(wire, GroupHolderV1::asn_DEF, &g1);
            printf("  [%s, k %s]\n", per ? "PER" : "BER", with_k ? "present" : "absent");
            check("  group: v1 decodes, m holds the unknown alternative",
                  ok && g1.m && g1.m->unknown_extension() && (with_k == bool(g1.k)));
            bool f_ber = false, f_per = false, f_xer = false, f_jer = false;
            ber_enc(GroupHolderV1::asn_DEF, &g1, &f_ber);
            per_enc(GroupHolderV1::asn_DEF, &g1, &f_per);
            xer_enc(GroupHolderV1::asn_DEF, &g1, &f_xer);
            jer_enc(GroupHolderV1::asn_DEF, &g1, &f_jer);
            check("  ...BER, PER, XER and JER encode all fail", f_ber && f_per && f_xer && f_jer);
        }
    }
    // A single extension addition after a group can be left out on its own
    // (X.691 §19.9: its own presence bit), also when the group is present.
    for (bool per : {false, true}) {
        MixedHolderV2 x2;
        x2.n = Integer{7};
        x2.k = std::make_unique<Integer>(3);
        x2.m = std::make_unique<MsgV2>(v2_d());
        auto wire = per ? per_enc(MixedHolderV2::asn_DEF, &x2) : ber_enc(MixedHolderV2::asn_DEF, &x2);
        MixedHolderV1 x1;
        bool ok = per ? per_dec(wire, MixedHolderV1::asn_DEF, &x1) : ber_dec(wire, MixedHolderV1::asn_DEF, &x1);
        printf("  [%s, single addition after a group]\n", per ? "PER" : "BER");
        check("  v1 decodes, m holds the unknown alternative", ok && x1.m && x1.m->unknown_extension() && x1.k);
        auto out = per ? per_enc(MixedHolderV1::asn_DEF, &x1, &failed) : ber_enc(MixedHolderV1::asn_DEF, &x1, &failed);
        MixedHolderV2 back;
        bool ok2 = per ? per_dec(out, MixedHolderV2::asn_DEF, &back) : ber_dec(out, MixedHolderV2::asn_DEF, &back);
        check("  ...encode succeeds with m left out, group kept",
              !failed && ok2 && !back.m && back.k && back.k->value() == 3);
    }
    GroupHolderV1 none;
    none.n = Integer{7};
    ber_enc(GroupHolderV1::asn_DEF, &none, &failed);
    check("  group absent: BER encode succeeds", !failed);
}

int main() {
    test_ber();
    test_per();
    test_positions();
    printf("\n");
    if (failures) { printf("  %d test(s) FAILED\n", failures); return 1; }
    printf("  All tests passed.\n");
    return 0;
}
