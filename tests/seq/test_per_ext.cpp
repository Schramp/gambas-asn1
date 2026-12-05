// PER extension member test (issue #13).
//
// Exercises SEQUENCE and CHOICE extension members in UPER:
//   - Root-only encode/decode (ext flag = 0)
//   - Encode/decode with one extension member present
//   - Encode/decode with all extension members present
//   - CHOICE root alternative vs. extension alternative
//   - Skip: decode a stream containing more extension members than known
//   - Deep skip: extension member is itself a SEQUENCE (2 levels); old receiver
//     must skip the entire open-type payload and keep root members intact.
//
// Cross-validated against asn1c (converter-SeqWithExt -iuper) during development;
// encoding bytes were confirmed identical.
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <span>
#include <vector>
#include <asn1cpp/asn1cpp.hpp>
#include <asn1cpp/codec/PerCodec.hpp>
#include "SeqWithExt.hpp"
#include "ChoiceWithExt.hpp"
#include "InnerSeq.hpp"
#include "SeqDeepExt.hpp"
#include "SeqDeepExtRootOnly.hpp"
#include "BigExtEnum.hpp"

using namespace asn1;

static int failures = 0;

static void check(const char* label, bool cond) {
    if (cond) printf("  \033[32mPASS\033[0m  %s\n", label);
    else      { printf("  \033[31mFAIL\033[0m  %s\n", label); ++failures; }
}

static std::vector<uint8_t> per_enc(const TypeDescriptor& def, const Asn1Object* obj) {
    std::vector<uint8_t> buf;
    PerEncodeStream s{buf};
    IEncodeStream& es = s;
    PerCodec::instance().encode(es, def, obj);
    s.flush();
    return buf;
}

static bool per_dec(std::span<const uint8_t> buf, const TypeDescriptor& def, Asn1Object* obj) {
    PerDecodeStream s{buf};
    IDecodeStream& ds = s;
    return PerCodec::instance().decode(ds, def, obj).has_value();
}


// ── SEQUENCE extension tests ──────────────────────────────────────────────────

static void test_seq_root_only() {
    SeqWithExt r{};
    r.id = Integer{42};
    r.flag = Boolean{true};

    auto enc = per_enc(SeqWithExt::asn_DEF, &r);
    check("seq root-only: encode non-empty", !enc.empty());

    SeqWithExt r2{};
    check("seq root-only: decode ok", per_dec(enc, SeqWithExt::asn_DEF, &r2));
    check("seq root-only: id==42", (int64_t)r2.id == 42);
    check("seq root-only: flag==true", r2.flag.value());
    check("seq root-only: note absent", r2.note == nullptr);
    check("seq root-only: extra absent", r2.extra == nullptr);
}

static void test_seq_one_ext() {
    SeqWithExt r{};
    r.id = Integer{7};
    r.flag = Boolean{false};
    r.note = std::make_unique<VisibleString>("hello");
    // extra not set

    auto enc = per_enc(SeqWithExt::asn_DEF, &r);
    check("seq one-ext: encode non-empty", !enc.empty());

    SeqWithExt r2{};
    bool ok = per_dec(enc, SeqWithExt::asn_DEF, &r2);
    check("seq one-ext: decode ok", ok);
    if (ok) {
        check("seq one-ext: id==7", (int64_t)r2.id == 7);
        check("seq one-ext: flag==false", !r2.flag.value());
        check("seq one-ext: note present", r2.note != nullptr);
        if (r2.note)
            check("seq one-ext: note==\"hello\"", r2.note->str() == "hello");
        check("seq one-ext: extra absent", r2.extra == nullptr);
    }
}

static void test_seq_both_ext() {
    SeqWithExt r{};
    r.id = Integer{99};
    r.flag = Boolean{true};
    r.note = std::make_unique<VisibleString>("world");
    r.extra = std::make_unique<Integer>(200);

    auto enc = per_enc(SeqWithExt::asn_DEF, &r);
    check("seq both-ext: encode non-empty", !enc.empty());

    SeqWithExt r2{};
    bool ok = per_dec(enc, SeqWithExt::asn_DEF, &r2);
    check("seq both-ext: decode ok", ok);
    if (ok) {
        check("seq both-ext: id==99",     (int64_t)r2.id == 99);
        check("seq both-ext: flag==true", r2.flag.value());
        check("seq both-ext: note present", r2.note != nullptr);
        if (r2.note)
            check("seq both-ext: note==\"world\"", r2.note->str() == "world");
        check("seq both-ext: extra present", r2.extra != nullptr);
        if (r2.extra)
            check("seq both-ext: extra==200", (int64_t)*r2.extra == 200);
    }
}

// ── CHOICE extension tests ────────────────────────────────────────────────────

static void test_choice_root() {
    ChoiceWithExt c{};
    c.set_present(ChoiceWithExt::PR::num);
    c.num() = Integer{77};

    auto enc = per_enc(ChoiceWithExt::asn_DEF, &c);
    check("choice root: encode non-empty", !enc.empty());

    ChoiceWithExt c2{};
    bool ok = per_dec(enc, ChoiceWithExt::asn_DEF, &c2);
    check("choice root: decode ok", ok);
    if (ok) {
        check("choice root: num selected", c2.present() == ChoiceWithExt::PR::num);
        if (c2.present() == ChoiceWithExt::PR::num)
            check("choice root: num==77", (int64_t)c2.num() == 77);
    }
}

static void test_choice_ext_alt() {
    ChoiceWithExt c{};
    c.set_present(ChoiceWithExt::PR::str);
    c.str() = VisibleString{"ext"};

    auto enc = per_enc(ChoiceWithExt::asn_DEF, &c);
    check("choice ext-alt: encode non-empty", !enc.empty());

    ChoiceWithExt c2{};
    bool ok = per_dec(enc, ChoiceWithExt::asn_DEF, &c2);
    check("choice ext-alt: decode ok", ok);
    if (ok) {
        check("choice ext-alt: str selected", c2.present() == ChoiceWithExt::PR::str);
        if (c2.present() == ChoiceWithExt::PR::str)
            check("choice ext-alt: str==\"ext\"", c2.str().str() == "ext");
    }
}

// ── Deep extension skip (forward compatibility) ───────────────────────────────
//
// Sender: SeqDeepExt — knows about extension member "detail" (an InnerSeq).
// Receiver: SeqDeepExtRootOnly — same root (id, name) + extension marker, but
//   zero known extension members.  The open-type payload for "detail" contains
//   a full PER-encoded InnerSeq (3 members), so the skip covers real nested data.
//
// After decoding: root fields id and name must be intact; no decode error.

static void test_deep_ext_skip() {
    // Sender encodes with a populated nested extension.
    SeqDeepExt sender{};
    sender.id = Integer{42};
    sender.name = VisibleString{"hello"};
    sender.detail = std::make_unique<InnerSeq>();
    sender.detail->a = Integer{10};
    sender.detail->b = Boolean{true};
    sender.detail->c = Integer{200};

    auto enc = per_enc(SeqDeepExt::asn_DEF, &sender);
    check("deep-skip: encode non-empty", !enc.empty());

    // Old receiver: same root layout, no knowledge of the extension.
    SeqDeepExtRootOnly receiver{};
    PerDecodeStream s{enc};
    IDecodeStream& ds = s;
    bool ok = PerCodec::instance().decode(ds, SeqDeepExtRootOnly::asn_DEF, &receiver).has_value();
    check("deep-skip: decode ok",             ok);
    check("deep-skip: skipped_extensions==1", s.skipped_extensions() == 1);
    if (ok) {
        check("deep-skip: id==42",      (int64_t)receiver.id == 42);
        check("deep-skip: name==hello", receiver.name.str() == "hello");
    }
}

// ── Round-trip consistency ────────────────────────────────────────────────────

static void test_roundtrip_idempotent() {
    // Encode twice from the same object, bytes must be identical.
    SeqWithExt r{};
    r.id = Integer{13};
    r.flag = Boolean{false};
    r.note = std::make_unique<VisibleString>("abc");

    auto enc1 = per_enc(SeqWithExt::asn_DEF, &r);
    auto enc2 = per_enc(SeqWithExt::asn_DEF, &r);
    check("idempotent: two encodes equal", enc1 == enc2);
}

// ── main ─────────────────────────────────────────────────────────────────────

// ── Extension bitmap wider than 64 additions ─────────────────────────────────

/// @brief A sender with 200 extension additions, of which only the 71st is
///        present, decodes on a receiver that knows two: the presence bitmap
///        is as wide as the count on the wire and the one unknown addition is
///        skipped by its length.
/// @see X.691 §19.7, §19.9.
static void test_wide_ext_bitmap() {
    // ext bit 1, id 42, flag TRUE, normally small length 200 (bit 1 + 80C8),
    // 200 presence bits with bit 70 set, open type: length 1, octet 00.
    const std::vector<uint8_t> wire = {
        0x95, 0x70, 0x19, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x00};
    SeqWithExt r{};
    PerDecodeStream s{wire};
    IDecodeStream& ds = s;
    bool ok = PerCodec::instance().decode(ds, SeqWithExt::asn_DEF, &r).has_value();
    check("wide ext bitmap: decode ok", ok);
    check("wide ext bitmap: one addition skipped", s.skipped_extensions() == 1);
    check("wide ext bitmap: id==42", (int64_t)r.id == 42);
    check("wide ext bitmap: known additions absent", r.note == nullptr && r.extra == nullptr);
}

// ── ENUMERATED extension ordinals ─────────────────────────────────────────────

/// @brief Extension items of an extensible ENUMERATED encode their ordinal as
///        a normally small non-negative whole number: 6 bits up to 63, then
///        the octet count as a length and the octets.
/// @see X.691 §14.3, §11.6. Expected bytes are asn1c's UPER for the same values.
static void test_enum_ext_ordinals() {
    struct Case { BigExtEnum::Enm v; std::vector<uint8_t> uper; const char* label; };
    const Case cases[] = {
        {BigExtEnum::e0,  {0x80}, "enum ext ordinal 0 = asn1c 80"},
        {BigExtEnum::e63, {0xBF}, "enum ext ordinal 63 = asn1c BF"},
        {BigExtEnum::e64, {0xC0, 0x50, 0x00}, "enum ext ordinal 64 = asn1c C05000"},
    };
    for (const auto& c : cases) {
        BigExtEnum e{c.v};
        auto enc = per_enc(BigExtEnum::asn_DEF, &e);
        check(c.label, enc == c.uper);
        BigExtEnum back{};
        check("  ...decodes back", per_dec(c.uper, BigExtEnum::asn_DEF, &back) && back == c.v);
    }
}

// X.691 §11.6: an extension index is a normally small non-negative whole
// number with no upper bound. Index 0x7FFFFFFF overflows root count + index
// unless the decoder compares before adding. The ENUMERATED keeps it as an
// unknown item (X.680 §52.1), which no encoder writes; the CHOICE input is
// truncated after the index and fails cleanly.
static void test_ext_index_beyond_int() {
    const std::vector<uint8_t> uper = {0xC1, 0x1F, 0xFF, 0xFF, 0xFF, 0xC0};
    BigExtEnum e{};
    check("enum ext ordinal 0x7FFFFFFF kept as unknown",
          per_dec(uper, BigExtEnum::asn_DEF, &e) && e.unknown_kind() == EnumValue::Unknown::Ordinal
          && e.value() == 0x7FFFFFFF);
    {
        std::vector<uint8_t> buf;
        PerEncodeStream s{buf};
        PerCodec::instance().encode(s, BigExtEnum::asn_DEF, &e);
        check("  ...is an unsupported extension: PER encode fails", s.encode_failed());
    }
    ChoiceWithExt c{};
    check("choice ext index 0x7FFFFFFF rejected", !per_dec(uper, ChoiceWithExt::asn_DEF, &c));
}

int main() {
    printf("\n── PER extension members (issue #13) ─────────────────────────────────\n");

    test_seq_root_only();
    test_seq_one_ext();
    test_seq_both_ext();
    test_choice_root();
    test_choice_ext_alt();
    test_deep_ext_skip();
    test_roundtrip_idempotent();
    test_enum_ext_ordinals();
    test_wide_ext_bitmap();
    test_ext_index_beyond_int();

    printf("\n  %d failure(s).\n", failures);
    if (failures) return 1;
    printf("  All tests passed.\n");
    return 0;
}
