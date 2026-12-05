#include "RuntimeAccess.hpp"
#include <algorithm>
#include <cassert>
#include <cstdio>
#include <vector>
#include <asn1cpp/codec/DecodeDepth.hpp>
#include <asn1cpp/codec/BerCodec.hpp>
#include <asn1cpp/codec/ContainedDecoders.hpp>
#include <asn1cpp/codec/BerHandlers.hpp>
#include <asn1cpp/ChoiceInterface.hpp>
#include <asn1cpp/EnumValue.hpp>
#include <asn1cpp/codec/Debug.hpp>
#include <asn1cpp/types/Boolean.hpp>
#include <asn1cpp/types/OctetString.hpp>
#include <asn1cpp/types/Integer.hpp>
#include <asn1cpp/types/Real.hpp>
#include <asn1cpp/types/BitString.hpp>
#include <asn1cpp/types/Oid.hpp>
#include <asn1cpp/types/Time.hpp>
#include <asn1cpp/types/Strings.hpp>
#include <asn1cpp/codec/Validation.hpp>
#ifdef ASN1CPP_VALIDATE
#include <asn1cpp/Validate.hpp>
#endif

namespace asn1 {

namespace {

static const char* tag_cls_char(TagClass cls) {
    switch (cls) {
        case TagClass::Universal:   return "U";
        case TagClass::Application: return "A";
        case TagClass::Context:     return "C";
        case TagClass::Private:     return "P";
    }
    return "?";
}

static void dbg_write_tag(const char* parent, const char* member, const Tag& t,
                          bool is_explicit, std::size_t value_bytes) {
    std::fprintf(stderr, "[BER-WRITE] %s.%s tag=%s%u %s %zu bytes\n",
        parent, member,
        tag_cls_char(t.cls), t.number,
        is_explicit ? "EXPLICIT" : "IMPLICIT",
        value_bytes);
}

// ---------------------------------------------------------------------------
// Static helpers (shared by handler classes below)

// Count the number of tag-identifier octets starting at buf position p.
// X.690 §8.1.2: first byte low 5 bits == 0x1F → long form; subsequent bytes
// have bit 8 set until the last one.
static int tag_byte_count(const BerWriter& w, std::size_t p) {
    if ((w.at(p) & 0x1F) != 0x1F) return 1;
    int n = 1;
    while (w.at(p + n) & 0x80) ++n;
    return n + 1;
}

// Encode tag t into a small stack buffer; return byte count.
static int encode_tag_to_buf(Tag t, uint8_t out[6]) {
    uint8_t first = (static_cast<uint8_t>(t.cls) << 6)
                  | (t.constructed ? 0x20u : 0x00u);
    if (t.number < 31) {
        out[0] = first | static_cast<uint8_t>(t.number);
        return 1;
    }
    out[0] = first | 0x1F;
    uint8_t tmp[5]; int i = 0;
    uint32_t n = t.number;
    do { tmp[i++] = n & 0x7F; n >>= 7; } while (n);
    for (int j = i - 1; j >= 0; --j)
        out[1 + (i - 1 - j)] = tmp[j] | (j ? 0x80u : 0x00u);
    return 1 + i;
}

static void ber_encode_implicit_tagged(const BerCodec& codec, BerWriter& w,
                                       TagClass tag_class, uint32_t ctx_tag_number,
                                       const TypeDescriptor& mdef, const Asn1Object* mptr,
                                       const char* parent_name, const char* member_name) {
    // Encode the member directly into w (writes [orig_tag | length | value]).
    const std::size_t tag_pos = w.pos();
    { BerEncodeStream ms{w}; codec.encode(ms, mdef, mptr); }
    if (w.pos() == tag_pos) return; // nothing written

    // Build replacement tag in a stack buffer — the member's own override
    // class (X.680 §30: [n], [APPLICATION n], or [PRIVATE n] are all
    // equally valid TaggedType constructions, not just the [n]/context-
    // implicit case), not hardcoded to Context.
    Tag ctx{tag_class, ctx_tag_number, mdef.tag.constructed};
    uint8_t new_tag_buf[6];
    int new_tag_bytes = encode_tag_to_buf(ctx, new_tag_buf);

    // Determine how many bytes the original tag occupied.
    int orig_tag_bytes = tag_byte_count(w, tag_pos);

    if (debug_flags() & DBG_BER_WRITE) {
        // Length sits right after the tag bytes; compute value size from length field.
        std::size_t len_pos = tag_pos + orig_tag_bytes;
        std::size_t vlen = (w.at(len_pos) < 0x80)
            ? w.at(len_pos)
            : [&]{
                int nb = w.at(len_pos) & 0x7F;
                std::size_t v = 0;
                for (int k = 1; k <= nb; ++k) v = (v << 8) | w.at(len_pos + k);
                return v;
              }();
        dbg_write_tag(parent_name, member_name, ctx, false, vlen);
    }

    // Replace original tag bytes with context tag bytes — zero allocation in common case.
    w.replace_at(tag_pos,
                 static_cast<std::size_t>(orig_tag_bytes),
                 new_tag_buf,
                 static_cast<std::size_t>(new_tag_bytes));
}

// Only called for a member/alternative's own real tag override
// (MemberDescriptor::tag_is_override) — X.680 §30.1/30.3: `x [7] EXPLICIT
// SomeType` names a genuine TaggedType construction, so `[7]` wraps
// SomeType's complete encoding (whatever that already is) as an
// additional, cascading layer. A bare `x SomeType` reference carries no
// such construction at all and is never routed through here — see the
// dispatch sites below, which delegate straight to `codec.encode`/
// `codec.decode` on the referenced type's own descriptor in that case.
static void ber_encode_explicit_tagged(const BerCodec& codec, BerWriter& w,
                                       const Tag& ctx_tag,
                                       const TypeDescriptor& mdef, const Asn1Object* mptr) {
    w.write_constructed(ctx_tag, [&](BerWriter& w2) {
        BerEncodeStream ms{w2};
        codec.encode(ms, mdef, mptr);
    });
}

// ---------------------------------------------------------------------------
// Handler classes

/// @brief Fallback for a dispatch-table slot with no BER codec. Encode
///        flags the stream as failed, decode returns an error, so a schema
///        construct the runtime cannot handle fails one record instead of
///        aborting the process.
struct ErrorBerHandler final : IBerTypeHandler {
    void encode(const BerCodec&, BerWriter& w,
                const TypeDescriptor& def, const Asn1Object*) const override {
        std::string reason = std::string("BerCodec: unsupported: ") + def.name;
        w.set_encode_failed(reason.c_str());
    }
    DecodeResult decode(const BerCodec&, BerReader&,
                        const TypeDescriptor& def, Asn1Object*) const override {
        if (debug_flags() & DBG_BER_CHOICE)
            std::fprintf(stderr, "[BER] decode unsupported: %s\n", def.name);
        return decode_err(DecodeError(std::string("BerCodec: unsupported: ") + def.name));
    }
};

struct BooleanBerHandler final : IBerTypeHandler {
    constexpr BooleanBerHandler() : IBerTypeHandler(BerForm::Primitive) {}
    /// @brief Write the value as a primitive TLV with \c def.tag: the
    ///        universal tag, or the tag of a type assignment (X.680 §31.2).
    void encode(const BerCodec&, BerWriter& w,
                const TypeDescriptor& def, const Asn1Object* src) const override {
        BerTraits<Boolean>::encode(w, *static_cast<const Boolean*>(src), def.tag);
    }
    /// @brief Read one TLV, check it carries \c def.tag (the universal tag,
    ///        or the tag of a type assignment, X.680 §31.2), decode its value.
    /// @see X.690 §8.2.1 — the contents are a single octet.
    DecodeResult decode(const BerCodec&, BerReader& r,
                        const TypeDescriptor& def, Asn1Object* dest) const override {
        auto tlv = r.read_tlv();
        if (!tlv) return decode_err(tlv.error());
        if (tlv->tag != def.tag)
            return decode_err(DecodeError(std::string("wrong tag for ") + def.name));
        if (tlv->value.size() != 1)
            return decode_err(DecodeError("BOOLEAN must be 1 byte"));
        *static_cast<Boolean*>(dest) = Boolean(tlv->value[0] != 0x00);
        return decode_ok();
    }
    DecodeResult decode_value(const BerCodec&, BerReader& content,
                              const TypeDescriptor&, Asn1Object* dest) const override {
        auto value = content.rest();
        if (value.empty()) return decode_err(DecodeError("BOOLEAN: empty value"));
        *static_cast<Boolean*>(dest) = Boolean(value[0] != 0);
        return decode_ok();
    }
};

struct IntegerBerHandler final : IBerTypeHandler {
    constexpr IntegerBerHandler() : IBerTypeHandler(BerForm::Primitive) {}
    void encode(const BerCodec&, BerWriter& w,
                const TypeDescriptor& def, const Asn1Object* src) const override {
        int64_t v = static_cast<const Integer*>(src)->value();
        auto bytes = detail::encode_integer_bytes(v);
        w.write_primitive(def.tag, std::span<const uint8_t>(bytes.data(), bytes.size()));
    }
    DecodeResult decode(const BerCodec&, BerReader& r,
                        const TypeDescriptor& def, Asn1Object* dest) const override {
        auto tlv = r.read_tlv();
        if (!tlv) return decode_err(tlv.error());
        if (tlv->tag != def.tag)
            return decode_err(DecodeError(std::string("wrong tag for ") + def.name));
        return decode_value_impl(tlv->value, dest);
    }
    DecodeResult decode_value(const BerCodec&, BerReader& content,
                              const TypeDescriptor&, Asn1Object* dest) const override {
        auto value = content.rest();
        return decode_value_impl(value, dest);
    }
private:
    static DecodeResult decode_value_impl(std::span<const uint8_t> value, Asn1Object* dest) {
        auto v = BerTraits<Integer>::decode_value(value);
        if (!v) return decode_err(v.error());
        static_cast<Integer*>(dest)->set(v->value());
        return decode_ok();
    }
};

struct UIntegerBerHandler final : IBerTypeHandler {
    constexpr UIntegerBerHandler() : IBerTypeHandler(BerForm::Primitive) {}
    /// @brief Write the value as a primitive TLV with \c def.tag: the
    ///        universal tag, or the tag of a type assignment (X.680 §31.2).
    void encode(const BerCodec&, BerWriter& w,
                const TypeDescriptor& def, const Asn1Object* src) const override {
        BerTraits<UInteger>::encode(w, *static_cast<const UInteger*>(src), def.tag);
    }
    DecodeResult decode(const BerCodec&, BerReader& r,
                        const TypeDescriptor& def, Asn1Object* dest) const override {
        auto tlv = r.read_tlv();
        if (!tlv) return decode_err(tlv.error());
        if (tlv->tag != def.tag)
            return decode_err(DecodeError(std::string("wrong tag for ") + def.name));
        return decode_value_impl(tlv->value, dest);
    }
    DecodeResult decode_value(const BerCodec&, BerReader& content,
                              const TypeDescriptor&, Asn1Object* dest) const override {
        auto value = content.rest();
        return decode_value_impl(value, dest);
    }
private:
    static DecodeResult decode_value_impl(std::span<const uint8_t> value, Asn1Object* dest) {
        auto v = BerTraits<UInteger>::decode_value(value);
        if (!v) return decode_err(v.error());
        static_cast<UInteger*>(dest)->set(v->value());
        return decode_ok();
    }
};

struct NullBerHandler final : IBerTypeHandler {
    constexpr NullBerHandler() : IBerTypeHandler(BerForm::Primitive) {}
    void encode(const BerCodec&, BerWriter& w,
                const TypeDescriptor& def, const Asn1Object*) const override {
        w.write_primitive(def.tag, {});
    }
    DecodeResult decode(const BerCodec&, BerReader& r,
                        const TypeDescriptor& def, Asn1Object*) const override {
        auto tlv = r.read_tlv();
        if (!tlv) return decode_err(tlv.error());
        if (tlv->tag != def.tag)
            return decode_err(DecodeError(std::string("wrong tag for ") + def.name));
        return decode_ok();
    }
    DecodeResult decode_value(const BerCodec&, BerReader&,
                              const TypeDescriptor&, Asn1Object*) const override {
        return decode_ok();
    }
};

struct RealBerHandler final : IBerTypeHandler {
    constexpr RealBerHandler() : IBerTypeHandler(BerForm::Primitive) {}
    /// @brief Write the value as a primitive TLV with \c def.tag: the
    ///        universal tag, or the tag of a type assignment (X.680 §31.2).
    void encode(const BerCodec&, BerWriter& w,
                const TypeDescriptor& def, const Asn1Object* src) const override {
        BerTraits<Real>::encode(w, *static_cast<const Real*>(src), def.tag);
    }
    /// @brief Read one TLV, check it carries \c def.tag (the universal tag,
    ///        or the tag of a type assignment, X.680 §31.2), decode its value.
    DecodeResult decode(const BerCodec&, BerReader& r,
                        const TypeDescriptor& def, Asn1Object* dest) const override {
        auto tlv = r.read_tlv();
        if (!tlv) return decode_err(tlv.error());
        if (tlv->tag != def.tag)
            return decode_err(DecodeError(std::string("wrong tag for ") + def.name));
        auto v = BerTraits<Real>::decode_value(tlv->value);
        if (!v) return decode_err(v.error());
        *static_cast<Real*>(dest) = std::move(*v);
        return decode_ok();
    }
    DecodeResult decode_value(const BerCodec&, BerReader& content,
                              const TypeDescriptor&, Asn1Object* dest) const override {
        auto value = content.rest();
        auto v = BerTraits<Real>::decode_value(value);
        if (!v) return decode_err(v.error());
        *static_cast<Real*>(dest) = std::move(*v);
        return decode_ok();
    }
};

/// @brief Deepest nesting of constructed string segments a decoder accepts,
///        counting the constructed string itself as level 1. X.690 sets no
///        limit; this is the limit of the reference decoder (asn1c,
///        \c BER_EXPLICIT_TAG_DEPTH_LIMIT), and CER never nests segments.
inline constexpr int kMaxSegmentDepth = 30;

/// @brief Append the segments of a constructed BIT STRING, OCTET STRING or
///        character string to \p out: each one a primitive or (nested)
///        constructed encoding with the universal tag \p universal, joined
///        in order. Reads each segment's identifier and length only, and
///        walks a nested indefinite-length segment on the same reader up to
///        its end-of-contents, so every octet is visited once whatever the
///        nesting. Part of \c join_string_contents.
/// @param r          Reader positioned at the first segment.
/// @param universal  3 for BIT STRING segments, 4 for OCTET STRING segments
///                   (which character strings use too, X.690 §8.23.6).
/// @param depth      Nesting level of these segments, limited to \c kMaxSegmentDepth.
/// @param until_eoc  True for the segments of an indefinite-length segment:
///                   stop after its end-of-contents (X.690 §8.1.5). False:
///                   stop at the end of \p r.
/// @param out        Joined contents; for BIT STRING without the unused-bits octets.
/// @param unused     BIT STRING only: unused bits of the last segment so far.
/// @return An error for a wrong segment tag, an unused-bits count in a
///         segment that is not the last, too deep nesting, or a malformed
///         or truncated segment header.
/// @see X.690 §8.6.4 (BIT STRING), §8.7.3 (OCTET STRING), §8.23.6 (character strings).
static DecodeResult join_segments(BerReader& r, uint32_t universal, int depth, bool until_eoc,
                                  std::vector<uint8_t>& out, uint8_t& unused) {
    if (depth > kMaxSegmentDepth)
        return decode_err(DecodeError("constructed string segments nest deeper than " +
                                      std::to_string(kMaxSegmentDepth) + " levels", r.pos()));
    const bool bits = universal == 3;
    for (;;) {
        if (until_eoc) {
            auto eoc = r.peek(2);
            if (eoc.size() == 2 && eoc[0] == 0 && eoc[1] == 0) {
                (void)r.read_bytes(2);
                return decode_ok();
            }
            if (r.at_end())
                return decode_err(DecodeError("unterminated indefinite-length encoding", r.pos()));
        } else if (r.at_end()) {
            return decode_ok();
        }
        const std::size_t at = r.pos();
        auto tag = r.read_tag();
        if (!tag) return decode_err(tag.error());
        if (tag->cls != TagClass::Universal || tag->number != universal)
            return decode_err(DecodeError(std::string("segment of a constructed ") +
                                          (bits ? "BIT STRING" : "string") + " is not a" +
                                          (bits ? " BIT STRING" : "n OCTET STRING"), at));
        auto len = r.read_length();
        if (!len) return decode_err(len.error());
        if (len->indefinite) {
            if (!tag->constructed)
                return decode_err(DecodeError("indefinite-length encoding on primitive type", r.pos() - 1));
            auto ok = join_segments(r, universal, depth + 1, true, out, unused);
            if (!ok) return ok;
            continue;
        }
        auto value = r.read_bytes(len->len);
        if (!value) return decode_err(value.error());
        if (tag->constructed) {
            BerReader sub = r.sub(*value);
            auto ok = join_segments(sub, universal, depth + 1, false, out, unused);
            if (!ok) return ok;
            continue;
        }
        auto v = *value;
        if (bits) {
            if (unused != 0)
                return decode_err(DecodeError("BIT STRING segment other than the last has unused bits", at));
            if (v.empty())
                return decode_err(DecodeError("BIT STRING segment is empty (need at least unused-bits byte)", at));
            if (v[0] > 7 || (v[0] != 0 && v.size() == 1))
                return decode_err(DecodeError(std::format("BIT STRING segment has {} unused bits in {} octets",
                                                          v[0], v.size() - 1), at));
            unused = v[0];
            v = v.subspan(1);
        }
        out.insert(out.end(), v.begin(), v.end());
    }
}

/// @brief Join the segments of a constructed string value into \p buf
///        (X.690 §8.6.4, §8.7.3, §8.23.6; CER uses the constructed form
///        above 1000 octets, §9.2). A joined BIT STRING gets its unused-bits
///        octet back in front, so \p buf decodes as a primitive one. Kept
///        out of line: the primitive form is the common one, and
///        \c with_string_contents only calls this for the constructed form.
/// @param value     Contents of the constructed TLV.
/// @param universal 3 for BIT STRING, 4 for the others.
/// @param parent    Reader the TLV came from (decode depth and options).
/// @param buf       Receives the joined contents.
/// @return The segment error from \c join_segments, if any.
[[gnu::cold, gnu::noinline]] static DecodeResult
join_string_contents(std::span<const uint8_t> value, uint32_t universal,
                     const BerReader& parent, std::vector<uint8_t>& buf) {
    buf.reserve(value.size());
    if (universal == 3) buf.push_back(0);
    uint8_t unused = 0;
    BerReader segments = parent.sub(value);
    auto ok = join_segments(segments, universal, 1, false, buf, unused);
    if (!ok) return ok;
    if (universal == 3) buf[0] = unused;
    if (debug_flags() & DBG_BER_SEGMENTS)
        std::fprintf(stderr, "[BER-SEGMENTS] universal %u: %zu contents octets joined into %zu\n",
                     universal, value.size(), buf.size());
    return decode_ok();
}

/// @brief Pass the contents octets of a string value to \p store, in
///        primitive or constructed form (BER allows both, X.690 §8.6.1,
///        §8.7.1, §8.23.6). A primitive value goes to \p store as is; the
///        segments of a constructed one are joined first
///        (\c join_string_contents). Used by the BIT STRING, OCTET STRING,
///        character string and time handlers.
/// @param parent       Reader the TLV came from (decode depth and options).
/// @param value        Contents of the TLV.
/// @param constructed  The TLV's constructed bit.
/// @param universal    3 for BIT STRING, 4 for the others.
/// @param store        Called with the contents; returns the decode result.
/// @return What \p store returns, or the segment error.
template <class Store>
[[gnu::always_inline]] static inline DecodeResult
with_string_contents(const BerReader& parent, std::span<const uint8_t> value,
                     bool constructed, uint32_t universal, Store&& store) {
    if (!constructed) [[likely]] return store(value);
    std::vector<uint8_t> buf;
    auto ok = join_string_contents(value, universal, parent, buf);
    if (!ok) return ok;
    return store(std::span<const uint8_t>(buf));
}

/// @brief True when \p tag is \p expected in either form: a string type
///        may be encoded primitive or constructed (X.690 §8.6.1, §8.7.1, §8.23.6).
/// @param tag       Tag read from the wire.
/// @param expected  The type's tag (\c def.tag).
/// @return Same class and number, whatever the constructed bit.
static bool same_string_tag(const Tag& tag, const Tag& expected) {
    return tag.cls == expected.cls && tag.number == expected.number;
}

struct BitStringBerHandler final : IBerTypeHandler {
    constexpr BitStringBerHandler() : IBerTypeHandler(BerForm::Segmented) {}
    /// @brief Write the value as a primitive TLV with \c def.tag: the
    ///        universal tag, or the tag of a type assignment (X.680 §31.2).
    void encode(const BerCodec&, BerWriter& w,
                const TypeDescriptor& def, const Asn1Object* src) const override {
        BerTraits<BitString>::encode(w, *static_cast<const BitString*>(src), def.tag);
    }
    /// @brief Read one TLV, check it carries \c def.tag (the universal tag,
    ///        or the tag of a type assignment, X.680 §31.2), in primitive or
    ///        constructed form, and decode its contents.
    /// @see X.690 §8.6 — BIT STRING contents.
    DecodeResult decode(const BerCodec&, BerReader& r,
                        const TypeDescriptor& def, Asn1Object* dest) const override {
        auto tlv = r.read_tlv();
        if (!tlv) return decode_err(tlv.error());
        if (!same_string_tag(tlv->tag, def.tag))
            return decode_err(DecodeError(std::string("wrong tag for ") + def.name));
        return set(r, tlv->value, tlv->tag.constructed, dest);
    }
    DecodeResult decode_value(const BerCodec&, BerReader& content,
                              const TypeDescriptor&, Asn1Object* dest) const override {
        return set(content, content.rest(), false, dest);
    }
    /// @brief \c decode_value() for the contents of a constructed IMPLICIT tag.
    DecodeResult decode_constructed_value(const BerCodec&, BerReader& content,
                                          const TypeDescriptor&, Asn1Object* dest) const override {
        return set(content, content.rest(), true, dest);
    }
    /// @brief Decode primitive or constructed BIT STRING contents into \p dest.
    /// @param r            Reader the contents came from: nesting depth and
    ///                     error offsets for the segment join.
    /// @param value        The TLV's contents octets.
    /// @param constructed  The TLV's constructed bit: \p value holds segments
    ///                     (X.690 §8.6.4, §8.7.3) to join first.
    /// @param dest         Target object.
    /// @return \c DecodeResult — a segment or contents error.
    static DecodeResult set(const BerReader& r, std::span<const uint8_t> value,
                            bool constructed, Asn1Object* dest) {
        return with_string_contents(r, value, constructed, 3, [dest](std::span<const uint8_t> contents) {
            auto v = BerTraits<BitString>::decode_value(contents);
            if (!v) return decode_err(v.error());
            *static_cast<BitString*>(dest) = std::move(*v);
            return decode_ok();
        });
    }
};

struct OctetStringBerHandler final : IBerTypeHandler {
    constexpr OctetStringBerHandler() : IBerTypeHandler(BerForm::Segmented) {}
    /// @brief Write the value as a primitive TLV with \c def.tag: the
    ///        universal tag, or the tag of a type assignment (X.680 §31.2).
    void encode(const BerCodec&, BerWriter& w,
                const TypeDescriptor& def, const Asn1Object* src) const override {
        BerTraits<OctetString>::encode(w, *static_cast<const OctetString*>(src), def.tag);
    }
    /// @brief Read one TLV, check it carries \c def.tag (the universal tag,
    ///        or the tag of a type assignment, X.680 §31.2), take its value.
    /// @see X.690 §8.7 — OCTET STRING contents.
    DecodeResult decode(const BerCodec&, BerReader& r,
                        const TypeDescriptor& def, Asn1Object* dest) const override {
        auto tlv = r.read_tlv();
        if (!tlv) return decode_err(tlv.error());
        if (!same_string_tag(tlv->tag, def.tag))
            return decode_err(DecodeError(std::string("wrong tag for ") + def.name));
        return set(r, tlv->value, tlv->tag.constructed, dest);
    }
    DecodeResult decode_value(const BerCodec&, BerReader& content,
                              const TypeDescriptor&, Asn1Object* dest) const override {
        static_cast<OctetString*>(dest)->set(content.rest());
        return decode_ok();
    }
    /// @brief \c decode_value() for the contents of a constructed IMPLICIT tag.
    DecodeResult decode_constructed_value(const BerCodec&, BerReader& content,
                                          const TypeDescriptor&, Asn1Object* dest) const override {
        return set(content, content.rest(), true, dest);
    }
    /// @brief Store primitive or constructed OCTET STRING contents in \p dest.
    /// @param r            Reader the contents came from: nesting depth and
    ///                     error offsets for the segment join.
    /// @param value        The TLV's contents octets.
    /// @param constructed  The TLV's constructed bit: \p value holds segments
    ///                     (X.690 §8.6.4, §8.7.3) to join first.
    /// @param dest         Target object.
    /// @return \c DecodeResult — a segment or contents error.
    static DecodeResult set(const BerReader& r, std::span<const uint8_t> value,
                            bool constructed, Asn1Object* dest) {
        return with_string_contents(r, value, constructed, 4, [dest](std::span<const uint8_t> contents) {
            static_cast<OctetString*>(dest)->set(contents);
            return decode_ok();
        });
    }
};

/// @brief OCTET STRING whose bytes are the encoding of another type
///        (\c Containing<T>, X.682 §11). Reads and writes only the raw
///        bytes; the enclosing SEQUENCE/SET or CHOICE decodes the inner
///        value once all its members are known (\c decode_contained_members).
///        A modified inner value is re-encoded on write.
struct ContainedBerHandler final : IBerTypeHandler {
    constexpr ContainedBerHandler() : IBerTypeHandler(BerForm::Segmented) {}
    /// @brief Write the contained bytes as a primitive TLV with \c def.tag:
    ///        the universal OCTET STRING tag, or the tag of a type assignment
    ///        (X.680 §31.2).
    void encode(const BerCodec&, BerWriter& w,
                const TypeDescriptor& def, const Asn1Object* src) const override {
        std::vector<uint8_t> scratch;
        std::string err;
        auto bytes = contained_wire_bytes(def, *static_cast<const ContainedBase*>(src),
                                          ContainedEncoding::Ber, w.contained(), scratch, err);
        if (!err.empty()) w.set_encode_failed(err.c_str());
        w.write_primitive(def.tag, bytes);
    }
    /// @brief Read one TLV, check it carries \c def.tag, keep its contents
    ///        (the segments joined, for the constructed form) as the raw
    ///        contained bytes.
    /// @see X.690 §8.7 — OCTET STRING contents.
    DecodeResult decode(const BerCodec&, BerReader& r,
                        const TypeDescriptor& def, Asn1Object* dest) const override {
        auto tlv = r.read_tlv();
        if (!tlv) return decode_err(tlv.error());
        if (!same_string_tag(tlv->tag, def.tag))
            return decode_err(DecodeError(std::string("wrong tag for ") + def.name));
        return set(r, tlv->value, tlv->tag.constructed, dest);
    }
    DecodeResult decode_value(const BerCodec&, BerReader& content,
                              const TypeDescriptor&, Asn1Object* dest) const override {
        static_cast<ContainedBase*>(dest)->set_raw_from_wire(content.rest(), ContainedEncoding::Ber);
        return decode_ok();
    }
    /// @brief \c decode_value() for the contents of a constructed IMPLICIT tag.
    DecodeResult decode_constructed_value(const BerCodec&, BerReader& content,
                                          const TypeDescriptor&, Asn1Object* dest) const override {
        return set(content, content.rest(), true, dest);
    }
    /// @brief Keep primitive or constructed OCTET STRING contents as the raw contained bytes.
    /// @param r            Reader the contents came from: nesting depth and
    ///                     error offsets for the segment join.
    /// @param value        The TLV's contents octets.
    /// @param constructed  The TLV's constructed bit: \p value holds segments
    ///                     (X.690 §8.6.4, §8.7.3) to join first.
    /// @param dest         Target object.
    /// @return \c DecodeResult — a segment or contents error.
    static DecodeResult set(const BerReader& r, std::span<const uint8_t> value,
                            bool constructed, Asn1Object* dest) {
        return with_string_contents(r, value, constructed, 4, [dest](std::span<const uint8_t> contents) {
            static_cast<ContainedBase*>(dest)->set_raw_from_wire(contents, ContainedEncoding::Ber);
            return decode_ok();
        });
    }
};

struct OidBerHandler final : IBerTypeHandler {
    constexpr OidBerHandler() : IBerTypeHandler(BerForm::Primitive) {}
    /// @brief Write the value as a primitive TLV with \c def.tag: the
    ///        universal tag, or the tag of a type assignment (X.680 §31.2).
    void encode(const BerCodec&, BerWriter& w,
                const TypeDescriptor& def, const Asn1Object* src) const override {
        BerTraits<Oid>::encode(w, *static_cast<const Oid*>(src), def.tag);
    }
    /// @brief Read one TLV, check it carries \c def.tag (the universal tag,
    ///        or the tag of a type assignment, X.680 §31.2), decode its value.
    DecodeResult decode(const BerCodec&, BerReader& r,
                        const TypeDescriptor& def, Asn1Object* dest) const override {
        auto tlv = r.read_tlv();
        if (!tlv) return decode_err(tlv.error());
        if (tlv->tag != def.tag)
            return decode_err(DecodeError(std::string("wrong tag for ") + def.name));
        auto v = BerTraits<Oid>::decode_value(tlv->value);
        if (!v) return decode_err(v.error());
        *static_cast<Oid*>(dest) = std::move(*v);
        return decode_ok();
    }
    DecodeResult decode_value(const BerCodec&, BerReader& content,
                              const TypeDescriptor&, Asn1Object* dest) const override {
        auto value = content.rest();
        auto v = BerTraits<Oid>::decode_value(value);
        if (!v) return decode_err(v.error());
        *static_cast<Oid*>(dest) = std::move(*v);
        return decode_ok();
    }
};

struct RelOidBerHandler final : IBerTypeHandler {
    constexpr RelOidBerHandler() : IBerTypeHandler(BerForm::Primitive) {}
    /// @brief Write the value as a primitive TLV with \c def.tag: the
    ///        universal tag, or the tag of a type assignment (X.680 §31.2).
    void encode(const BerCodec&, BerWriter& w,
                const TypeDescriptor& def, const Asn1Object* src) const override {
        BerTraits<RelativeOid>::encode(w, *static_cast<const RelativeOid*>(src), def.tag);
    }
    /// @brief Read one TLV, check it carries \c def.tag (the universal tag,
    ///        or the tag of a type assignment, X.680 §31.2), decode its value.
    DecodeResult decode(const BerCodec&, BerReader& r,
                        const TypeDescriptor& def, Asn1Object* dest) const override {
        auto tlv = r.read_tlv();
        if (!tlv) return decode_err(tlv.error());
        if (tlv->tag != def.tag)
            return decode_err(DecodeError(std::string("wrong tag for ") + def.name));
        auto v = BerTraits<RelativeOid>::decode_value(tlv->value);
        if (!v) return decode_err(v.error());
        *static_cast<RelativeOid*>(dest) = std::move(*v);
        return decode_ok();
    }
    DecodeResult decode_value(const BerCodec&, BerReader& content,
                              const TypeDescriptor&, Asn1Object* dest) const override {
        auto value = content.rest();
        auto v = BerTraits<RelativeOid>::decode_value(value);
        if (!v) return decode_err(v.error());
        *static_cast<RelativeOid*>(dest) = std::move(*v);
        return decode_ok();
    }
};

/// @brief Store primitive or constructed character-string contents in
///        \p dest; the segments of the constructed form are OCTET STRING
///        encodings (X.690 §8.23.6). Shared by the character string and
///        time handlers.
/// @param r            Reader the contents came from.
/// @param value        The TLV's contents.
/// @param constructed  The TLV's constructed bit.
/// @param dest         An \c AsnStringBase.
/// @return The segment error from \c join_segments, if any.
static DecodeResult set_string_contents(const BerReader& r, std::span<const uint8_t> value,
                                        bool constructed, Asn1Object* dest) {
    return with_string_contents(r, value, constructed, 4, [dest](std::span<const uint8_t> contents) {
        static_cast<AsnStringBase*>(dest)->str().assign(
            reinterpret_cast<const char*>(contents.data()), contents.size());
        return decode_ok();
    });
}

struct UtcTimeBerHandler final : IBerTypeHandler {
    constexpr UtcTimeBerHandler() : IBerTypeHandler(BerForm::Segmented) {}
    void encode(const BerCodec&, BerWriter& w,
                const TypeDescriptor& def, const Asn1Object* src) const override {
        const auto& s = static_cast<const AsnStringBase*>(src)->str();
        w.write_primitive(def.tag, std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>(s.data()), s.size()));
    }
    /// @brief Read one TLV, check it carries \c def.tag (the universal tag,
    ///        or the tag of a type assignment, X.680 §31.2), in primitive or
    ///        constructed form, and take its contents (X.690 §8.25, §8.26:
    ///        encoded as a VisibleString).
    DecodeResult decode(const BerCodec&, BerReader& r,
                        const TypeDescriptor& def, Asn1Object* dest) const override {
        auto tlv = r.read_tlv();
        if (!tlv) return decode_err(tlv.error());
        if (!same_string_tag(tlv->tag, def.tag))
            return decode_err(DecodeError(std::string("wrong tag for ") + def.name));
        return set_string_contents(r, tlv->value, tlv->tag.constructed, dest);
    }
    DecodeResult decode_value(const BerCodec&, BerReader& content,
                              const TypeDescriptor&, Asn1Object* dest) const override {
        return set_string_contents(content, content.rest(), false, dest);
    }
    /// @brief \c decode_value() for the contents of a constructed IMPLICIT tag.
    DecodeResult decode_constructed_value(const BerCodec&, BerReader& content,
                                          const TypeDescriptor&, Asn1Object* dest) const override {
        return set_string_contents(content, content.rest(), true, dest);
    }
};

struct GenTimeBerHandler final : IBerTypeHandler {
    constexpr GenTimeBerHandler() : IBerTypeHandler(BerForm::Segmented) {}
    void encode(const BerCodec&, BerWriter& w,
                const TypeDescriptor& def, const Asn1Object* src) const override {
        const auto& s = static_cast<const AsnStringBase*>(src)->str();
        w.write_primitive(def.tag, std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>(s.data()), s.size()));
    }
    /// @brief Read one TLV, check it carries \c def.tag (the universal tag,
    ///        or the tag of a type assignment, X.680 §31.2), in primitive or
    ///        constructed form, and take its contents (X.690 §8.25, §8.26:
    ///        encoded as a VisibleString).
    DecodeResult decode(const BerCodec&, BerReader& r,
                        const TypeDescriptor& def, Asn1Object* dest) const override {
        auto tlv = r.read_tlv();
        if (!tlv) return decode_err(tlv.error());
        if (!same_string_tag(tlv->tag, def.tag))
            return decode_err(DecodeError(std::string("wrong tag for ") + def.name));
        return set_string_contents(r, tlv->value, tlv->tag.constructed, dest);
    }
    DecodeResult decode_value(const BerCodec&, BerReader& content,
                              const TypeDescriptor&, Asn1Object* dest) const override {
        return set_string_contents(content, content.rest(), false, dest);
    }
    /// @brief \c decode_value() for the contents of a constructed IMPLICIT tag.
    DecodeResult decode_constructed_value(const BerCodec&, BerReader& content,
                                          const TypeDescriptor&, Asn1Object* dest) const override {
        return set_string_contents(content, content.rest(), true, dest);
    }
};

struct AsnStringBerHandler final : IBerTypeHandler {
    constexpr AsnStringBerHandler() : IBerTypeHandler(BerForm::Segmented) {}
    void encode(const BerCodec&, BerWriter& w,
                const TypeDescriptor& def, const Asn1Object* src) const override {
        const auto& s = static_cast<const AsnStringBase*>(src)->str();
        w.write_primitive(def.tag, std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>(s.data()), s.size()));
    }
    DecodeResult decode(const BerCodec&, BerReader& r,
                        const TypeDescriptor& def, Asn1Object* dest) const override {
        auto tlv = r.read_tlv();
        if (!tlv) return decode_err(tlv.error());
        if (!same_string_tag(tlv->tag, def.tag))
            return decode_err(DecodeError(std::string("wrong tag for string type")));
        return set_string_contents(r, tlv->value, tlv->tag.constructed, dest);
    }
    DecodeResult decode_value(const BerCodec&, BerReader& content,
                              const TypeDescriptor&, Asn1Object* dest) const override {
        return set_string_contents(content, content.rest(), false, dest);
    }
    /// @brief \c decode_value() for the contents of a constructed IMPLICIT tag.
    DecodeResult decode_constructed_value(const BerCodec&, BerReader& content,
                                          const TypeDescriptor&, Asn1Object* dest) const override {
        return set_string_contents(content, content.rest(), true, dest);
    }
};

static DecodeResult check_any_tlvs(BerReader r, int depth);

/// @brief Check that the next TLV of an ANY value is a complete BER
///        encoding: a constructed one's contents are themselves complete
///        encodings (X.690 §3.2), and an indefinite length is closed by its
///        end-of-contents octets (§8.1.3.6, §8.1.5). Tag 0 is otherwise
///        refused, except an exact \c 00 \c 00 in a definite-length frame,
///        which asn1c keeps as legacy ANY bytes (\c octet_string_ber_read_child).
///        The values themselves are not decoded, as the ANY's type is not known.
/// @param r         Reader positioned at the TLV; advanced past it.
/// @param depth     Nesting level inside the ANY, limited to \c kMaxDecodeDepth.
/// @param definite  True when the enclosing frame has a definite length.
/// @return An error describing the first malformed TLV.
static DecodeResult check_any_tlv(BerReader& r, int depth, bool definite) {
    if (depth > kMaxDecodeDepth)
        return decode_err(DecodeError("ANY contents nest deeper than " + std::to_string(kMaxDecodeDepth) +
                                      " levels", r.pos()));
    if (auto zero = r.peek(2); definite && zero.size() == 2 && zero[0] == 0 && zero[1] == 0) {
        (void)r.read_bytes(2);
        return decode_ok();
    }
    auto tag = r.read_tag();
    if (!tag) return decode_err(tag.error());
    if (tag->cls == TagClass::Universal && tag->number == 0)
        return decode_err(DecodeError("end-of-contents octets outside an indefinite-length encoding", r.pos()));
    auto len = r.read_length();
    if (!len) return decode_err(len.error());
    if (!len->indefinite) {
        auto value = r.read_bytes(len->len);
        if (!value) return decode_err(value.error());
        return tag->constructed ? check_any_tlvs(r.sub(*value), depth + 1) : decode_ok();
    }
    if (!tag->constructed)
        return decode_err(DecodeError("indefinite-length encoding on primitive type", r.pos()));
    for (;;) {
        auto eoc = r.peek(2);
        if (eoc.size() < 2)
            return decode_err(DecodeError("unterminated indefinite-length encoding", r.pos()));
        if (eoc[0] == 0 && eoc[1] == 0) {
            (void)r.read_bytes(2);
            return decode_ok();
        }
        auto inner = check_any_tlv(r, depth + 1, false);
        if (!inner) return inner;
    }
}

/// @brief Check that \p r, a definite-length frame, holds zero or more
///        complete BER encodings; see \c check_any_tlv. Part of
///        \c AnyBerHandler::decode.
/// @param r      Reader over the octets to check.
/// @param depth  Nesting level inside the ANY.
/// @return An error describing the first malformed TLV.
static DecodeResult check_any_tlvs(BerReader r, int depth) {
    while (!r.at_end()) {
        auto one = check_any_tlv(r, depth, true);
        if (!one) return one;
    }
    return decode_ok();
}

struct AnyBerHandler final : IBerTypeHandler {
    void encode(const BerCodec&, BerWriter& w,
                const TypeDescriptor&, const Asn1Object* src) const override {
        const OctetString& v = *static_cast<const OctetString*>(src);
        w.append(v.bytes());
    }
    DecodeResult decode(const BerCodec&, BerReader& r,
                        const TypeDescriptor&, Asn1Object* dest) const override {
        // ANY content may be empty or contain multiple TLVs — consume all remaining bytes.
        std::size_t n = r.remaining();
        auto raw = r.read_bytes(n);
        if (!raw) return decode_err(raw.error());
        if (auto ok = check_any_tlvs(r.sub(*raw), 0); !ok)
            return decode_err(DecodeError("malformed ANY contents: " + ok.error().message, ok.error().offset));
        *static_cast<OctetString*>(dest) = OctetString(std::vector<uint8_t>(raw->begin(), raw->end()));
        return decode_ok();
    }
};

struct EnumeratedBerHandler final : IBerTypeHandler {
    constexpr EnumeratedBerHandler() : IBerTypeHandler(BerForm::Primitive) {}
    /// @brief Encode an ENUMERATED as its number (X.690 §8.4). An unknown
    ///        item of a newer schema version is an unsupported extension (X.680 §52.1) and
    ///        fails the encode, and so does any number that is no item: of
    ///        an extensible type it would be read back as such an item, of a
    ///        non-extensible one it is no value of the type (asn1c fails it too).
    /// @param w    Output writer; marked failed for a value that is no item.
    /// @param def  The ENUMERATED type (def.enum_spec non-null).
    /// @param src  The EnumValue to write.
    void encode(const BerCodec&, BerWriter& w,
                const TypeDescriptor& def, const Asn1Object* src) const override {
        const auto& ev = *static_cast<const EnumValue*>(src);
        if (ev.is_unknown() || def.enum_spec->find(ev.value()) < 0) {
            w.set_encode_failed((ev.is_unknown() || def.enum_spec->extensible
                                     ? enum_unknown_encode_error(def.name, ev, "BER")
                                     : enum_not_item_encode_error(def.name, ev.value())).c_str());
            return;
        }
        long v = ev.value();
        auto bytes = detail::encode_integer_bytes(v);
        w.write_primitive(def.tag, std::span<const uint8_t>(bytes.data(), bytes.size()));
    }
    /// @brief Read one TLV carrying \c def.tag and decode its ENUMERATED
    ///        number (X.690 §8.4); store_decoded_enum classifies it.
    DecodeResult decode(const BerCodec&, BerReader& r,
                        const TypeDescriptor& def, Asn1Object* dest) const override {
        auto tlv = r.read_tlv();
        if (!tlv) return decode_err(tlv.error());
        if (tlv->tag != def.tag)
            return decode_err(DecodeError(std::string("wrong tag for ") + def.name));
        auto v = BerTraits<Integer>::decode_value(tlv->value);
        if (!v) return decode_err(v.error());
        detail::store_decoded_enum("BER", def, *static_cast<EnumValue*>(dest), static_cast<long>(v->value()));
        return decode_ok();
    }
    /// @brief Decode the ENUMERATED number from TLV contents already
    ///        unwrapped by the caller (X.690 §8.4); store_decoded_enum
    ///        classifies it.
    DecodeResult decode_value(const BerCodec&, BerReader& content,
                              const TypeDescriptor& def, Asn1Object* dest) const override {
        auto value = content.rest();
        auto v = BerTraits<Integer>::decode_value(value);
        if (!v) return decode_err(v.error());
        detail::store_decoded_enum("BER", def, *static_cast<EnumValue*>(dest), static_cast<long>(v->value()));
        return decode_ok();
    }
};

struct SeqOfBerHandler final : IBerTypeHandler {
    void encode(const BerCodec& codec, BerWriter& w,
                const TypeDescriptor& def, const Asn1Object* src) const override {
        const auto& spec = *def.seq_of_spec;
        const auto& seq  = *static_cast<const SeqOfBase*>(src);
        std::size_t count = seq.count();
        const auto& edef = *spec.element;
        bool is_set_of = builtin_tag(def).number == UniversalTag::Set;
        if (debug_flags() & DBG_BER_WRITE)
            std::fprintf(stderr, "[BER-WRITE] %s %s %zu elements of %s\n",
                         def.name, is_set_of ? "SET_OF" : "SEQUENCE_OF",
                         count, edef.name);
        w.write_constructed(def.tag, [&](BerWriter& inner) {
            if (is_set_of && count > 1) {
                // DER (X.690 §11.6) requires SET OF elements in ascending order of
                // their encodings. The sort key is the encoded byte content, which
                // depends on runtime values — pre-sorting the static member tables
                // is not possible. Encode each element into a temp buffer, sort, emit.
                std::vector<std::vector<uint8_t>> bufs;
                bufs.reserve(count);
                for (std::size_t i = 0; i < count; ++i) {
                    const Asn1Object* eptr = seq.get_const(i);
                    ValidatePathScope _vps{i};
                    std::vector<uint8_t> tmp;
                    BerWriter ew{tmp};
                    BerEncodeStream es{ew};
                    codec.encode(es, edef, eptr);
                    bufs.push_back(std::move(tmp));
                }
                // g++ 13 false-positive: -Wstringop-overread fires on
                // lexicographical_compare_three_way's memcmp bound analysis.
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wstringop-overread"
                std::sort(bufs.begin(), bufs.end());
#pragma GCC diagnostic pop
                for (auto& b : bufs) inner.append(b);
                return;
            }
            for (std::size_t i = 0; i < count; ++i) {
                const Asn1Object* eptr = seq.get_const(i);
                ValidatePathScope _vps{i};
                BerEncodeStream es{inner};
                codec.encode(es, edef, eptr);
            }
        });
    }
    /// @brief Read one TLV, check it carries \c def.tag (SEQUENCE/SET, or
    ///        the tag of a type assignment), decode its elements.
    /// @see X.690 §8.10/§8.12 — SEQUENCE OF / SET OF.
    DecodeResult decode(const BerCodec& codec, BerReader& r,
                        const TypeDescriptor& def, Asn1Object* dest) const override {
        auto tlv = r.read_tlv();
        if (!tlv) return decode_err(tlv.error());
        if (tlv->tag != def.tag)
            return decode_err(DecodeError(std::string("wrong tag for ") + def.name));
        return decode_body(codec, r.sub(tlv->value), def, dest);
    }
    DecodeResult decode_value(const BerCodec& codec, BerReader& content,
                              const TypeDescriptor& def, Asn1Object* dest) const override {
        return decode_body(codec, content, def, dest);
    }
private:
    static DecodeResult decode_body(const BerCodec& codec, BerReader inner,
                                    const TypeDescriptor& def, Asn1Object* dest) {
        const auto& spec = *def.seq_of_spec;
        const auto& edef = *spec.element;
        SeqOfBase& seq   = *static_cast<SeqOfBase*>(dest);
        std::size_t old_size = seq.count();
        std::size_t count = 0;
        while (!inner.at_end()) {
            if (count >= old_size) {
                seq.resize(count + 1);
                ++old_size;
            }
            Asn1Object* eptr = seq.get_mut(count);
            ValidatePathScope _vps{count};
            BerDecodeStream es{inner};
            auto res = codec.decode(es, edef, eptr);
            if (!res) return res;
            ++count;
        }
        if (count < old_size)
            seq.resize(count);
        return decode_ok();
    }
};

struct SequenceBerHandler final : IBerTypeHandler {
    /// @brief Encode a SEQUENCE/SET as one constructed TLV of its members
    ///        (X.690 §8.9/§8.11). An absent OPTIONAL member, a DEFAULT member
    ///        equal to its default, and a member holding a CHOICE alternative
    ///        of a newer schema version (an unsupported extension, optional_member_encoded)
    ///        are left out. Such a CHOICE as a mandatory member of a present
    ///        extension addition group fails the encode (optional_member_encoded).
    /// @param w    Output writer; marked failed as described.
    /// @param def  The SEQUENCE/SET type.
    /// @param src  The value to write.
    void encode(const BerCodec& codec, BerWriter& w,
                const TypeDescriptor& def, const Asn1Object* src) const override {
        const auto& spec = *def.sequence_spec;
        w.write_constructed(def.tag, [&](BerWriter& inner) {
            for (int i = 0; i < spec.count; ++i) {
                const auto& mbr = spec.members[i];
                if (!mbr.type_descriptor) continue;
                if (mbr.optional && !optional_member_encoded(spec, i, src)) {
                    if (debug_flags() & DBG_BER_WRITE)
                        std::fprintf(stderr, "[BER-WRITE] %s.%s absent (optional)\n",
                                     def.name, mbr.name);
                    continue;
                }
                if (mbr.is_default_equal && mbr.is_default_equal(src)) {
                    if (debug_flags() & DBG_BER_WRITE)
                        std::fprintf(stderr, "[BER-WRITE] %s.%s suppressed (== DEFAULT)\n",
                                     def.name, mbr.name);
                    continue;
                }
                if (!mbr.optional && mbr.optional_ops && !mbr.optional_ops.is_present(src)) {
                    std::fprintf(stderr, "BerCodec: mandatory member '%s.%s' is null (not filled)\n",
                                 def.name, mbr.name);
                    return;
                }
                const Asn1Object* mptr = mbr.optional_ops.member_ptr(src, mbr.offset);
                const auto& mdef = *mbr.type_descriptor;
                ValidatePathScope _vps{mbr.name};

                if (mbr.tag_is_override) {
                    if (mbr.is_explicit) {
                        Tag exp_tag{mbr.tag.cls, mbr.tag.number, true};
                        if (debug_flags() & DBG_BER_WRITE)
                            std::fprintf(stderr, "[BER-WRITE] %s.%s tag=C%u EXPLICIT\n",
                                         def.name, mbr.name, mbr.tag.number);
                        ber_encode_explicit_tagged(codec, inner, exp_tag, mdef, mptr);
                    } else {
                        ber_encode_implicit_tagged(codec, inner, mbr.tag.cls, mbr.tag.number, mdef, mptr,
                                                   def.name, mbr.name);
                    }
                } else {
                    // Untagged member, or a bare type reference whose tag is
                    // merely descriptive of the referenced type's own tag
                    // (X.680 §30.1/30.3 — no TaggedType construction on this
                    // member itself): delegate to the type's own encode,
                    // which already knows how to write its own tag/wrap.
                    if (debug_flags() & DBG_BER_WRITE)
                        std::fprintf(stderr, "[BER-WRITE] %s.%s untagged type=%s\n",
                                     def.name, mbr.name, mdef.name);
                    BerEncodeStream ms{inner};
                    codec.encode(ms, mdef, mptr);
                }
            }
        });
    }
    /// @brief Read one TLV, check it carries \c def.tag (SEQUENCE/SET, or
    ///        the tag of a type assignment), decode its members.
    /// @see X.690 §8.9/§8.11 — SEQUENCE / SET.
    DecodeResult decode(const BerCodec& codec, BerReader& r,
                        const TypeDescriptor& def, Asn1Object* dest) const override {
        auto tlv = r.read_tlv();
        if (!tlv) return decode_err(tlv.error());
        if (tlv->tag != def.tag)
            return decode_err(DecodeError(std::string("wrong tag for ") + def.name));
        return decode_body(codec, r.sub(tlv->value), def, dest);
    }
    DecodeResult decode_value(const BerCodec& codec, BerReader& content,
                              const TypeDescriptor& def, Asn1Object* dest) const override {
        return decode_body(codec, content, def, dest);
    }
private:
    /// @brief True when a TLV with tag \p t belongs to SET member \p mbr:
    ///        its own tag, or for an untagged CHOICE member (tag universal 0)
    ///        one of the CHOICE's alternative tags.
    static bool set_member_matches(const MemberDescriptor& mbr, Tag t) {
        if (mbr.type_descriptor && mbr.type_descriptor->choice_spec &&
            mbr.tag.cls == TagClass::Universal && mbr.tag.number == 0) {
            const auto& cspec = *mbr.type_descriptor->choice_spec;
            if (cspec.ber_tags && cspec.ber_tag_count > 0) {
                for (int j = 0; j < cspec.ber_tag_count; ++j)
                    if (t.cls == cspec.ber_tags[j].tag.cls && t.number == cspec.ber_tags[j].tag.number)
                        return true;
                return false;
            }
            for (int j = 0; j < cspec.count; ++j)
                if (t.cls == cspec.alternatives[j].tag.cls && t.number == cspec.alternatives[j].tag.number)
                    return true;
            return false;
        }
        return t.cls == mbr.tag.cls && t.number == mbr.tag.number;
    }

    /// @brief Copies a SET's component TLVs into member-table order, so the
    ///        sequential walk in decode_body() can decode them. BER allows
    ///        SET components in any order (X.690 §8.11.2); the table holds
    ///        them in canonical tag order (X.680 §8.6). A TLV matching no
    ///        member (an unknown extension addition) goes last. Each
    ///        component occurs at most once (X.690 §8.11.1), so a second
    ///        TLV for a member already seen is an error, whether or not the
    ///        SET is extensible.
    /// @param def   The SET's descriptor (its name goes into the error).
    /// @param scan  Reader over the SET's contents.
    /// @return The reordered TLV bytes, or the read or duplicate error.
    static Expected<std::vector<uint8_t>, DecodeError> set_in_table_order(const TypeDescriptor& def,
                                                                         BerReader scan) {
        const auto& spec = *def.sequence_spec;
        std::vector<std::span<const uint8_t>> slot(static_cast<std::size_t>(spec.count));
        std::vector<std::span<const uint8_t>> unmatched;
        while (!scan.at_end()) {
            auto rest = scan.peek(scan.remaining());
            std::size_t p0 = scan.pos();
            Tag t = scan.peek_tag();
            auto tlv = scan.read_tlv();
            if (!tlv) return make_unexpected<std::vector<uint8_t>, DecodeError>(tlv.error());
            auto raw = rest.subspan(0, scan.pos() - p0);
            bool placed = false;
            for (int i = 0; i < spec.count && !placed; ++i) {
                if (!set_member_matches(spec.members[i], t)) continue;
                if (!slot[i].empty())
                    return make_unexpected<std::vector<uint8_t>, DecodeError>(DecodeError(
                        std::string("duplicate component '") + spec.members[i].name + "' in SET " + def.name));
                slot[i] = raw;
                placed = true;
            }
            if (!placed) unmatched.push_back(raw);
        }
        std::vector<uint8_t> out;
        for (const auto& r : slot) out.insert(out.end(), r.begin(), r.end());
        for (const auto& r : unmatched) out.insert(out.end(), r.begin(), r.end());
        return out;
    }

    static DecodeResult decode_body(const BerCodec& codec, BerReader inner,
                                    const TypeDescriptor& def, Asn1Object* dest) {
        const auto& spec = *def.sequence_spec;
        std::vector<uint8_t> set_buf;
        if (spec.is_set) {
            auto ordered = set_in_table_order(def, inner);
            if (!ordered) return decode_err(ordered.error());
            set_buf = std::move(*ordered);
            inner = inner.sub(std::span<const uint8_t>{set_buf.data(), set_buf.size()});
        }
        for (int i = 0; i < spec.count; ++i) {
            const auto& mbr = spec.members[i];
            if (!mbr.type_descriptor) {
                if (mbr.optional && mbr.tag.cls == TagClass::Context) {
                    Tag pt = inner.peek_tag();
                    if (!inner.at_end() && pt.cls == mbr.tag.cls && pt.number == mbr.tag.number) {
                        auto skip = inner.read_tlv();
                        if (!skip) return decode_err(skip.error());
                    }
                }
                continue;
            }
            if (mbr.optional) {
                Tag pt = inner.peek_tag();
                bool present;
                if (inner.at_end()) {
                    present = false;
                } else if (mbr.type_descriptor->choice_spec
                           && mbr.tag.cls == TagClass::Universal
                           && mbr.tag.number == 0) {
                    const auto& cspec = *mbr.type_descriptor->choice_spec;
                    present = false;
                    if (cspec.ber_tags && cspec.ber_tag_count > 0) {
                        for (int j = 0; j < cspec.ber_tag_count; ++j) {
                            if (pt.cls == cspec.ber_tags[j].tag.cls
                                && pt.number == cspec.ber_tags[j].tag.number) {
                                present = true; break;
                            }
                        }
                    } else {
                        for (int j = 0; j < cspec.count; ++j) {
                            if (pt.cls == cspec.alternatives[j].tag.cls
                                && pt.number == cspec.alternatives[j].tag.number) {
                                present = true; break;
                            }
                        }
                    }
                } else {
                    present = pt.cls == mbr.tag.cls && pt.number == mbr.tag.number;
                }
                mbr.optional_ops.set_present(dest, present);
                if (!present) {
                    if (mbr.set_default) mbr.set_default(dest);
                    continue;
                }
            }
            Asn1Object* mptr = mbr.optional_ops.member_ptr(dest, mbr.offset);
            const auto& mdef = *mbr.type_descriptor;
            ValidatePathScope _vps{mbr.name};

            if (mbr.tag_is_override) {
                auto outer = inner.read_tlv();
                if (!outer) return decode_err(outer.error());
                if (outer->tag.cls != mbr.tag.cls || outer->tag.number != mbr.tag.number) {
                    // Mandatory members have no presence check to piggyback a
                    // tag check on (unlike the optional-member branch above);
                    // without this, a non-conformant/corrupted encoder that
                    // put a different member's TLV here (X.690 §8.9 requires
                    // declared order) would decode silently — worst case for
                    // an IMPLICIT member, since the outer tag is consumed and
                    // there's no natural tag left downstream to catch it.
                    return decode_err(DecodeError(std::string("wrong tag for ") + def.name + "." + mbr.name));
                }
                if (mbr.is_explicit) {
                    if (debug_flags() & DBG_BER_SEQ)
                        std::fprintf(stderr,
                            "[SEQ-EXPL] %s.%s outer_tag=cls%d.num%u outer_val[0]=%02x\n",
                            def.name, mbr.name, (int)outer->tag.cls, outer->tag.number,
                            outer->value.empty() ? 0xff : (unsigned)outer->value[0]);
                    BerReader inner2 = inner.sub(outer->value);
                    BerDecodeStream ms{inner2};
                    auto ok = codec.decode(ms, mdef, mptr);
                    if (!ok) return ok;
                } else {
                    BerReader content = inner.sub(outer->value);
                    auto ok = codec.decode_value(content, mdef, mptr, outer->tag.constructed);
                    if (!ok) return ok;
                }
            } else {
                // Untagged member, or a bare type reference whose tag is
                // merely descriptive (see the matching encode-side comment
                // above) — delegate to the type's own decode, which reads
                // and unwraps its own tag itself.
                BerDecodeStream ms{inner};
                auto ok = codec.decode(ms, mdef, mptr);
                if (!ok) return ok;
            }
        }
        if (def.has_contained) {
            std::string err;
            if (!decode_contained_members(def, dest, ContainedEncoding::Ber, inner.depth(),
                                          inner.contained(), err))
                return decode_err(DecodeError(std::string(def.name) + "." + err));
        }
        return decode_ok();
    }
};

struct ChoiceBerHandler final : IBerTypeHandler {
    /// @brief Encode the selected alternative of a CHOICE (X.690 §8.13).
    ///        An alternative of a newer schema version is an unsupported
    ///        extension (X.680 §52.1) and fails the encode, as does no selection.
    void encode(const BerCodec& codec, BerWriter& w,
                const TypeDescriptor& def, const Asn1Object* src) const override {
        const auto& spec = *def.choice_spec;
        const ChoiceInterface* ch = static_cast<const ChoiceInterface*>(src);
        int idx = ch->_present;
        if (auto ext = ch->unknown_extension(); idx <= 0 && ext) {
            // An unsupported extension (X.680 §52.1).
            w.set_encode_failed(choice_unknown_encode_error(def.name, *ext, "BER").c_str());
            return;
        }
        if (idx <= 0 || idx > spec.count) {
            if (debug_flags() & DBG_BER_WRITE)
                std::fprintf(stderr, "[BER-WRITE] %s CHOICE idx=%d out of range (count=%d)\n",
                             def.name, idx, spec.count);
            std::string reason = std::string("CHOICE ") + def.name + ": no alternative selected";
            w.set_encode_failed(reason.c_str());
            return;
        }
        const auto& alt = spec.alternatives[idx - 1];
        if (!alt.type_descriptor) { w.set_encode_failed((std::string("CHOICE ") + def.name + ": alternative " + alt.name + " has no codec").c_str()); return; }
        const Asn1Object* mptr = alt.get_const_fn(const_cast<Asn1Object*>(src));
        const auto& mdef = *alt.type_descriptor;
        ValidatePathScope _vps{alt.name};

        if (alt.tag_is_override) {
            if (alt.is_explicit) {
                Tag exp_tag{alt.tag.cls, alt.tag.number, true};
                if (debug_flags() & DBG_BER_WRITE)
                    std::fprintf(stderr, "[BER-WRITE] %s CHOICE alt[%d]=%s tag=C%u EXPLICIT\n",
                                 def.name, idx - 1, alt.name, alt.tag.number);
                ber_encode_explicit_tagged(codec, w, exp_tag, mdef, mptr);
            } else {
                ber_encode_implicit_tagged(codec, w, alt.tag.cls, alt.tag.number, mdef, mptr,
                                           def.name, alt.name);
            }
        } else {
            if (debug_flags() & DBG_BER_WRITE)
                std::fprintf(stderr, "[BER-WRITE] %s CHOICE alt[%d]=%s untagged type=%s\n",
                             def.name, idx - 1, alt.name, mdef.name);
            BerEncodeStream ms{w};
            codec.encode(ms, mdef, mptr);
        }
    }
    /// @brief Decode a CHOICE (X.690 §8.13): match the next tag to an
    ///        alternative (tag index, dispatch table, or linear scan), select
    ///        it with emplace_alt and decode into it. A failing alternative
    ///        stays selected with a partial value, so _present always names
    ///        the storage's type; an unknown tag on an extensible CHOICE is kept
    ///        as an unknown extension.
    DecodeResult decode(const BerCodec& codec, BerReader& r,
                        const TypeDescriptor& def, Asn1Object* dest) const override {
        auto ok = decode_alternative(codec, r, def, dest);
        if (!ok || !def.has_contained) return ok;
        std::string err;
        if (!decode_contained_alternative(def, dest, ContainedEncoding::Ber, r.depth(),
                                          r.contained(), err))
            return decode_err(DecodeError(std::string(def.name) + "." + err));
        return ok;
    }
    /// @brief Select and decode the CHOICE alternative named by the next tag.
    /// @see X.690 §8.13
    DecodeResult decode_alternative(const BerCodec& codec, BerReader& r,
                                    const TypeDescriptor& def, Asn1Object* dest) const {
        const auto& spec = *def.choice_spec;
        ChoiceInterface* ch = static_cast<ChoiceInterface*>(dest);
        Tag peek = r.peek_tag();

        if (spec.tag_index && peek.cls == TagClass::Context) {
            int rel = (int)peek.number - spec.tag_index_base;
            int matched = (rel >= 0 && rel < spec.tag_index_size) ? spec.tag_index[rel] : -1;
            if (matched >= 0) {
                const auto& alt = spec.alternatives[matched];
                if (ch->_present != matched + 1) {
                    ch->emplace_alt(alt, matched + 1);
                }
                Asn1Object* mptr = alt.get_mut_fn(ch);
                const auto& mdef = *alt.type_descriptor;
                ValidatePathScope _vps{alt.name};
                DecodeResult ok = decode_ok();
                if (alt.tag_is_override) {
                    auto outer = r.read_tlv();
                    if (!outer) return decode_err(outer.error());
                    if (alt.is_explicit) {
                        BerReader inner2 = r.sub(outer->value);
                        BerDecodeStream ms{inner2};
                        ok = codec.decode(ms, mdef, mptr);
                    } else {
                        BerReader content = r.sub(outer->value);
                        ok = codec.decode_value(content, mdef, mptr, outer->tag.constructed);
                    }
                } else {
                    BerDecodeStream ms{r};
                    ok = codec.decode(ms, mdef, mptr);
                }
                if (!ok) return ok;
                return decode_ok();
            }
            goto no_match;
        }

        if (spec.ber_tags) {
            int matched = -1;
            for (int j = 0; j < spec.ber_tag_count; ++j) {
                if (peek.cls == spec.ber_tags[j].tag.cls &&
                    peek.number == spec.ber_tags[j].tag.number) {
                    matched = spec.ber_tags[j].alt_index;
                    break;
                }
            }
            if (matched >= 0) {
                const auto& alt = spec.alternatives[matched];
                if (ch->_present != matched + 1) {
                    ch->emplace_alt(alt, matched + 1);
                }
                Asn1Object* mptr = alt.get_mut_fn(ch);
                const auto& mdef = *alt.type_descriptor;
                ValidatePathScope _vps{alt.name};
                DecodeResult ok = decode_ok();
                if (alt.tag_is_override) {
                    auto outer = r.read_tlv();
                    if (!outer) return decode_err(outer.error());
                    if (alt.is_explicit) {
                        BerReader inner2 = r.sub(outer->value);
                        BerDecodeStream ms{inner2};
                        ok = codec.decode(ms, mdef, mptr);
                    } else {
                        BerReader content = r.sub(outer->value);
                        ok = codec.decode_value(content, mdef, mptr, outer->tag.constructed);
                    }
                } else {
                    BerDecodeStream ms{r};
                    ok = codec.decode(ms, mdef, mptr);
                }
                if (!ok) return ok;
                return decode_ok();
            }
            goto no_match;
        }

        for (int i = 0; i < spec.count; ++i) {
            const auto& alt = spec.alternatives[i];
            if (!alt.type_descriptor) continue;
            if (peek.cls != alt.tag.cls || peek.number != alt.tag.number) continue;
            if (ch->_present != i + 1) {
                ch->emplace_alt(alt, i + 1);
            }
            Asn1Object* mptr = alt.get_mut_fn(ch);
            const auto& mdef = *alt.type_descriptor;
            ValidatePathScope _vps{alt.name};
            DecodeResult ok = decode_ok();
            if (alt.tag_is_override) {
                auto outer = r.read_tlv();
                if (!outer) return decode_err(outer.error());
                if (alt.is_explicit) {
                    BerReader inner2 = r.sub(outer->value);
                    BerDecodeStream ms{inner2};
                    ok = codec.decode(ms, mdef, mptr);
                } else {
                    BerReader content = r.sub(outer->value);
                    ok = codec.decode_value(content, mdef, mptr, outer->tag.constructed);
                }
            } else {
                BerDecodeStream ms{r};
                ok = codec.decode(ms, mdef, mptr);
            }
            if (!ok) return ok;
            return decode_ok();
        }

        no_match:
        if (spec.ext_at >= 0) {
            if (debug_flags() & DBG_BER_CHOICE)
                std::fprintf(stderr,
                    "[CHOICE-EXT-KEEP] %s: unknown extension cls=%d num=%u — kept\n",
                    def.name, (int)peek.cls, peek.number);
            if (detail::trace_unknown_kept())
                std::fprintf(stderr, "[UNKNOWN-EXT-KEEP] BER %s: CHOICE alternative tag cls=%d num=%u — kept\n",
                             def.name, (int)peek.cls, peek.number);
            auto unknown = r.read_tlv();
            if (!unknown) return decode_err(unknown.error());
            detail::RuntimeAccess::set_ber(*ch, unknown->tag, unknown->value);
            return decode_ok();
        }
        if (debug_flags() & DBG_BER_CHOICE) {
            std::fprintf(stderr, "[CHOICE-MISS] %s: peek cls=%d num=%u; alternatives:",
                def.name, (int)peek.cls, peek.number);
            for (int i = 0; i < spec.count; ++i)
                std::fprintf(stderr, " [%d]%u",
                    (int)spec.alternatives[i].tag.cls, spec.alternatives[i].tag.number);
            std::fprintf(stderr, "\n");
        }
        return decode_err(DecodeError(
            std::string("BerCodec: no matching CHOICE alternative for ") + def.name));
    }
    DecodeResult decode_value(const BerCodec& codec, BerReader& content,
                              const TypeDescriptor& def, Asn1Object* dest) const override {
        return decode(codec, content, def, dest);
    }
};

// ---------------------------------------------------------------------------
// Singletons — one per handler class, const and globally alive

static const ErrorBerHandler       s_error;
static const BooleanBerHandler     s_boolean;
static const IntegerBerHandler     s_integer;
static const UIntegerBerHandler    s_uinteger;
static const NullBerHandler        s_null;
static const RealBerHandler        s_real;
static const BitStringBerHandler   s_bitstring;
static const OctetStringBerHandler s_octetstring;
static const ContainedBerHandler    s_contained;
static const OidBerHandler         s_oid;
static const RelOidBerHandler      s_reloid;
static const UtcTimeBerHandler     s_utctime;
static const GenTimeBerHandler     s_gentime;
static const AsnStringBerHandler   s_string;
static const AnyBerHandler         s_any;
static const EnumeratedBerHandler  s_enumerated;
static const SeqOfBerHandler       s_seqof;
static const SequenceBerHandler    s_sequence;
static const ChoiceBerHandler      s_choice;

} // anonymous namespace

// Named handler references — used by generated .cpp files via BerHandlers.hpp.
const IBerTypeHandler& ber_any_handler        = s_any;
const IBerTypeHandler& ber_boolean_handler    = s_boolean;
const IBerTypeHandler& ber_integer_handler    = s_integer;
const IBerTypeHandler& ber_uinteger_handler   = s_uinteger;
const IBerTypeHandler& ber_null_handler       = s_null;
const IBerTypeHandler& ber_real_handler       = s_real;
const IBerTypeHandler& ber_bitstring_handler  = s_bitstring;
const IBerTypeHandler& ber_octetstring_handler= s_octetstring;
const IBerTypeHandler& ber_contained_handler   = s_contained;
const IBerTypeHandler& ber_oid_handler        = s_oid;
const IBerTypeHandler& ber_reloid_handler     = s_reloid;
const IBerTypeHandler& ber_utctime_handler    = s_utctime;
const IBerTypeHandler& ber_gentime_handler    = s_gentime;
const IBerTypeHandler& ber_string_handler     = s_string;
const IBerTypeHandler& ber_enumerated_handler = s_enumerated;
const IBerTypeHandler& ber_seqof_handler      = s_seqof;
const IBerTypeHandler& ber_sequence_handler   = s_sequence;
const IBerTypeHandler& ber_choice_handler     = s_choice;

// ---------------------------------------------------------------------------
// IBerTypeHandler default decode_value — re-tag and call decode()
// Defined outside anonymous namespace; needs BerWriter/BerReader.

DecodeResult IBerTypeHandler::decode_value(const BerCodec& codec,
                                            BerReader& content,
                                            const TypeDescriptor& def,
                                            Asn1Object* dest) const {
    auto value = content.rest();
    std::vector<uint8_t> retagged;
    { BerWriter bw{retagged}; bw.write_tag(def.tag); bw.write_length(value.size()); }
    retagged.insert(retagged.end(), value.begin(), value.end());
    BerReader r = content.sub(retagged);
    BerDecodeStream s{r};
    return codec.decode(s, def, dest);
}

/// @brief The handler BerCodec runs for \p def: its own direct handler, or
///        the error handler when it has none, so encode reports failure and
///        decode returns an error instead of dereferencing null.
static const IBerTypeHandler& ber_handler_of(const TypeDescriptor& def) {
    return def.ber_handler ? *def.ber_handler : s_error;
}

// ---------------------------------------------------------------------------
// Dispatch tables

const IBerTypeHandler* const BerCodec::comp_dispatch_[6] = {
    &s_error,      // [0] Primitive — routed to prim_dispatch_, never lands here
    &s_any,        // [1] Any
    &s_enumerated, // [2] Enumerated
    &s_sequence,   // [3] Sequence / SET
    &s_choice,     // [4] Choice
    &s_seqof,      // [5] SeqOf / SET OF
};

const IBerTypeHandler* const BerCodec::prim_dispatch_[32] = {
    &s_error,      // [ 0] EndOfContents
    &s_boolean,    // [ 1] Boolean
    &s_integer,    // [ 2] Integer
    &s_bitstring,  // [ 3] BitString
    &s_octetstring,// [ 4] OctetString  (ANY has TypeKind::Any → comp_dispatch_)
    &s_null,       // [ 5] Null
    &s_oid,        // [ 6] OID
    &s_string,     // [ 7] ObjectDescriptor
    &s_error,      // [ 8] External
    &s_real,       // [ 9] Real
    &s_error,      // [10] Enumerated   — TypeKind::Enumerated → comp_dispatch_
    &s_error,      // [11] EmbeddedPdv
    &s_string,     // [12] Utf8String
    &s_reloid,     // [13] RelativeOid
    &s_error,      // [14] (unassigned)
    &s_error,      // [15] (unassigned)
    &s_error,      // [16] Sequence     — TypeKind::Sequence → comp_dispatch_
    &s_error,      // [17] Set          — TypeKind::Sequence → comp_dispatch_
    &s_string,     // [18] NumericString
    &s_string,     // [19] PrintableString
    &s_string,     // [20] T61String
    &s_string,     // [21] VideotexString
    &s_string,     // [22] Ia5String
    &s_utctime,    // [23] UtcTime
    &s_gentime,    // [24] GeneralizedTime
    &s_string,     // [25] GraphicString
    &s_string,     // [26] VisibleString
    &s_string,     // [27] GeneralString
    &s_string,     // [28] UniversalString
    &s_error,      // [29] CharacterString
    &s_string,     // [30] BmpString
    &s_error,      // [31] LongForm
};

// ---------------------------------------------------------------------------
// BerCodec public entry points

void BerCodec::encode(IEncodeStream& dst,
                      const TypeDescriptor& def,
                      const Asn1Object* src) const
{
    validate_on_encode("BER", def, src);
    auto& s = static_cast<BerEncodeStream&>(dst);
    BerWriter& w = s.writer();
    // X.690 §8.14.3 — a type's own top-level EXPLICIT tag wraps a nested
    // TLV using its natural tag; it does not substitute for it the way
    // IMPLICIT does. def.tag is the outer wrapper here;
    // the inner TLV is this same def's own encoding, just with its natural
    // tag (def.natural_tag) instead of the override, and is_explicit
    // cleared so a self-referential def (there are none today, but nothing
    // stops one) can't recurse into this branch a second time.
    if (def.is_explicit) {
        w.write_constructed(def.tag, [&](BerWriter& w2) {
            TypeDescriptor inner = def;
            inner.tag = def.natural_tag;
            inner.is_explicit = false;
            BerEncodeStream ms{w2};
            ber_handler_of(inner).encode(*this, w2, inner, src);
        });
        return;
    }
    ber_handler_of(def).encode(*this, w, def, src);
}

DecodeResult BerCodec::decode(IDecodeStream& src,
                              const TypeDescriptor& def,
                              Asn1Object* dest) const
{
    auto& s = static_cast<BerDecodeStream&>(src);
    BerReader& r = s.reader();
    DecodeDepthGuard depth_guard{r.depth(), def};
    if (depth_guard.exceeded()) return decode_err(DecodeError(DecodeDepthGuard::message(def)));
    DecodeResult res = decode_ok();
    if (def.is_explicit) {
        // Read the outer wrapper TLV (def.tag), then decode its content as
        // this same def's own natural-tag encoding — mirror of the encode
        // side above.
        auto outer = r.read_tlv();
        if (!outer) {
            res = decode_err(outer.error());
        } else if (outer->tag != def.tag) {
            res = decode_err(DecodeError(
                std::string("BerCodec: expected EXPLICIT wrapper tag for ") + def.name));
        } else {
            BerReader inner_r = r.sub(outer->value);
            TypeDescriptor inner = def;
            inner.tag = def.natural_tag;
            inner.is_explicit = false;
            res = ber_handler_of(inner).decode(*this, inner_r, inner, dest);
        }
    } else {
        res = ber_handler_of(def).decode(*this, r, def, dest);
    }

    if (res.has_value()) validate_on_decode("BER", def, dest);
    return res;
}

DecodeResult BerCodec::decode_value(std::span<const uint8_t> value,
                                     const TypeDescriptor& def,
                                     Asn1Object* dest,
                                     bool constructed) const {
    BerReader content{value};
    return decode_value(content, def, dest, constructed);
}

DecodeResult BerCodec::decode_value(BerReader& content,
                                     const TypeDescriptor& def,
                                     Asn1Object* dest,
                                     bool constructed) const {
    DecodeDepthGuard depth_guard{content.depth(), def};
    if (depth_guard.exceeded()) return decode_err(DecodeError(DecodeDepthGuard::message(def)));
    if (def.is_explicit) {
        // An IMPLICIT tag on a type whose own tag is EXPLICIT replaces that
        // outer tag only (X.680 §31.2.7): the contents are the one TLV the
        // EXPLICIT tag wraps, the type's encoding with its natural tag.
        TypeDescriptor inner = def;
        inner.tag = def.natural_tag;
        inner.is_explicit = false;
        auto res = ber_handler_of(inner).decode(*this, content, inner, dest);
        if (res.has_value() && !content.at_end())
            return decode_err(DecodeError(std::string("trailing data after the EXPLICIT-tagged value of ") +
                                          def.name, content.pos()));
        if (res.has_value()) validate_on_decode("BER", def, dest);
        return res;
    }
    const auto& h = ber_handler_of(def);
    if (constructed && h.form() == BerForm::Primitive)
        return decode_err(DecodeError(std::string("constructed encoding of primitive type ") + def.name, content.pos()));
    auto res = constructed && h.joins_segments() ? h.decode_constructed_value(*this, content, def, dest)
                                                 : h.decode_value(*this, content, def, dest);
    if (res.has_value()) validate_on_decode("BER", def, dest);
    return res;
}

} // namespace asn1
