#include <asn1cpp/codec/RandomFiller.hpp>
#include <asn1cpp/ChoiceInterface.hpp>
#include <asn1cpp/EnumValue.hpp>
#include "RuntimeAccess.hpp"
#include <asn1cpp/codec/Alphabets.hpp>
#include <asn1cpp/Validate.hpp>
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <limits>
#include <vector>
#include <asn1cpp/types/Integer.hpp>
#include <asn1cpp/types/Boolean.hpp>
#include <asn1cpp/types/OctetString.hpp>
#include <asn1cpp/types/BitString.hpp>
#include <asn1cpp/types/Real.hpp>
#include <asn1cpp/types/Oid.hpp>
#include <asn1cpp/types/Time.hpp>
#include <asn1cpp/types/Strings.hpp>
#include <asn1cpp/codec/BerWriter.hpp>
#include <asn1cpp/codec/ContainedDecoders.hpp>

namespace asn1 {

RandomFiller::RandomFiller(std::mt19937& rng, FillConfig cfg)
    : rng_(rng), cfg_(cfg) {}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

bool RandomFiller::coin(double p) {
    return std::bernoulli_distribution{p}(rng_);
}

int RandomFiller::rand_int(int lo, int hi) {
    return std::uniform_int_distribution<int>{lo, hi}(rng_);
}

/// @brief Effective [lo, hi] sampling range for a SIZE-constrained primitive.
///        Bounds come straight from Constraints when SIZE_CONSTRAINED is set;
///        a SIZE(lb..MAX) (SIZE_LOWER_BOUND) keeps its lower bound and samples
///        up to the default span above it. Capped at 65536 so absurd
///        schema-level bounds (e.g. SIZE(0..2^32-1)) don't drive gigabyte
///        allocations.
/// @param c        The type's Constraints.
/// @param dflt_lo  Lower length when the type has no SIZE.
/// @param dflt_hi  Upper length when the type has no SIZE.
/// @return The inclusive length range to sample from.
/// @see X.680 §51.5.
static std::pair<int,int> size_range(const Constraints& c,
                                     int dflt_lo, int dflt_hi) {
    constexpr int64_t CAP = 65536;
    int lo = dflt_lo, hi = dflt_hi;
    if (c.flags & Constraints::SIZE_CONSTRAINED) {
        int64_t clo = c.size_lower, chi = c.size_upper;
        if (clo >= 0) lo = static_cast<int>(std::min(clo, CAP));
        if (chi >= 0) hi = static_cast<int>(std::min(chi, CAP));
        if (lo > hi)  hi = lo;
    } else if ((c.flags & Constraints::SIZE_LOWER_BOUND) && c.size_lower > 0) {
        lo = static_cast<int>(std::min(c.size_lower, CAP));
        hi = static_cast<int>(std::min<int64_t>(CAP, int64_t{lo} + (dflt_hi - dflt_lo)));
    }
    return {lo, hi};
}

/// @brief Widened length range for the out-of-spec sampling path: the SIZE
///        bounds plus a constraint-relative margin, so samples fall on both
///        sides of each bound. For SIZE(lb..MAX) only the lower bound has a
///        side to miss.
/// @param c    The type's Constraints.
/// @param cap  Largest length to draw.
/// @param lo   Receives the smallest length to draw.
/// @param hi   Receives the largest length to draw.
/// @return true with the range in \p lo / \p hi, or false when the type has
///         no SIZE to widen.
static bool loose_size_range(const Constraints& c, int64_t cap, int64_t& lo, int64_t& hi) {
    if (c.flags & Constraints::SIZE_CONSTRAINED) {
        int64_t span = c.size_upper - c.size_lower;
        int64_t margin = std::max<int64_t>(2, span / 4 + 2);
        lo = std::max<int64_t>(0, c.size_lower - margin);
        hi = std::min<int64_t>(cap, c.size_upper + margin);
    } else if (c.flags & Constraints::SIZE_LOWER_BOUND) {
        int64_t margin = std::max<int64_t>(2, std::min<int64_t>(c.size_lower, 64) / 4 + 2);
        lo = std::max<int64_t>(0, c.size_lower - margin);
        hi = std::min<int64_t>(std::max(cap, c.size_lower), c.size_lower + margin);
    } else {
        return false;
    }
    if (lo > hi) lo = hi;
    return true;
}

std::string RandomFiller::random_printable(int len) {
    return random_from_alphabet(DEFAULT_STRING_ALPHABET, len);
}

std::string RandomFiller::random_from_alphabet(std::string_view alpha, int len) {
    std::uniform_int_distribution<int> pick{0, static_cast<int>(alpha.size()) - 1};
    std::string s;
    s.reserve(len);
    for (int i = 0; i < len; ++i)
        s += alpha[pick(rng_)];
    return s;
}

// Free function (not a RandomFiller member) so resize_in_place — a static
// function with its own std::mt19937& rather than a RandomFiller instance
// (see its own doc) — can share it instead of duplicating the surrogate-
// exclusion/BMP-clamp logic.
static std::string gen_wide_chars(int unit_bytes, int len, std::mt19937& rng) {
    // BmpString (2 bytes/char) is BMP-only: 0x0000-0xFFFF excluding the
    // UTF-16 surrogate range (X.680 §41 — BMPString has no surrogate
    // pairs, unlike UTF-16 proper). UniversalString (4 bytes/char) covers
    // the full Unicode scalar-value range 0x0-0x10FFFF, same surrogate
    // exclusion (a surrogate code point has no defined XML/XER text
    // representation on its own either way).
    const uint32_t max_cp = (unit_bytes == 2) ? 0xFFFF : 0x10FFFF;
    std::uniform_int_distribution<uint32_t> pick{0x20, max_cp};
    std::string s;
    s.reserve(static_cast<std::size_t>(len) * unit_bytes);
    for (int i = 0; i < len; ++i) {
        uint32_t cp;
        do { cp = pick(rng); } while (cp >= 0xD800 && cp <= 0xDFFF);
        for (int b = unit_bytes - 1; b >= 0; --b)
            s += static_cast<char>(static_cast<uint8_t>((cp >> (8 * b)) & 0xFF));
    }
    return s;
}

std::string RandomFiller::random_wide_chars(int unit_bytes, int len) {
    return gen_wide_chars(unit_bytes, len, rng_);
}

// ---------------------------------------------------------------------------
// top-level dispatch
// ---------------------------------------------------------------------------

bool RandomFiller::fill(Asn1Object* obj, const TypeDescriptor& def, int depth, bool mandatory) {
    if (depth > 1000) return false;                       // absolute safety — catches recursive mandatory cycles
    if (!mandatory && depth > cfg_.max_depth) return false; // soft limit — only skips optional paths

    if (def.contained) return fill_contained(obj, def, depth, mandatory);
    if (def.is_any) {
        // Encode a small random INTEGER as the raw ANY bytes.
        // ANY is stored as OctetString in the runtime.
        std::vector<uint8_t> buf;
        BerWriter w{buf};
        int64_t v = std::uniform_int_distribution<int64_t>{-127, 127}(rng_);
        Integer iv{v};
        BerTraits<Integer>::encode(w, iv);
        static_cast<OctetString*>(obj)->set(std::move(buf));
        return true;
    }
    if (def.enum_spec)     { fill_enum(obj, *def.enum_spec); return true; }
    if (def.sequence_spec) return fill_sequence(obj, *def.sequence_spec, depth);
    if (def.choice_spec)   return fill_choice  (obj, *def.choice_spec,   depth);
    if (def.seq_of_spec)   return fill_seq_of  (obj, *def.seq_of_spec,   depth);
    bool ok = try_fill_primitive(obj, def);
    // A NamedBitList value is generated in the form PER transmits (X.691
    // §15.3), so every codec round trip reproduces it bit for bit.
    if (def.constraints.flags & Constraints::NAMED_BITS)
        static_cast<BitString*>(obj)->normalize_named_bits(def.constraints);
    return ok;
}

// Rewrite obj as a fresh random value of exactly `len` units (bytes for
// OctetString, bits for BitString, chars for the string family). Returns
// false for non-resizable primitives. Used by try_fill_primitive's SIZE
// nudge path so we adjust the produced object directly instead of mutating
// constraints to coerce fill_primitive into a target length.
static bool resize_in_place(Asn1Object* obj, const TypeDescriptor& def,
                            std::size_t len, std::mt19937& rng) {
    if (builtin_tag(def).number == 0) return false;  // no builtin type known
    auto rand_byte = [&]{
        return static_cast<uint8_t>(std::uniform_int_distribution<int>{0, 255}(rng));
    };
    auto rand_char = [&]{
        static constexpr std::string_view chars =
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 ";
        return chars[std::uniform_int_distribution<int>{
            0, static_cast<int>(chars.size()) - 1}(rng)];
    };

    switch (builtin_tag(def).number) {
    case UniversalTag::OctetString: {
        std::vector<uint8_t> v(len);
        for (auto& b : v) b = rand_byte();
        static_cast<OctetString*>(obj)->set(std::move(v));
        return true;
    }
    case UniversalTag::BitString: {
        std::size_t bytes = (len + 7) / 8;
        std::vector<uint8_t> v(bytes);
        for (auto& b : v) b = rand_byte();
        uint8_t unused = bytes > 0
            ? static_cast<uint8_t>(bytes * 8 - len) : 0;
        if (!v.empty() && unused > 0)
            v.back() &= static_cast<uint8_t>(0xFF << unused);
        static_cast<BitString*>(obj)->set(std::move(v), unused);
        return true;
    }
    // Fixed-width wide-char code units (see gen_wide_chars's own doc) — len
    // here is character count, same unit the caller (try_fill_primitive's
    // SIZE-nudge path) derives from size_lower/size_upper for every string
    // kind alike.
    case UniversalTag::UniversalString:
    case UniversalTag::BmpString: {
        int unit_bytes = (builtin_tag(def).number == UniversalTag::BmpString) ? 2 : 4;
        static_cast<AsnStringBase*>(obj)->str().assign(
            gen_wide_chars(unit_bytes, static_cast<int>(len), rng));
        return true;
    }
    case UniversalTag::Utf8String:
    case UniversalTag::NumericString:
    case UniversalTag::PrintableString:
    case UniversalTag::T61String:
    case UniversalTag::VideotexString:
    case UniversalTag::Ia5String:
    case UniversalTag::GraphicString:
    case UniversalTag::VisibleString:
    case UniversalTag::GeneralString:
    case UniversalTag::ObjectDescriptor: {
        std::string s;
        s.reserve(len);
        for (std::size_t i = 0; i < len; ++i) s += rand_char();
        static_cast<AsnStringBase*>(obj)->str().assign(s);
        return true;
    }
    default:
        return false;
    }
}

// Sample a primitive from a *widened* version of its constraint envelope so
// the resulting value lands out-of-spec a fair fraction of the time, but
// occasionally still in-spec. Mirrors fill_primitive's structure with each
// per-type sampling range expanded by a constraint-relative margin.
//
// Returns true if widening was applicable (caller skips validation/retry);
// false for primitives without a checkable constraint (caller falls through
// to the strict in-spec path).
static bool fill_primitive_loose(Asn1Object* obj, const TypeDescriptor& def,
                                 std::mt19937& rng) {
    if (builtin_tag(def).number == 0) return false;  // no builtin type known
    const auto& c = def.constraints;
    auto rand_byte = [&]{ return static_cast<uint8_t>(
        std::uniform_int_distribution<int>{0, 255}(rng)); };

    switch (builtin_tag(def).number) {
    case UniversalTag::Integer: {
        int64_t lo, hi;
        if (c.flags & Constraints::CONSTRAINED) {
            int64_t span = c.upper_bound - c.lower_bound;
            int64_t margin = std::max<int64_t>(2, span / 4 + 5);
            lo = (c.lower_bound > std::numeric_limits<int64_t>::min() + margin)
                     ? c.lower_bound - margin : c.lower_bound;
            hi = (c.upper_bound < std::numeric_limits<int64_t>::max() - margin)
                     ? c.upper_bound + margin : c.upper_bound;
        } else if (c.flags & Constraints::SEMI_CONSTRAINED) {
            lo = (c.lower_bound > std::numeric_limits<int64_t>::min() + 100)
                     ? c.lower_bound - 100 : c.lower_bound;
            hi = lo + 2000;
        } else {
            return false;
        }
        if (lo > hi) std::swap(lo, hi);
        int64_t v = std::uniform_int_distribution<int64_t>{lo, hi}(rng);
        static_cast<Integer*>(obj)->set(v);
        return true;
    }
    case UniversalTag::OctetString: {
        int64_t lo, hi;
        if (!loose_size_range(c, 256, lo, hi)) return false;
        int64_t len = std::uniform_int_distribution<int64_t>{lo, hi}(rng);
        std::vector<uint8_t> buf(len);
        for (auto& b : buf) b = rand_byte();
        static_cast<OctetString*>(obj)->set(std::move(buf));
        return true;
    }
    case UniversalTag::BitString: {
        int64_t lo, hi;
        if (!loose_size_range(c, 256, lo, hi)) return false;
        int64_t bits = std::uniform_int_distribution<int64_t>{lo, hi}(rng);
        std::size_t bytes = (bits + 7) / 8;
        std::vector<uint8_t> buf(bytes);
        for (auto& b : buf) b = rand_byte();
        uint8_t unused = bytes > 0
            ? static_cast<uint8_t>(bytes * 8 - bits) : 0;
        if (!buf.empty() && unused > 0)
            buf.back() &= static_cast<uint8_t>(0xFF << unused);
        static_cast<BitString*>(obj)->set(std::move(buf), unused);
        return true;
    }
    case UniversalTag::Utf8String:
    case UniversalTag::NumericString:
    case UniversalTag::PrintableString:
    case UniversalTag::T61String:
    case UniversalTag::VideotexString:
    case UniversalTag::Ia5String:
    case UniversalTag::GraphicString:
    case UniversalTag::VisibleString:
    case UniversalTag::GeneralString:
    case UniversalTag::UniversalString:
    case UniversalTag::BmpString:
    case UniversalTag::ObjectDescriptor: {
        bool alpha_constrained = c.alphabet_bits > 0 && c.alphabet != nullptr;
        int lo, hi;
        if (int64_t llo, lhi; loose_size_range(c, 64, llo, lhi)) {
            lo = static_cast<int>(llo);
            hi = static_cast<int>(lhi);
        } else if (alpha_constrained) {
            lo = 1; hi = 16;
        } else {
            return false;
        }
        int len = std::uniform_int_distribution<int>{lo, hi}(rng);

        // Widened character pool: full printable ASCII regardless of FROM /
        // built-in alphabet. Some chars will be in-spec, some not.
        static constexpr std::string_view pool =
            " !\"#$%&'()*+,-./0123456789:;<=>?@"
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`"
            "abcdefghijklmnopqrstuvwxyz{|}~";
        std::uniform_int_distribution<int> pick{
            0, static_cast<int>(pool.size()) - 1};
        std::string s;
        s.reserve(len);
        for (int i = 0; i < len; ++i) s += pool[pick(rng)];
        static_cast<AsnStringBase*>(obj)->str().assign(s);
        return true;
    }
    default:
        return false;
    }
}

bool RandomFiller::try_fill_primitive(Asn1Object* obj, const TypeDescriptor& def) {
    // Loosened-sampling path: at probability cfg_.invalid_percent / 100 the
    // generator samples from a *widened* range that may overshoot the
    // declared constraint. Some samples land in-spec, some don't — natural
    // distribution rather than always-just-past-the-bound. Validation/retry
    // is skipped so out-of-spec values survive. Unconstrained primitives
    // fall through to the strict in-spec path (no widening possible).
    if (cfg_.invalid_percent > 0.0 && coin(cfg_.invalid_percent / 100.0)) {
        if (fill_primitive_loose(obj, def, rng_))
            return true;
    }

    constexpr int MAX_RETRIES = 16;

    bool is_int = builtin_tag(def) == Tag::universal(UniversalTag::Integer);

    // Integer: distance-tightening loop. Each failure narrows a working
    // descriptor copy's lower/upper bound using validate()'s signed delta:
    //   +delta → value below lower; raise sampling min by delta
    //   -delta → value above upper; lower sampling max by |delta|
    // Working copy converges monotonically toward the valid window.
    if (is_int) {
        // UInteger (uint64_t): validate() returns 0 for SEMI_CONSTRAINED(lo=0),
        // so no retry needed in the common case. For constrained U64, just
        // delegate to fill_primitive directly — practical U64 ranges are large.
        if (def.constraints.int_kind == Constraints::INT_U64) {
            fill_primitive(obj, def);
            return validate(def, obj) == 0;
        }

        TypeDescriptor d = def;
        for (int i = 0; i < MAX_RETRIES; ++i) {
            fill_primitive(obj, d);
            int64_t dist = validate(def, obj);
            if (dist == 0) return true;

            auto& pc = d.constraints;
            int64_t v = static_cast<const Integer*>(obj)->value();
            if (dist > 0) {
                int64_t new_lo = (v <= std::numeric_limits<int64_t>::max() - dist)
                    ? v + dist : std::numeric_limits<int64_t>::max();
                if (!(pc.flags & Constraints::CONSTRAINED) || new_lo > pc.lower_bound)
                    pc.lower_bound = new_lo;
            } else {
                int64_t new_hi = (v >= std::numeric_limits<int64_t>::min() - dist)
                    ? v + dist : std::numeric_limits<int64_t>::min();
                if (!(pc.flags & Constraints::CONSTRAINED) || new_hi < pc.upper_bound)
                    pc.upper_bound = new_hi;
            }
            pc.flags |= Constraints::CONSTRAINED;
            pc.flags &= ~(Constraints::SEMI_CONSTRAINED | Constraints::EXTENSIBLE);
            if (pc.lower_bound > pc.upper_bound) return false;
        }
        return false;
    }

    // Non-integer primitive: one regeneration attempt, then if still invalid
    // resize the produced object directly to a target length derived from
    // validate()'s delta. (current_size + delta) lands exactly on the
    // violated bound; cap at 256 so absurd schema-level bounds like
    // SIZE(0..2^32-1) don't trigger gigabyte allocations.
    fill_primitive(obj, def);
    int64_t dist = validate(def, obj);
    if (dist == 0) return true;

    int64_t target = (dist > 0) ? def.constraints.size_lower
                                : def.constraints.size_upper;
    // A lower bound is kept whatever its size (up to 64K); a too-long value
    // only needs to drop to 256 or below its upper bound.
    if (target < 0)   target = 0;
    if (target > (dist > 0 ? 65536 : 256)) target = (dist > 0 ? 65536 : 256);
    return resize_in_place(obj, def, static_cast<std::size_t>(target), rng_);
}

// ---------------------------------------------------------------------------
// ENUMERATED
// ---------------------------------------------------------------------------

void RandomFiller::fill_enum(Asn1Object* obj, const EnumSpec& spec) {
    // Pick from root values only (extension values may be rejected by parents
    // expecting non-extensible enums). spec.entries is sorted by value for
    // BER/XER binary search, so its first root_count slots are NOT
    // necessarily roots when any extension value sorts before any root.
    // spec.per_value_order is the definition-order array of root values.
    int n = spec.root_count > 0 ? spec.root_count : spec.count;
    if (n == 0) return;
    int idx = rand_int(0, n - 1);
    long v = (spec.per_value_order && spec.root_count > 0)
                 ? spec.per_value_order[idx]
                 : spec.entries[idx].value;
    detail::RuntimeAccess::set_item(*static_cast<EnumValue*>(obj), v);
}

// ---------------------------------------------------------------------------
// SEQUENCE / SET
// ---------------------------------------------------------------------------

/// @brief Fill a contained field (\c Containing<T>, X.682 §11): a random
///        inner value, encoded through the field's decoder (BER unless the
///        field names other encoding rules; `pkcs7` pads), stored as the raw
///        bytes with the value kept and not dirty (an outer-encoding field
///        written as PER re-derives them, see \c ContainedBase). A
///        `zero_padding` field
///        gets 0–15 trailing zero octets so its decoder's tail check runs.
/// @return False when the inner value cannot be filled or encoded.
bool RandomFiller::fill_contained(Asn1Object* obj, const TypeDescriptor& def, int depth, bool mandatory) {
    auto& cb = *static_cast<ContainedBase*>(obj);
    const ContainedSpec& cs = *def.contained;
    Asn1Object* inner = cb.emplace_value_object(*cs.ops);
    if (!fill(inner, *cs.inner_def, depth + 1, mandatory)) return false;
    ContainedEncoding enc = cs.encoding == ContainedEncoding::Outer ? ContainedEncoding::Ber : cs.encoding;
    const ContainedDecoders& reg = ContainedDecoders::defaults();
    ContainedEncodeArgs args{*inner, cs, enc, reg, nullptr};
    std::vector<uint8_t> bytes;
    std::string err;
    const auto* entry = reg.resolve(cs);
    bool ok = entry && entry->encode ? entry->encode(args, bytes, err)
                                     : ContainedDecoders::encode_value(args, bytes, err);
    if (!ok) return false;
    if (std::string_view(cs.decoder) == "zero_padding")
        bytes.insert(bytes.end(), static_cast<std::size_t>(rand_int(0, 15)), uint8_t{0});
    cb.set_raw_for_value(bytes, enc);
    return true;
}

bool RandomFiller::fill_sequence(Asn1Object* obj, const SequenceSpec& spec, int depth) {
    // Extension addition groups (X.680 §24.12) are present or absent as a
    // whole, and a present group carries all its mandatory members: decide
    // once per group (from the precomputed unit table), not per member.
    int unit = 0;
    bool group_present = false;
    for (int i = 0; i < spec.count; ++i) {
        const MemberDescriptor& mbr = spec.members[i];
        bool is_ext = (spec.ext_at >= 0 && i >= spec.ext_at);
        bool in_group = false;
        if (is_ext && spec.ext_unit_count > 0) {
            while (unit < spec.ext_unit_count && i >= spec.ext_unit_end[unit]) ++unit;
            const int unit_begin = unit == 0 ? spec.ext_at : spec.ext_unit_end[unit - 1];
            in_group = unit < spec.ext_unit_count && spec.ext_unit_group[unit];
            if (in_group && i == unit_begin)
                group_present = (depth < cfg_.max_depth) && coin(cfg_.optional_prob * 0.3);
        }

        if (in_group) {
            bool present = group_present &&
                           (!spec.group_member_optional[i] || coin(cfg_.optional_prob));
            mbr.optional_ops.set_present(obj, present);
            if (!present) continue;
        } else if (mbr.optional) {
            double p = is_ext ? cfg_.optional_prob * 0.3 : cfg_.optional_prob;
            bool present = (depth < cfg_.max_depth) && coin(p);
            mbr.optional_ops.set_present(obj, present);
            if (!present) continue;
        }

        Asn1Object* mptr = mbr.optional_ops.member_ptr(obj, mbr.offset);
        bool is_mand = !mbr.optional;
        bool ok = fill(mptr, *mbr.type_descriptor, depth + 1, is_mand);
        if (!ok) {
            if (mbr.optional)
                mbr.optional_ops.set_present(obj, false);
            else
                return false;
        }
    }
    return true;
}

// ---------------------------------------------------------------------------
// CHOICE
// ---------------------------------------------------------------------------

/// @brief Select and fill one random alternative of a CHOICE. Near the soft
///        depth limit an extensible CHOICE keeps to its root alternatives;
///        past it a leaf (non-constructed) alternative is preferred, so a
///        recursive CHOICE whose alternatives mostly recurse still ends.
/// @param obj   The CHOICE value to fill.
/// @param spec  Its ChoiceSpec table.
/// @param depth Nesting depth of this value.
/// @return False when the chosen alternative could not be filled.
/// @see X.680 §28 (CHOICE), §3.6.55 (recursive definitions).
bool RandomFiller::fill_choice(Asn1Object* obj, const ChoiceSpec& spec, int depth) {
    ChoiceInterface* ch = static_cast<ChoiceInterface*>(obj);
    if (spec.count == 0) return false;

    int limit = (spec.ext_at >= 0 && depth >= cfg_.max_depth - 2)
                    ? spec.ext_at
                    : spec.count;
    if (limit == 0) limit = spec.count;

    int alt_idx = rand_int(0, limit - 1);
    // Past the soft depth limit, end a recursive CHOICE (X.680 §3.6.55):
    // an alternative is always filled, so pick a leaf one when there is any.
    if (depth >= cfg_.max_depth) {
        std::vector<int> leaves;
        for (int i = 0; i < limit; ++i) {
            const auto* d = spec.alternatives[i].type_descriptor;
            if (d && !d->sequence_spec && !d->choice_spec && !d->seq_of_spec) leaves.push_back(i);
        }
        if (!leaves.empty()) alt_idx = leaves[rand_int(0, (int)leaves.size() - 1)];
    }
    const auto& alt = spec.alternatives[alt_idx];
    ch->emplace_alt(alt, alt_idx + 1);
    Asn1Object* aptr = alt.get_mut_fn(ch);

    return fill(aptr, *alt.type_descriptor, depth + 1, true);
}

// ---------------------------------------------------------------------------
// SEQUENCE OF / SET OF
// ---------------------------------------------------------------------------

/// @brief Fills a SEQUENCE OF / SET OF with a random element count and
///        random elements. The count stays inside the SIZE constraint
///        (X.680 §51.5): its lower bound is kept even above max_seq_of or the
///        depth backoff; the upper bound is capped at 64K.
/// @param obj    The collection to fill.
/// @param spec   Element descriptor and SIZE constraint.
/// @param depth  Nesting depth, for the per-level backoff.
/// @return False when a mandatory element (below the lower bound) could not be filled.
bool RandomFiller::fill_seq_of(Asn1Object* obj, const SeqOfSpec& spec, int depth) {
    int lo = cfg_.min_seq_of;
    int hi = cfg_.max_seq_of;

    // Respect SIZE constraints if present. Clamp size_lower/upper like OctetString:
    // ETSI uses ranges like (0..18446744073709551615) which store as signed int64
    // upper = -1, breaking min/max math.
    const auto& sc = spec.size_constraints;
    if (sc.flags & Constraints::SIZE_CONSTRAINED) {
        int64_t clo = sc.size_lower, chi = sc.size_upper;
        if (clo >= 0 && clo <= 65536) lo = std::max(lo, static_cast<int>(clo));
        if (chi >= lo && chi <= 65536) hi = std::min(hi, static_cast<int>(chi));
        if (lo > hi) hi = lo;  // the SIZE lower bound outranks max_seq_of
    } else if (sc.flags & Constraints::SIZE_LOWER_BOUND) {
        if (sc.size_lower > 0 && sc.size_lower <= 65536) lo = std::max(lo, static_cast<int>(sc.size_lower));
        if (lo > hi) hi = lo;
    }

    // Exponential backoff: halve effective max every 2 depth levels so that
    // total data stays bounded regardless of max_depth.  Without this, nested
    // SEQUENCE OFs multiply as max_seq^nesting_levels.
    // SIZE lower bound (lo) is non-negotiable — depth reduction must not violate it.
    int depth_hi = std::max(cfg_.min_seq_of, cfg_.max_seq_of >> (depth / 2));
    hi = std::min(hi, depth_hi);
    if (hi < lo) hi = lo;  // SIZE constraint floor overrides depth reduction

    int n = rand_int(lo, hi);
    SeqOfBase& seq = *static_cast<SeqOfBase*>(obj);
    seq.resize(static_cast<std::size_t>(n));

    int valid = 0;
    for (int i = 0; i < n; ++i) {
        Asn1Object* eptr = seq.get_mut(static_cast<std::size_t>(i));
        // Mandatory minimum elements bypass soft limit but still increment depth.
        bool mand = (i < lo);
        if (fill(eptr, *spec.element, depth + 1, mand)) {
            ++valid;
        } else if (mand) {
            // Couldn't satisfy the mandatory minimum; truncate and signal failure.
            seq.resize(static_cast<std::size_t>(valid));
            return false;
        }
        // Optional element failure: stop adding more, keep what we have.
        else { break; }
    }
    seq.resize(static_cast<std::size_t>(valid));
    return true;
}

// ---------------------------------------------------------------------------
// Primitive types — dispatched by universal tag number
// ---------------------------------------------------------------------------

void RandomFiller::fill_primitive(Asn1Object* obj, const TypeDescriptor& def) {
    namespace UT = UniversalTag;

    // The builtin type comes from builtin_tag(), not def.tag, which may be a
    // type assignment's own tag (X.680 §31.2). A descriptor naming no
    // builtin is left default-constructed (already a valid value).
    if (builtin_tag(def).number == 0)
        return;

    switch (builtin_tag(def).number) {

    case UT::Boolean: {
        static_cast<Boolean*>(obj)->set(coin(0.5));
        break;
    }

    case UT::Integer: {
        const auto& c = def.constraints;
        if (c.int_kind == Constraints::INT_U64) {
            uint64_t lo = c.lower_u64;
            uint64_t hi = c.upper_u64;
            // UINT64_MAX sentinel: (0..MAX) maps to "no upper bound" — treat as semi-constrained.
            if ((c.flags & Constraints::SEMI_CONSTRAINED) || hi == std::numeric_limits<uint64_t>::max())
                hi = lo + 1000;  // bounded sample avoids values asn1c XER can't parse
            if (lo > hi) hi = lo;
            uint64_t v = std::uniform_int_distribution<uint64_t>{lo, hi}(rng_);
            static_cast<UInteger*>(obj)->set(v);
            break;
        }
        int64_t lo = -1000, hi = 1000;
        if (c.flags & Constraints::CONSTRAINED) {
            lo = c.lower_bound;
            hi = c.upper_bound;
            if (lo > hi) hi = std::numeric_limits<int64_t>::max();
        } else if (c.flags & Constraints::SEMI_CONSTRAINED) {
            lo = c.lower_bound;
            hi = lo + 1000;
        }
        int64_t v = std::uniform_int_distribution<int64_t>{lo, hi}(rng_);
        static_cast<Integer*>(obj)->set(v);
        break;
    }

    case UT::Real: {
        const auto& c = def.constraints;
        double v;
        if (coin(cfg_.magic_real_prob)) {
            static const double magic_with_unsafe[] = {
                std::numeric_limits<double>::quiet_NaN(),
                std::numeric_limits<double>::infinity(),
                -std::numeric_limits<double>::infinity(),
                -0.0,
                0.0,
            };
            static const double magic_xer_safe[] = {
                std::numeric_limits<double>::quiet_NaN(),
                std::numeric_limits<double>::infinity(),
                -std::numeric_limits<double>::infinity(),
                0.0,
            };
            if (cfg_.include_xer_unsafe_magic)
                v = magic_with_unsafe[rand_int(0, 4)];
            else
                v = magic_xer_safe[rand_int(0, 3)];
        } else {
            v = std::uniform_real_distribution<double>{-1e6, 1e6}(rng_);
        }
        // A value range (X.680 §47.4) replaces any draw that falls outside it
        // with a uniform draw inside it, a bounded window when an end is infinite.
        if ((c.flags & Constraints::REAL_RANGE) && Real{v}.validate(c) != 0) {
            double lo = c.real_lower, hi = c.real_upper;
            if (!std::isfinite(lo)) lo = std::isfinite(hi) ? hi - 1e6 : -1e6;
            if (!std::isfinite(hi)) hi = std::isfinite(c.real_lower) ? lo + 1e6 : 1e6;
            v = lo < hi ? std::uniform_real_distribution<double>{lo, hi}(rng_) : lo;
            if ((c.flags & Constraints::REAL_LOWER_OPEN) && v <= c.real_lower)
                v = std::nextafter(c.real_lower, std::numeric_limits<double>::infinity());
            if ((c.flags & Constraints::REAL_UPPER_OPEN) && v >= c.real_upper)
                v = std::nextafter(c.real_upper, -std::numeric_limits<double>::infinity());
        }
        static_cast<Real*>(obj)->set(v);
        break;
    }

    case UT::Null:
        // Nothing to set — Null has no data.
        break;

    case UT::OctetString: {
        auto [lo, hi] = size_range(def.constraints,
                                   cfg_.min_str_len, cfg_.max_str_len);
        int len = rand_int(lo, hi);
        std::vector<uint8_t> b(len);
        if (def.xer_encoding == XerEncoding::Utf8) {
            // ENCODING-CONTROL XER `::= utf8` (X.693 §21):
            // the field's own contract is "content octets are valid UTF-8
            // text" — arbitrary random bytes almost never honor that
            // (multi-byte sequences need specific continuation-byte
            // patterns), and a codec correctly round-tripping *malformed*
            // "UTF-8" text has no well-defined byte-for-byte behavior to
            // even test against (X.693 doesn't define one either). Mix
            // printable ASCII, X.680 §11.15.5 Table 3 control characters
            // (exercises the <dc3/>-style empty-element escape path), and
            // multi-byte code points up to the emoji/supplementary-plane
            // range (exercises real UTF-8 byte-pass-through, not just
            // 1-byte ASCII) — built unit-by-unit so the total stays
            // exactly `len` octets without ever splitting a code point.
            b.clear();
            b.reserve(len);
            while (static_cast<int>(b.size()) < len) {
                int remaining = len - static_cast<int>(b.size());
                int roll = rand_int(0, 99);
                if (roll < 60 || remaining < 2) {
                    b.push_back(static_cast<uint8_t>(rand_int(0x20, 0x7E)));
                } else if (roll < 75) {
                    // Table 3 control char — excludes 9/10/13 (tab/LF/CR),
                    // which the table's own NOTE passes through literally
                    // rather than as an empty-element tag (spec-correct,
                    // but a raw embedded newline defeats every line-based
                    // XER test tool this repo has, asn1cpp's own and
                    // asn1cpp-validation-tools/xval_sweep alike — not
                    // interesting to exercise here anyway, since the
                    // literal-passthrough case needs no special handling
                    // to begin with).
                    uint8_t c;
                    do { c = static_cast<uint8_t>(rand_int(0, 31)); }
                    while (c == 9 || c == 10 || c == 13);
                    b.push_back(c);
                } else if (roll < 85 && remaining >= 2) {
                    uint32_t cp = static_cast<uint32_t>(rand_int(0xA0, 0x3FF));
                    b.push_back(static_cast<uint8_t>(0xC0 | (cp >> 6)));
                    b.push_back(static_cast<uint8_t>(0x80 | (cp & 0x3F)));
                } else if (roll < 95 && remaining >= 3) {
                    uint32_t cp;
                    do { cp = static_cast<uint32_t>(rand_int(0x800, 0xFFFF)); }
                    while (cp >= 0xD800 && cp <= 0xDFFF); // exclude surrogate range
                    b.push_back(static_cast<uint8_t>(0xE0 | (cp >> 12)));
                    b.push_back(static_cast<uint8_t>(0x80 | ((cp >> 6) & 0x3F)));
                    b.push_back(static_cast<uint8_t>(0x80 | (cp & 0x3F)));
                } else if (remaining >= 4) {
                    uint32_t cp = static_cast<uint32_t>(rand_int(0x1F300, 0x1FAFF)); // emoji block
                    b.push_back(static_cast<uint8_t>(0xF0 | (cp >> 18)));
                    b.push_back(static_cast<uint8_t>(0x80 | ((cp >> 12) & 0x3F)));
                    b.push_back(static_cast<uint8_t>(0x80 | ((cp >> 6) & 0x3F)));
                    b.push_back(static_cast<uint8_t>(0x80 | (cp & 0x3F)));
                } else {
                    b.push_back(static_cast<uint8_t>(rand_int(0x20, 0x7E))); // budget filler
                }
            }
        } else {
            for (auto& byte : b)
                byte = static_cast<uint8_t>(rand_int(0, 255));
        }
        static_cast<OctetString*>(obj)->set(std::move(b));
        break;
    }

    case UT::BitString: {
        auto [lo, hi] = size_range(def.constraints,
                                   cfg_.min_str_len, cfg_.max_str_len);
        int bits = rand_int(lo, hi);
        if (bits < 0) bits = 0;
        int byte_count = (bits + 7) / 8;
        uint8_t unused = (byte_count > 0)
            ? static_cast<uint8_t>((byte_count * 8) - bits)
            : 0;
        std::vector<uint8_t> b(byte_count);
        for (auto& byte : b)
            byte = static_cast<uint8_t>(rand_int(0, 255));
        if (!b.empty() && unused > 0)
            b.back() &= static_cast<uint8_t>(0xFF << unused);
        static_cast<BitString*>(obj)->set(std::move(b), unused);
        break;
    }

    case UT::Oid:
    case UT::RelativeOid: {
        // Fixed plausible OID — arbitrary OIDs are hard to generate validly.
        static_cast<Oid*>(obj)->set({1, 3, 6, 1, static_cast<uint32_t>(rand_int(1, 99))});
        break;
    }

    case UT::UtcTime: {
        // Fixed valid UTCTime: YYMMDDHHMMSSZ
        static_cast<AsnStringBase*>(obj)->str() = "240101120000Z";
        break;
    }

    case UT::GeneralizedTime: {
        // Fixed valid GeneralizedTime: YYYYMMDDHHMMSSZ
        static_cast<AsnStringBase*>(obj)->str() = "20240101120000Z";
        break;
    }

    // UniversalString (UCS-4) / BmpString (UCS-2): AsnStringBase::str() holds
    // fixed-width big-endian code units here, not one byte per character
    // like every other string kind below — see random_wide_chars's own doc.
    // A FROM constraint still uses the narrow single-byte alphabet path
    // (c.alphabet's own representation is byte-valued, X.691 §26.5 — see
    // Generator::extract_from_alphabet — so this only covers a FROM set
    // drawn from the byte range, same as any real-world FROM("A".."Z")
    // seen on these types in practice, e.g. tests-asn1c-compiler's own
    // 119-per-strings-OK.asn1 bm-c/us-c).
    case UT::UniversalString:
    case UT::BmpString: {
        const auto& c = def.constraints;
        auto [lo, hi] = size_range(c, cfg_.min_str_len, cfg_.max_str_len);
        int len = rand_int(lo, hi);
        if (c.alphabet_bits > 0 && c.alphabet != nullptr) {
            std::string_view from_view(reinterpret_cast<const char*>(c.alphabet), c.alphabet_size);
            static_cast<AsnStringBase*>(obj)->str().assign(random_from_alphabet(from_view, len));
        } else {
            int unit_bytes = (builtin_tag(def).number == UT::BmpString) ? 2 : 4;
            static_cast<AsnStringBase*>(obj)->str().assign(random_wide_chars(unit_bytes, len));
        }
        break;
    }

    // All string types (AsnString<N>, UtcTime, GeneralizedTime) inherit AsnStringBase.
    case UT::Utf8String:
    case UT::NumericString:
    case UT::PrintableString:
    case UT::T61String:
    case UT::Ia5String:
    case UT::VisibleString:
    case UT::GeneralString:
    case UT::ObjectDescriptor:
    case UT::VideotexString:
    case UT::GraphicString:
    {
        const auto& c = def.constraints;
        auto [lo, hi] = size_range(c, cfg_.min_str_len, cfg_.max_str_len);
        int len = rand_int(lo, hi);
        // Alphabet precedence (single source: Alphabets.hpp):
        //   1. FROM constraint (c.alphabet) — schema-explicit charset.
        //   2. Type built-in (NumericString / PrintableString / Visible /
        //      IA5) via builtin_alphabet(tag).
        //   3. DEFAULT_STRING_ALPHABET — printable subset for unrestricted
        //      types (Utf8 / BMP / General / Graphic / Videotex / ObjDesc).
        std::string_view alpha;
        std::string_view from_view;
        if (c.alphabet_bits > 0 && c.alphabet != nullptr) {
            // FROM constraint: use codegen-emitted alphabet (narrowed charset).
            from_view = std::string_view(
                reinterpret_cast<const char*>(c.alphabet),
                c.alphabet_size);
            alpha = from_view;
        } else if (auto a = builtin_alphabet(builtin_tag(def).number); !a.empty()) {
            alpha = a;
        } else {
            alpha = DEFAULT_STRING_ALPHABET;
        }
        static_cast<AsnStringBase*>(obj)->str().assign(random_from_alphabet(alpha, len));
        break;
    }

    default:
        // Unknown/context tag — leave zero-initialised.
        break;
    }
}

} // namespace asn1
