#pragma once
// Compile-time-toggleable validation hooks for asn1cpp codec.
//
// Tiers (controlled via CMake options that emit -D macros):
//   ASN1CPP_VALIDATE              — master switch; without it all hooks vanish.
//   ASN1CPP_VALIDATE_ON_ENCODE    — call validate() inside BerCodec::encode.
//   ASN1CPP_VALIDATE_ON_SET       — call validate() inside type setters (future).
//   ASN1CPP_VALIDATE_REPORT       — collect detailed ValidationReport (future).
//
// API (always declared; bodies stubbed when ASN1CPP_VALIDATE undefined):
//   validate_fail_count()         — running count of validate-fail events.
//   reset_validate_fail_count()   — zero the counter.
//   bump_validate_fail()          — internal; codec calls this on non-zero
//                                   delta from validate(def, obj).
//
// The counter is the bool-tier diagnostic API. It exists so unit tests can
// assert that intentionally-invalid encodes triggered validate-fail without
// scraping stderr.

#include "UnknownContent.hpp"
#include <string>
#include <vector>
#include <cstdint>
#include <cstdio>
#include "ICodec.hpp"
#include "ValidateCounter.hpp"
#include "Debug.hpp"
#include "../Validate.hpp"

namespace asn1 {

// Caller-selectable validation policy for the encode_validated / decode_validated
// helpers below. Lenient = bump counter only (current Postel default); Strict =
// also surface a hard failure to the caller.
enum class ValidationPolicy { Lenient, Strict };

#if defined(ASN1CPP_VALIDATE_REPORT)

// Per-failure record captured by the codec when a ValidationReport is active.
// path is dotted ("Foo.bar.items[3].n") — composite codec paths push/pop
// member names + element indices as they recurse.
struct ValidationFailure {
    std::string path;
    const char* type_name = nullptr;
    int64_t     delta = 0;
    bool        on_decode = false;
};

struct ValidationReport {
    std::vector<ValidationFailure> failures;
    bool empty() const { return failures.empty(); }
    void clear() { failures.clear(); }
};

namespace detail {
inline ValidationReport*& current_validation_report() {
    thread_local ValidationReport* r = nullptr;
    return r;
}
// Path stack stores tagged segments: either a member name (const char*) or
// an element index (size_t). Formatted lazily in current_validate_path() so
// codec hot paths never call snprintf or construct std::string per element.
struct PathSeg {
    bool is_index;
    union { const char* name; std::size_t index; };
};
inline std::vector<PathSeg>& validate_path_stack() {
    thread_local std::vector<PathSeg> s;
    return s;
}
// True when a ValidationReportScope is open (or before any scope has ever
// closed on this thread). push/pop_validate_path are no-ops when false —
// hot path pays one TLS read + correctly-predicted branch instead of a
// vector push_back per member.
inline bool& validate_path_active() {
    thread_local bool v = true;  // default ON so first-use works without a scope
    return v;
}
} // namespace detail

inline void set_validation_report(ValidationReport* r) {
    detail::current_validation_report() = r;
}
inline ValidationReport* current_validation_report() {
    return detail::current_validation_report();
}

inline void push_validate_path(const char* name) {
    if (!detail::validate_path_active()) return;
    detail::validate_path_stack().push_back({false, {.name = name}});
}
inline void push_validate_path(std::size_t index) {
    if (!detail::validate_path_active()) return;
    detail::validate_path_stack().push_back({true, {.index = index}});
}
inline void pop_validate_path() {
    if (!detail::validate_path_active()) return;
    auto& s = detail::validate_path_stack();
    if (!s.empty()) s.pop_back();
}
inline std::string current_validate_path() {
    std::string out;
    for (const auto& seg : detail::validate_path_stack()) {
        if (seg.is_index) {
            out += '['; out += std::to_string(seg.index); out += ']';
        } else {
            if (!out.empty() && seg.name[0] != '[') out += '.';
            out += seg.name;
        }
    }
    return out;
}

inline void record_validate_fail(const char* type_name, int64_t delta, bool on_decode) {
    if (auto* r = current_validation_report()) {
        r->failures.push_back({current_validate_path(), type_name, delta, on_decode});
    }
}

// RAII helpers — push/pop a path segment around a scope.
// Takes const char* for member names, std::size_t for element indices.
// Formatting to string is deferred until current_validate_path() is called.
struct ValidatePathScope {
    explicit ValidatePathScope(const char* name)  { push_validate_path(name); }
    explicit ValidatePathScope(std::size_t index) { push_validate_path(index); }
    ~ValidatePathScope() { pop_validate_path(); }
    ValidatePathScope(const ValidatePathScope&) = delete;
    ValidatePathScope& operator=(const ValidatePathScope&) = delete;
};

// RAII helper — set + clear the active report pointer and path-tracking gate.
// Ctor enables path tracking (in case it was cleared by a previous scope).
// Dtor clears the report and disables path tracking — hot path pays zero
// between report scopes (one TLS read + correctly-predicted not-taken branch).
struct ValidationReportScope {
    explicit ValidationReportScope(ValidationReport& r) {
        set_validation_report(&r);
        detail::validate_path_active() = true;
    }
    ~ValidationReportScope() {
        set_validation_report(nullptr);
        detail::validate_path_active() = false;
    }
    ValidationReportScope(const ValidationReportScope&) = delete;
    ValidationReportScope& operator=(const ValidationReportScope&) = delete;
};

#else

// Stub: when ASN1CPP_VALIDATE_REPORT is OFF, the path-tracking and report
// machinery compiles to no-ops so callers can use the same code path
// unconditionally.
struct ValidationFailure {};
struct ValidationReport { bool empty() const { return true; } void clear() {} };
inline void set_validation_report(ValidationReport*) {}
inline ValidationReport* current_validation_report() { return nullptr; }
inline void push_validate_path(const char*) {}
inline void push_validate_path(std::size_t) {}
inline void pop_validate_path() {}
inline std::string current_validate_path() { return {}; }
inline void record_validate_fail(const char*, int64_t, bool) {}
struct ValidatePathScope {
    explicit ValidatePathScope(const char*)  {}
    explicit ValidatePathScope(std::size_t) {}
};
struct ValidationReportScope { explicit ValidationReportScope(ValidationReport&) {} };

#endif // ASN1CPP_VALIDATE_REPORT

// Shared pre-encode/post-decode validate hook — every codec's public
// encode()/decode() entry point calls one of these first/last instead of
// carrying its own copy of the validate()+bump_validate_fail()+
// record_validate_fail()+DBG_VALIDATE_TRACE block. BerCodec/JerCodec/
// XerCodec/PerCodec all recurse back through their own public encode()/
// decode() for every nested member (not a raw handler call), so this fires
// per-member automatically, same as when each codec inlined the check
// itself. `codec_tag` is the short name used in the trace line
// ("BER"/"JER"/"XER"/"PER").
inline void validate_on_encode(const char* codec_tag, const TypeDescriptor& def, const Asn1Object* src) {
#if defined(ASN1CPP_VALIDATE) && defined(ASN1CPP_VALIDATE_ON_ENCODE)
    if (def.is_any || (debug_flags() & DBG_NO_VALIDATE)) return;
    int64_t delta = validate(def, src);
    if (delta != 0) {
        bump_validate_fail();
        record_validate_fail(def.name, delta, /*on_decode=*/false);
        if (debug_flags() & DBG_VALIDATE_TRACE)
            std::fprintf(stderr, "[VALIDATE-ENC][%s] %s delta=%lld\n",
                         codec_tag, def.name, static_cast<long long>(delta));
    }
#else
    (void)codec_tag; (void)def; (void)src;
#endif
}

/// @brief Count and trace one decode-side constraint violation of @p def.
/// @param codec_tag  Short codec name for the trace line ("BER", "JER", ...).
/// @param def        Type whose constraint the decoded value violates.
/// @param delta      Non-zero distance to the nearest valid value (see validate()).
/// @see validate_on_decode, store_decoded_enum — the two decode-side reporters.
inline void report_decode_violation(const char* codec_tag, const TypeDescriptor& def, int64_t delta) {
#if defined(ASN1CPP_VALIDATE) && defined(ASN1CPP_VALIDATE_ON_DECODE)
    bump_validate_fail();
    record_validate_fail(def.name, delta, /*on_decode=*/true);
    if (debug_flags() & DBG_VALIDATE_TRACE)
        std::fprintf(stderr, "[VALIDATE-DEC][%s] %s delta=%lld\n",
                     codec_tag, def.name, static_cast<long long>(delta));
#else
    (void)codec_tag; (void)def; (void)delta;
#endif
}

/// @brief Post-decode validate hook: run validate() on the decoded value of
///        @p def and report a violation.
///
/// ENUMERATED is skipped: every decoder classifies the number while storing
/// it (an item, an unknown item of an extensible type per X.680 §52.1, or a
/// reported violation — see store_decoded_enum), so checking it again here
/// would repeat the item lookup.
/// @param codec_tag  Short codec name for the trace line.
/// @param def        Type just decoded.
/// @param dest       The decoded value.
inline void validate_on_decode(const char* codec_tag, const TypeDescriptor& def, const Asn1Object* dest) {
#if defined(ASN1CPP_VALIDATE) && defined(ASN1CPP_VALIDATE_ON_DECODE)
    if (def.is_any || def.enum_spec || (debug_flags() & DBG_NO_VALIDATE)) return;
    int64_t delta = validate(def, dest);
    if (delta != 0) report_decode_violation(codec_tag, def, delta);
#else
    (void)codec_tag; (void)def; (void)dest;
#endif
}

/// @brief Store a decoded ENUMERATED number, looking it up among the items once.
///
/// An item is stored as is. An extensible type keeps any other number as an
/// unknown item of a newer schema version (X.680 §52.1), which is no
/// violation. A non-extensible type stores it too and reports the violation
/// here, in place of validate_on_decode's check (which skips ENUMERATED).
/// Used by the decoders that read a number: BER (X.690 §8.4) and the JER
/// bare-number form.
/// @param codec_tag  Short codec name for the trace line.
/// @param def        The ENUMERATED type (def.enum_spec non-null).
/// @param ev         Destination value.
/// @param v          Decoded number.
inline void store_decoded_enum(const char* codec_tag, const TypeDescriptor& def,
                               EnumValue& ev, long v) {
    if (def.enum_spec->validate(v) == 0) {
        ev.set(v);
    } else if (def.enum_spec->extensible) {
        detail::UnknownContent::set_value(ev, v);
    } else {
        ev.set(v);
#if defined(ASN1CPP_VALIDATE) && defined(ASN1CPP_VALIDATE_ON_DECODE)
        if (!(debug_flags() & DBG_NO_VALIDATE)) report_decode_violation(codec_tag, def, 1);
#else
        (void)codec_tag;
#endif
    }
}

// Encode wrapper that reports whether any validate-fail occurred during this
// encode. When ASN1CPP_VALIDATE is OFF, always returns true. Strict policy is
// not meaningful for encode (output bytes are already written by the time we
// know); the bool is the API. Caller may treat false as a hard error.
inline bool encode_validated(const ICodec& codec, IEncodeStream& dst,
                             const TypeDescriptor& def, const Asn1Object* src) {
#if defined(ASN1CPP_VALIDATE)
    auto before = validate_fail_count();
    codec.encode(dst, def, src);
    return validate_fail_count() == before;
#else
    codec.encode(dst, def, src);
    return true;
#endif
}

// Decode wrapper. In Strict mode, any validate-fail observed during decode
// (counted via the global counter) is converted into a DecodeError; the
// caller-side dest object remains populated but the result reports failure.
// Lenient mode is identical to calling codec.decode() directly.
inline DecodeResult decode_validated(const ICodec& codec, IDecodeStream& src,
                                     const TypeDescriptor& def, Asn1Object* dest,
                                     ValidationPolicy policy = ValidationPolicy::Lenient) {
#if defined(ASN1CPP_VALIDATE)
    auto before = validate_fail_count();
    auto res = codec.decode(src, def, dest);
    if (!res) return res;
    if (policy == ValidationPolicy::Strict && validate_fail_count() != before)
        return decode_err(DecodeError("validation failure"));
    return res;
#else
    (void)policy;
    return codec.decode(src, def, dest);
#endif
}

} // namespace asn1
