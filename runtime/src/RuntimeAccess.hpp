#pragma once
// Runtime-internal access to the stored state of ENUMERATED and CHOICE values.
//
// An unknown ENUMERATED item or CHOICE alternative (X.680 §52.1) is an
// unsupported extension, kept as read for inspection only: applications
// cannot set one, and the public ENUMERATED setter takes items only.
// EnumValue and ChoiceInterface keep the raw setters private and grant this
// struct alone access to them. This header lives in runtime/src and is not
// installed, so only the runtime's decoders (and RandomFiller) reach it.

#include <span>
#include <cstdint>
#include <cstdio>
#include <string>
#include <utility>
#include <asn1cpp/EnumValue.hpp>
#include <asn1cpp/ChoiceInterface.hpp>
#include <asn1cpp/codec/Validation.hpp>

namespace asn1::detail {

/// @brief Whether to trace a kept unknown item (DBG_UNKNOWN_EXT). Each decoder
///        that keeps an ENUMERATED item or CHOICE alternative of a newer
///        schema version prints one "[UNKNOWN-EXT-KEEP] <codec> <type>: ..."
///        line, so a value its encoders later refuse can be traced back to
///        the decode that kept it.
/// @return True when ASN1CPP_DEBUG has the DBG_UNKNOWN_EXT bit set.
inline bool trace_unknown_kept() { return (debug_flags() & DBG_UNKNOWN_EXT) != 0; }

struct RuntimeAccess {
    /// @brief Store a number as a known item without looking it up: an item
    ///        the caller already found in the EnumSpec, or the reported
    ///        non-item of a non-extensible type (store_decoded_enum).
    /// @param ev  Destination value.
    /// @param v   The number.
    static void set_item(EnumValue& ev, long v)         { ev.set_item(v); }
    /// @brief Keep a decoded number that is not one of the items (BER, JER number form).
    /// @param ev  Destination value.
    /// @param v   The number read.
    static void set_value(EnumValue& ev, long v)        { ev.set_unknown_value(v); }
    /// @brief Keep a PER extension ordinal past the known items (X.691 §14).
    /// @param ev   Destination value.
    /// @param ord  The extension ordinal read.
    static void set_ordinal(EnumValue& ev, long ord)    { ev.set_unknown_ordinal(ord); }
    /// @brief Record an identifier that is not one of the items (XER, JER; X.693 §8.6.4).
    /// @param ev  Destination value.
    static void set_identifier(EnumValue& ev)           { ev.set_unknown_identifier(); }
    /// @brief Keep a BER alternative of a newer schema version: tag and contents octets.
    /// @param ch        Destination CHOICE.
    /// @param tag       The alternative's tag.
    /// @param contents  Its contents octets.
    static void set_ber(ChoiceInterface& ch, Tag tag, std::span<const uint8_t> contents) {
        ch.set_unknown_ber(tag, contents);
    }
    /// @brief A buffer for a PER alternative of a newer schema version,
    ///        starting with its extension index; the decoder appends the
    ///        open-type octets and passes it to keep_per().
    /// @param index  The extension index.
    /// @return The buffer.
    static std::string per_buffer(long index) { return ChoiceInterface::unknown_per_buffer(index); }
    /// @brief Keep a PER alternative of a newer schema version read
    ///        completely into \p buffer (moved in, not copied).
    /// @param ch      Destination CHOICE.
    /// @param buffer  From per_buffer(), with the octets appended.
    static void keep_per(ChoiceInterface& ch, std::string&& buffer) { ch.keep_unknown_per(std::move(buffer)); }
};

/// @brief Store a decoded ENUMERATED number, looking it up among the items once.
///
/// An item is stored as is. An extensible type keeps any other number as an
/// unknown item of a newer schema version (X.680 §52.1), which is no
/// violation. A non-extensible type stores it too and reports the violation
/// here, in place of validate_on_decode's check (which skips ENUMERATED).
/// Used by the decoders that read a number: BER (X.690 §8.4) and the JER
/// bare-number form.
/// @param codec_tag  Short codec name for the trace lines (DBG_UNKNOWN_EXT,
///                   DBG_VALIDATE_TRACE).
/// @param def        The ENUMERATED type (def.enum_spec non-null).
/// @param ev         Destination value.
/// @param v          Decoded number.
inline void store_decoded_enum(const char* codec_tag, const TypeDescriptor& def,
                               EnumValue& ev, long v) {
    if (def.enum_spec->find(v) >= 0) {
        RuntimeAccess::set_item(ev, v);
    } else if (def.enum_spec->extensible) {
        if (trace_unknown_kept())
            std::fprintf(stderr, "[UNKNOWN-EXT-KEEP] %s %s: ENUMERATED value %ld — kept\n", codec_tag, def.name, v);
        RuntimeAccess::set_value(ev, v);
    } else {
        RuntimeAccess::set_item(ev, v);
#if defined(ASN1CPP_VALIDATE) && defined(ASN1CPP_VALIDATE_ON_DECODE)
        if (!(debug_flags() & DBG_NO_VALIDATE)) report_decode_violation(codec_tag, def, 1);
#else
        (void)codec_tag;
#endif
    }
}

} // namespace asn1::detail
