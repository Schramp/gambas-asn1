#pragma once
// Decoder-internal access to content of a newer schema version.
//
// An unknown ENUMERATED item or CHOICE alternative (X.680 §52.1) is an
// unsupported extension, kept as read for inspection only: applications
// cannot set one. EnumValue and ChoiceInterface keep its
// setters private and grant this struct alone access to them. Only the
// runtime's decoders include this header; it is not part of the API.

#include <span>
#include <cstdint>
#include "../EnumValue.hpp"
#include "../ChoiceInterface.hpp"

namespace asn1::detail {

struct UnknownContent {
    /// @brief Keep a decoded number that is not one of the items (BER, JER number form).
    static void set_value(EnumValue& ev, long v)        { ev.set_unknown_value(v); }
    /// @brief Keep a PER extension ordinal past the known items (X.691 §14).
    static void set_ordinal(EnumValue& ev, long ord)    { ev.set_unknown_ordinal(ord); }
    /// @brief Record an identifier that is not one of the items (XER, JER; X.693 §8.6.4).
    static void set_identifier(EnumValue& ev)           { ev.set_unknown_identifier(); }
    /// @brief Keep a BER alternative of a newer schema version: tag and contents octets.
    static void set_ber(ChoiceInterface& ch, Tag tag, std::span<const uint8_t> contents) {
        ch.set_unknown_ber(tag, contents);
    }
    /// @brief Keep a PER alternative of a newer schema version: extension index
    ///        and open-type octets (X.691 §23.8).
    static void set_per(ChoiceInterface& ch, long index, std::span<const uint8_t> octets) {
        ch.set_unknown_per(index, octets);
    }
};

} // namespace asn1::detail
