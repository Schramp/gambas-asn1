#pragma once
#include <cstdlib>

namespace asn1 {

// Debug bitmask — set ASN1CPP_DEBUG=<hex> at runtime to enable traces.
// The value is read once on first call; subsequent calls return the cached result.
enum DebugFlag : unsigned {
    DBG_BER_CHOICE  = 1u << 0,  // CHOICE tag miss / alternative dispatch (decode)
    DBG_BER_SEQ     = 1u << 1,  // SEQUENCE EXPLICIT wrap/unwrap, tag mismatches (decode)
    DBG_XER         = 1u << 2,  // XER parse / emit
    DBG_PER         = 1u << 3,  // PER bit-level ops
    DBG_BER_WRITE   = 1u << 4,  // BER encode: each member/alt written — name, tag, explicit/implicit, byte count
    DBG_NO_VALIDATE = 1u << 5,  // Suppress validate() at runtime even if ASN1CPP_VALIDATE=1
    DBG_VALIDATE_TRACE = 1u << 6,  // Constraint validation failures — type name, delta, codec (all encodings)
    DBG_BER_SEGMENTS = 1u << 7,  // BER decode: constructed-form string segments joined — universal tag, octet counts
    DBG_UNKNOWN_EXT = 1u << 8,  // Decode, every codec of the C++ runtime: ENUMERATED item / CHOICE alternative of a newer schema version kept
};

inline unsigned debug_flags() {
    static unsigned flags = [] {
        const char* e = std::getenv("ASN1CPP_DEBUG");
        if (!e || !*e) return 0u;
        return static_cast<unsigned>(std::strtoul(e, nullptr, 0));
    }();
    return flags;
}

} // namespace asn1
