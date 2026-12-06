#include "RuntimeAccess.hpp"
#include <cassert>
#include <asn1cpp/codec/DecodeDepth.hpp>
#include <asn1cpp/codec/XerCodec.hpp>
#include <asn1cpp/types/Integer.hpp>
#include <asn1cpp/ChoiceInterface.hpp>
#include <asn1cpp/EnumValue.hpp>
#include <asn1cpp/codec/Validation.hpp>
#include "HexEncoder.hpp"
#include <asn1cpp/codec/ContainedDecoders.hpp>

namespace asn1 {

namespace {

// ---------------------------------------------------------------------------
// Static helpers (not needed in header)

static std::string parse_hex_bytes(std::string_view sv) {
    std::string out;
    while (!sv.empty()) {
        while (!sv.empty() && xer_detail::xer_ws[(unsigned char)sv[0]]) sv.remove_prefix(1);
        if (sv.size() < 2) break;
        uint8_t b = 0;
        auto [ptr, ec] = std::from_chars(sv.data(), sv.data() + 2, b, 16);
        if (ec != std::errc{}) break;
        out += (char)b;
        sv.remove_prefix(ptr - sv.data());
    }
    return out;
}

static std::string base64_encode(std::span<const uint8_t> in) {
    static const char* t = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((in.size() + 2) / 3) * 4);
    for (std::size_t i = 0; i < in.size(); i += 3) {
        uint32_t v = (uint32_t)in[i] << 16;
        if (i + 1 < in.size()) v |= (uint32_t)in[i+1] << 8;
        if (i + 2 < in.size()) v |= in[i+2];
        out += t[(v >> 18) & 0x3F];
        out += t[(v >> 12) & 0x3F];
        out += (i + 1 < in.size()) ? t[(v >> 6) & 0x3F] : '=';
        out += (i + 2 < in.size()) ? t[v & 0x3F]        : '=';
    }
    return out;
}

static std::string base64_decode(std::string_view in) {
    auto val = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    };
    std::string out;
    int buf = 0, bits = 0;
    for (char c : in) {
        int v = val(c);
        if (v < 0) continue;
        buf = (buf << 6) | v;
        bits += 6;
        if (bits >= 8) { bits -= 8; out.push_back(static_cast<char>((buf >> bits) & 0xFF)); }
    }
    return out;
}

// X.680 §11.15.5 Table 3 — escape sequences for control characters in an
// "xmlcstring", used by the utf8 ENCODING-CONTROL XER instruction.
// Codes 9 (tab), 10 (LF), 13 (CR) are excluded per the
// table's own NOTE — those pass through literally, not as empty-element tags.
static const char* control_char_tag_name(uint8_t c) {
    switch (c) {
    case 0:  return "nul"; case 1:  return "soh"; case 2:  return "stx"; case 3:  return "etx";
    case 4:  return "eot"; case 5:  return "enq"; case 6:  return "ack"; case 7:  return "bel";
    case 8:  return "bs";
    case 11: return "vt";  case 12: return "ff";
    case 14: return "so";  case 15: return "si";  case 16: return "dle";
    case 17: return "dc1"; case 18: return "dc2"; case 19: return "dc3"; case 20: return "dc4";
    case 21: return "nak"; case 22: return "syn"; case 23: return "etb"; case 24: return "can";
    case 25: return "em";  case 26: return "sub"; case 27: return "esc";
    case 28: return "is4"; case 29: return "is3"; case 30: return "is2"; case 31: return "is1";
    default: return nullptr;
    }
}

// Reverse of control_char_tag_name — returns -1 if `name` isn't one of Table 3's entries.
static int control_char_from_tag_name(std::string_view name) {
    static const std::pair<const char*, uint8_t> kEntries[] = {
        {"nul",0},{"soh",1},{"stx",2},{"etx",3},{"eot",4},{"enq",5},{"ack",6},{"bel",7},{"bs",8},
        {"vt",11},{"ff",12},{"so",14},{"si",15},{"dle",16},
        {"dc1",17},{"dc2",18},{"dc3",19},{"dc4",20},{"nak",21},{"syn",22},{"etb",23},{"can",24},
        {"em",25},{"sub",26},{"esc",27},{"is4",28},{"is3",29},{"is2",30},{"is1",31},
    };
    for (auto& [n, v] : kEntries) if (name == n) return v;
    return -1;
}

// utf8 ENCODING-CONTROL instruction (X.693 §21): content
// octets are raw UTF-8 text, written directly as XML character data except
// for &/</> (standard XML entities) and the Table 3 control characters
// (empty-element tags). Non-ASCII bytes (UTF-8 continuation/lead bytes,
// always ≥ 0x80) pass through unchanged — no codepoint decoding needed,
// multi-byte sequences are written verbatim and remain valid UTF-8 in the
// output stream.
static void write_utf8_text(std::ostream& os, std::string_view sv) {
    for (unsigned char b : sv) {
        switch (b) {
        case '&':  os << "&amp;"; continue;
        case '<':  os << "&lt;";  continue;
        case '>':  os << "&gt;";  continue;
        case 9: case 10: case 13: os << static_cast<char>(b); continue;
        default: break;
        }
        if (b < 32) { os << '<' << control_char_tag_name(b) << "/>"; continue; }
        os << static_cast<char>(b);
    }
}

// Reads a utf8-instruction element (<name>...</name>) — mirrors
// decode_simple_text_element's own open/close-tag-consuming contract, but
// can't reuse it directly: the content is mixed (text runs interleaved
// with Table 3 empty-element tags), and read_text_content's own "stop at
// next '<'" contract only grabs one text run at a time, unlike every
// other XER primitive's simple (non-mixed) text content.
static DecodeResult decode_utf8_text(XerDecodeStream& s, const char* name, std::string& out) {
    if (auto r = xer_detail::consume_open_tag(s, name); !r) return r;
    for (;;) {
        out += xer_detail::xer_unescape(xer_detail::read_text_content(s));
        if (s.remaining().empty())
            return decode_err(DecodeError(std::string("XER: unterminated <") + name + ">"));
        auto peek = xer_detail::peek_tag(s);
        if (peek.closing && peek.name == name) {
            xer_detail::consume_tag(s);
            return decode_ok();
        }
        if (peek.self_closing) {
            int b = control_char_from_tag_name(peek.name);
            if (b < 0)
                return decode_err(DecodeError(std::string("XER: unknown control-character tag <") + peek.name + "/>"));
            xer_detail::consume_tag(s);
            out.push_back(static_cast<char>(b));
            continue;
        }
        return decode_err(DecodeError(std::string("XER: unexpected tag inside utf8 content of <") + name + ">"));
    }
}

// ---------------------------------------------------------------------------
// Handler classes

/// @brief Fallback for a dispatch-table slot with no XER codec. Encode
///        flags the stream as failed, decode returns an error, so a schema
///        construct the runtime cannot handle fails one record instead of
///        aborting the process.
struct ErrorXerHandler final : IXerTypeHandler {
    void encode(const XerCodec&, XerEncodeStream& s,
                const TypeDescriptor& def, const Asn1Object*) const override {
        std::string reason = std::string("XerCodec: unsupported: ") + def.name;
        s.set_encode_failed(reason.c_str());
    }
    DecodeResult decode(const XerCodec&, XerDecodeStream&,
                        const TypeDescriptor& def, Asn1Object*) const override {
        if (debug_flags() & DBG_XER)
            std::fprintf(stderr, "[XER-DEC] unsupported: %s\n", def.name);
        return decode_err(DecodeError(std::string("XerCodec: unsupported: ") + def.name));
    }
};

struct NullXerHandler final : IXerTypeHandler {
    void encode(const XerCodec&, XerEncodeStream& s,
                const TypeDescriptor& def, const Asn1Object*) const override {
        // asn1c uses self-closing <NULL/> when the tag name is the type name "NULL"
        // (SEQOF element or top-level), but <name></name> for named wrappers (CHOICE alts).
        if (def.name == std::string_view{"NULL"})
            s.os() << "<NULL/>\n";
        else
            s.os() << '<' << def.name << "></" << def.name << ">\n";
    }
    DecodeResult decode(const XerCodec&, XerDecodeStream& s,
                        const TypeDescriptor& def, Asn1Object*) const override {
        auto ti = xer_detail::consume_tag(s);
        if (ti.name != def.name || ti.closing)
            return decode_err(DecodeError(std::string("XER: expected <") + def.name + ">"));
        if (!ti.self_closing) {
            auto close = xer_detail::consume_tag(s);
            if (!close.closing || close.name != def.name)
                return decode_err(DecodeError(std::string("XER: expected </") + def.name + ">"));
        }
        return decode_ok();
    }
};

struct BooleanXerHandler final : IXerTypeHandler {
    void encode(const XerCodec&, XerEncodeStream& s,
                const TypeDescriptor& def, const Asn1Object* src) const override {
        bool v = static_cast<const Boolean*>(src)->value();
        s.os() << '<' << def.name << '>' << (v ? "<true/>" : "<false/>") << "</" << def.name << ">\n";
    }
    DecodeResult decode(const XerCodec&, XerDecodeStream& s,
                        const TypeDescriptor& def, Asn1Object* dest) const override {
        if (auto r = xer_detail::consume_open_tag(s, def.name); !r) return r;
        s.skip_whitespace();
        bool value;
        if (!s.remaining().empty() && s.remaining()[0] == '<') {
            // Standard BASIC-XER: EmptyElementBoolean (<true/> or <false/>).
            auto inner = xer_detail::consume_tag(s);
            if (inner.name == "true"  && inner.self_closing) { value = true; }
            else if (inner.name == "false" && inner.self_closing) { value = false; }
            else return decode_err(DecodeError("XER BOOLEAN: expected <true/> or <false/>"));
        } else if (s.lenient()) {
            // Non-standard: EXTENDED-XER TextBoolean (X.693 §10) — text "true"/"false".
            std::string_view rem = s.remaining();
            if (rem.substr(0, 4) == "true") { value = true; s.advance(4); }
            else if (rem.substr(0, 5) == "false") { value = false; s.advance(5); }
            else return decode_err(DecodeError("XER BOOLEAN: expected true or false"));
            s.skip_whitespace();
        } else {
            return decode_err(DecodeError("XER BOOLEAN: expected <true/> or <false/>"));
        }
        if (auto r = xer_detail::consume_close_tag(s, def.name); !r) return r;
        *static_cast<Boolean*>(dest) = Boolean{value};
        return decode_ok();
    }
};

struct IntegerXerHandler final : IXerTypeHandler {
    void encode(const XerCodec&, XerEncodeStream& s,
                const TypeDescriptor& def, const Asn1Object* src) const override {
        if (def.constraints.int_kind == Constraints::INT_U64) {
            uint64_t v = static_cast<const UInteger*>(src)->value();
            s.os() << '<' << def.name << '>' << v << "</" << def.name << ">\n";
        } else {
            int64_t v = static_cast<const Integer*>(src)->value();
            s.os() << '<' << def.name << '>' << v << "</" << def.name << ">\n";
        }
    }
    DecodeResult decode(const XerCodec&, XerDecodeStream& s,
                        const TypeDescriptor& def, Asn1Object* dest) const override {
        return xer_detail::decode_simple_text_element(s, def.name,
            [dest, &def](std::string_view text) -> DecodeResult {
                text = xer_detail::trim(text);
                if (def.constraints.int_kind == Constraints::INT_U64) {
                    uint64_t value = 0;
                    auto [ptr, ec] = std::from_chars(text.data(), text.data() + text.size(), value);
                    if (ec != std::errc{})
                        return decode_err(DecodeError("XER: invalid INTEGER value: " + std::string(text)));
                    static_cast<UInteger*>(dest)->set(value);
                } else {
                    int64_t value = 0;
                    auto [ptr, ec] = std::from_chars(text.data(), text.data() + text.size(), value);
                    if (ec != std::errc{})
                        return decode_err(DecodeError("XER: invalid INTEGER value: " + std::string(text)));
                    static_cast<Integer*>(dest)->set(value);
                }
                return decode_ok();
            });
    }
};

struct RealXerHandler final : IXerTypeHandler {
    /// @brief Encode a REAL element: a \c Decimal as its exact digits, any
    ///        other value as fixed-point text from value() or a special-value
    ///        element. Decode always gives a \c Double.
    /// @see X.693 §17.9 (XMLRealValue); X.680 §20.6.
    void encode(const XerCodec&, XerEncodeStream& s,
                const TypeDescriptor& def, const Asn1Object* src) const override {
        const Real& r = *static_cast<const Real*>(src);
        double d = r.value();
        auto& os = s.os();
        os << '<' << def.name << '>';
        if (r.storage() == Real::Storage::Decimal) {
            os << r.decimal_text();  // the exact base-10 value as a realnumber (X.680 §20.6)
        } else if (std::isnan(d)) {
            os << "<NOT-A-NUMBER/>";
        } else if (std::isinf(d)) {
            os << (d > 0 ? "<PLUS-INFINITY/>" : "<MINUS-INFINITY/>");
        } else if (d == 0.0) {
            os << (std::signbit(d) ? "-0" : "0");
        } else {
            int n = std::snprintf(nullptr, 0, "%.15f", d);
            std::string buf(n + 1, '\0');
            std::snprintf(buf.data(), n + 1, "%.15f", d);
            buf.resize(n);
            auto dot = buf.find('.');
            if (dot != std::string::npos) {
                std::size_t last = buf.size() - 1;
                while (last > dot + 1 && buf[last] == '0') --last;
                buf.resize(last + 1);
            }
            os << buf;
        }
        os << "</" << def.name << ">\n";
    }
    DecodeResult decode(const XerCodec&, XerDecodeStream& s,
                        const TypeDescriptor& def, Asn1Object* dest) const override {
        if (auto r = xer_detail::consume_open_tag(s, def.name); !r) return r;
        s.skip_whitespace();
        double d;
        if (!s.remaining().empty() && s.remaining()[0] == '<') {
            auto inner = xer_detail::consume_tag(s);
            if      (inner.name == "PLUS-INFINITY")  d = std::numeric_limits<double>::infinity();
            else if (inner.name == "MINUS-INFINITY") d = -std::numeric_limits<double>::infinity();
            else if (inner.name == "NOT-A-NUMBER")   d = std::numeric_limits<double>::quiet_NaN();
            else return decode_err(DecodeError("XER: unknown REAL special value: " + inner.name));
            if (!inner.self_closing) {
                auto close_inner = xer_detail::consume_tag(s);
                if (!close_inner.closing || close_inner.name != inner.name)
                    return decode_err(DecodeError("XER: malformed REAL special value"));
            }
        } else {
            auto text = xer_detail::read_text_content(s);
            text = xer_detail::trim(text);
            std::string buf(text);
            char* endp;
            d = std::strtod(buf.c_str(), &endp);
            if (endp != buf.c_str() + buf.size())
                return decode_err(DecodeError("XER: invalid REAL value: " + buf));
        }
        if (auto r = xer_detail::consume_close_tag(s, def.name); !r) return r;
        *static_cast<Real*>(dest) = Real{d};
        return decode_ok();
    }
};

struct BitStringXerHandler final : IXerTypeHandler {
    void encode(const XerCodec&, XerEncodeStream& s,
                const TypeDescriptor& def, const Asn1Object* src) const override {
        const BitString& bs = *static_cast<const BitString*>(src);
        auto& os = s.os();
        os << '<' << def.name << ">\n";
        std::size_t total = bs.bit_count();
        auto bytes = bs.bytes();
        if (total == 0) {
            os << s.indent(1) << "\n";
        } else {
            for (std::size_t i = 0; i < total; ) {
                os << s.indent(1);
                std::size_t line_end = std::min(i + 64, total);
                for (; i < line_end; ++i) {
                    int bit = (bytes[i / 8] >> (7 - (i % 8))) & 1;
                    os << (char)('0' + bit);
                }
                os << "\n";
            }
        }
        os << s.indent() << "</" << def.name << ">\n";
    }
    DecodeResult decode(const XerCodec&, XerDecodeStream& s,
                        const TypeDescriptor& def, Asn1Object* dest) const override {
        if (auto r = xer_detail::consume_open_tag(s, def.name); !r) return r;
        s.skip_whitespace();
        std::string_view rem = s.remaining();
        std::size_t pos = 0;
        std::string content;
        bool has_hex = false;
        while (pos < rem.size() && rem[pos] != '<') {
            char c = rem[pos++];
            if (xer_detail::xer_ws[(unsigned char)c]) continue;
            content += c;
            if ((c >= '2' && c <= '9') || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f'))
                has_hex = true;
            else if (c != '0' && c != '1')
                return decode_err(DecodeError("XER: invalid BIT STRING character"));
        }
        s.advance(pos);
        if (auto r = xer_detail::consume_close_tag(s, def.name); !r) return r;
        if (has_hex && !s.lenient())
            return decode_err(DecodeError("XER: hex BIT STRING requires lenient mode (non-standard extension)"));
        std::vector<uint8_t> bytes;
        uint8_t unused = 0;
        if (!content.empty()) {
            if (has_hex) {
                // Non-standard asn1c extension: hex pairs, one byte each, 0 unused bits.
                // (No production for this in X.680 §21 XMLBitStringValue grammar.)
                // NOTE: pure 0/1 hex strings (e.g. "0001") are indistinguishable from
                // binary and are decoded as binary — matches asn1c's own heuristic.
                if (content.size() % 2 != 0)
                    return decode_err(DecodeError("XER: odd-length hex BIT STRING"));
                auto hex_val = [](char c) -> uint8_t {
                    if (c >= '0' && c <= '9') return (uint8_t)(c - '0');
                    if (c >= 'A' && c <= 'F') return (uint8_t)(c - 'A' + 10);
                    return (uint8_t)(c - 'a' + 10);
                };
                bytes.reserve(content.size() / 2);
                for (std::size_t i = 0; i < content.size(); i += 2)
                    bytes.push_back((uint8_t)((hex_val(content[i]) << 4) | hex_val(content[i+1])));
                unused = 0;
            } else {
                // Standard xmlbstring (X.680 §21): each char is one bit.
                std::size_t n = content.size();
                bytes.resize((n + 7) / 8, 0);
                for (std::size_t i = 0; i < n; ++i)
                    if (content[i] == '1') bytes[i / 8] |= (uint8_t)(0x80 >> (i % 8));
                unused = (uint8_t)(bytes.size() * 8 - n);
            }
        }
        *static_cast<BitString*>(dest) = BitString{std::move(bytes), unused};
        return decode_ok();
    }
};

struct OctetStringXerHandler final : IXerTypeHandler {
    void encode(const XerCodec&, XerEncodeStream& s,
                const TypeDescriptor& def, const Asn1Object* src) const override {
        const OctetString& v = *static_cast<const OctetString*>(src);
        auto& os = s.os();
        os << '<' << def.name << '>';
        if (def.xer_encoding == XerEncoding::Base64) {
            auto sp = std::span<const uint8_t>(
                reinterpret_cast<const uint8_t*>(v.bytes().data()), v.bytes().size());
            os << base64_encode(sp);
        } else if (def.xer_encoding == XerEncoding::Utf8) {
            write_utf8_text(os, std::string_view(
                reinterpret_cast<const char*>(v.bytes().data()), v.bytes().size()));
        } else {
            write_hex_bytes(os, v.bytes());
        }
        os << "</" << def.name << ">\n";
    }
    DecodeResult decode(const XerCodec&, XerDecodeStream& s,
                        const TypeDescriptor& def, Asn1Object* dest) const override {
        if (def.xer_encoding == XerEncoding::Utf8) {
            std::string dec;
            auto r = decode_utf8_text(s, def.name, dec);
            if (!r) return r;
            *static_cast<OctetString*>(dest) = OctetString{
                reinterpret_cast<const uint8_t*>(dec.data()), dec.size()};
            return decode_ok();
        }
        bool b64 = def.xer_encoding == XerEncoding::Base64;
        return xer_detail::decode_simple_text_element(s, def.name,
            [dest, b64](std::string_view text) -> DecodeResult {
                std::string dec = b64 ? base64_decode(text) : parse_hex_bytes(text);
                *static_cast<OctetString*>(dest) = OctetString{
                    reinterpret_cast<const uint8_t*>(dec.data()), dec.size()};
                return decode_ok();
            });
    }
};

struct OidXerHandler final : IXerTypeHandler {
    void encode(const XerCodec&, XerEncodeStream& s,
                const TypeDescriptor& def, const Asn1Object* src) const override {
        xer_detail::encode_oid_impl<Oid>(s, def, src);
    }
    DecodeResult decode(const XerCodec&, XerDecodeStream& s,
                        const TypeDescriptor& def, Asn1Object* dest) const override {
        return xer_detail::decode_oid_impl<Oid>(s, def, dest);
    }
};

struct RelOidXerHandler final : IXerTypeHandler {
    void encode(const XerCodec&, XerEncodeStream& s,
                const TypeDescriptor& def, const Asn1Object* src) const override {
        xer_detail::encode_oid_impl<RelativeOid>(s, def, src);
    }
    DecodeResult decode(const XerCodec&, XerDecodeStream& s,
                        const TypeDescriptor& def, Asn1Object* dest) const override {
        return xer_detail::decode_oid_impl<RelativeOid>(s, def, dest);
    }
};

struct UtcTimeXerHandler final : IXerTypeHandler {
    void encode(const XerCodec&, XerEncodeStream& s,
                const TypeDescriptor& def, const Asn1Object* src) const override {
        xer_detail::encode_text_element(s, def,
            static_cast<const AsnStringBase*>(src)->str());
    }
    DecodeResult decode(const XerCodec&, XerDecodeStream& s,
                        const TypeDescriptor& def, Asn1Object* dest) const override {
        return xer_detail::decode_time_string<UtcTime>(s, def, dest);
    }
};

struct GenTimeXerHandler final : IXerTypeHandler {
    void encode(const XerCodec&, XerEncodeStream& s,
                const TypeDescriptor& def, const Asn1Object* src) const override {
        xer_detail::encode_text_element(s, def,
            static_cast<const AsnStringBase*>(src)->str());
    }
    DecodeResult decode(const XerCodec&, XerDecodeStream& s,
                        const TypeDescriptor& def, Asn1Object* dest) const override {
        return xer_detail::decode_time_string<GeneralizedTime>(s, def, dest);
    }
};

struct XerStringHandler final : IXerTypeHandler {
    void encode(const XerCodec&, XerEncodeStream& s,
                const TypeDescriptor& def, const Asn1Object* src) const override {
        xer_detail::encode_text_element(s, def,
            static_cast<const AsnStringBase*>(src)->str());
    }
    DecodeResult decode(const XerCodec&, XerDecodeStream& s,
                        const TypeDescriptor& def, Asn1Object* dest) const override {
        return xer_detail::decode_simple_text_element(s, def.name,
            [dest](std::string_view text) -> DecodeResult {
                static_cast<AsnStringBase*>(dest)->str().assign(text.data(), text.size());
                return decode_ok();
            });
    }
};

/// @brief XER of T61String, VideotexString, GraphicString and
///        GeneralString: their contents octets as unspaced uppercase hex,
///        the form asn1c writes for these kinds (OCTET STRING-like,
///        X.693 §12.2's hexadecimal form).
struct HexStringXerHandler final : IXerTypeHandler {
    /// @brief Write `<name>HEX</name>` for the string's contents octets.
    /// @param s    Output stream.
    /// @param def  The type's descriptor (element name).
    /// @param src  An AsnStringBase.
    void encode(const XerCodec&, XerEncodeStream& s,
                const TypeDescriptor& def, const Asn1Object* src) const override {
        const auto& sv = static_cast<const AsnStringBase*>(src)->str();
        auto& os = s.os();
        os << '<' << def.name << '>';
        write_hex_bytes(os, {reinterpret_cast<const uint8_t*>(sv.data()), sv.size()});
        os << "</" << def.name << ">\n";
    }
    DecodeResult decode(const XerCodec&, XerDecodeStream& s,
                        const TypeDescriptor& def, Asn1Object* dest) const override {
        return xer_detail::decode_simple_text_element(s, def.name,
            [dest](std::string_view text) -> DecodeResult {
                static_cast<AsnStringBase*>(dest)->str() = parse_hex_bytes(text);
                return decode_ok();
            });
    }
};

struct BmpStringXerHandler final : IXerTypeHandler {
    void encode(const XerCodec&, XerEncodeStream& s,
                const TypeDescriptor& def, const Asn1Object* src) const override {
        xer_detail::encode_wide_string<2>(s, def,
            static_cast<const AsnStringBase*>(src)->str());
    }
    DecodeResult decode(const XerCodec&, XerDecodeStream& s,
                        const TypeDescriptor& def, Asn1Object* dest) const override {
        return xer_detail::decode_simple_text_element(s, def.name,
            [dest](std::string_view text) -> DecodeResult {
                std::string out;
                std::size_t i = 0;
                while (i < text.size()) {
                    uint32_t cp = xer_detail::utf8_decode_cp(text.data(), text.size(), i);
                    out += (char)(uint8_t)(cp >> 8);
                    out += (char)(uint8_t)(cp & 0xFF);
                }
                static_cast<AsnStringBase*>(dest)->str().assign(out);
                return decode_ok();
            });
    }
};

struct UniversalStringXerHandler final : IXerTypeHandler {
    void encode(const XerCodec&, XerEncodeStream& s,
                const TypeDescriptor& def, const Asn1Object* src) const override {
        xer_detail::encode_wide_string<4>(s, def,
            static_cast<const AsnStringBase*>(src)->str());
    }
    DecodeResult decode(const XerCodec&, XerDecodeStream& s,
                        const TypeDescriptor& def, Asn1Object* dest) const override {
        return xer_detail::decode_simple_text_element(s, def.name,
            [dest](std::string_view text) -> DecodeResult {
                std::string out;
                std::size_t i = 0;
                while (i < text.size()) {
                    uint32_t cp = xer_detail::utf8_decode_cp(text.data(), text.size(), i);
                    out += (char)(uint8_t)(cp >> 24);
                    out += (char)(uint8_t)((cp >> 16) & 0xFF);
                    out += (char)(uint8_t)((cp >> 8) & 0xFF);
                    out += (char)(uint8_t)(cp & 0xFF);
                }
                static_cast<AsnStringBase*>(dest)->str().assign(out);
                return decode_ok();
            });
    }
};

/// @brief XER of an ANY / open type value: its whole TLV encoding as
///        unspaced uppercase hex, the form asn1c writes.
struct AnyXerHandler final : IXerTypeHandler {
    /// @brief Write `<name>HEX</name>` for the value's encoding.
    /// @param s    Output stream.
    /// @param def  The type's descriptor (element name).
    /// @param src  An OctetString holding the encoding.
    void encode(const XerCodec&, XerEncodeStream& s,
                const TypeDescriptor& def, const Asn1Object* src) const override {
        const OctetString& v = *static_cast<const OctetString*>(src);
        auto& os = s.os();
        os << '<' << def.name << '>';
        write_hex_bytes(os, v.bytes());
        os << "</" << def.name << ">\n";
    }
    DecodeResult decode(const XerCodec&, XerDecodeStream& s,
                        const TypeDescriptor& def, Asn1Object* dest) const override {
        return xer_detail::decode_simple_text_element(s, def.name,
            [dest](std::string_view text) -> DecodeResult {
                std::string bytes = parse_hex_bytes(text);
                *static_cast<OctetString*>(dest) = OctetString(
                    std::vector<uint8_t>(bytes.begin(), bytes.end()));
                return decode_ok();
            });
    }
};

/// @brief Store an XER/JER ENUMERATED identifier: the matching item, or for
///        an extensible type an unknown item (X.680 §52.1; X.693 §8.6.1,
///        §8.6.4: a BASIC-XER decoder accepts unknown enumerations).
/// @param def   The ENUMERATED type (def.enum_spec non-null).
/// @param ev    Destination value.
/// @param name  The identifier read.
/// @return False when the identifier is no item of a non-extensible type.
static bool set_enum_identifier(const TypeDescriptor& def, EnumValue& ev, std::string_view name) {
    const EnumSpec& spec = *def.enum_spec;
    for (int i = 0; i < spec.count; ++i) {
        if (name == spec.entries[i].name) {
            detail::RuntimeAccess::set_item(ev, spec.entries[i].value);
            return true;
        }
    }
    if (!spec.extensible) return false;
    if (detail::trace_unknown_kept())
        std::fprintf(stderr, "[UNKNOWN-EXT-KEEP] XER %s: ENUMERATED identifier \"%.*s\" — kept\n",
                     def.name, static_cast<int>(name.size()), name.data());
    detail::RuntimeAccess::set_identifier(ev);
    return true;
}

/// @brief The identifier XER writes for ENUMERATED value \p ev of \p def
///        (X.693 §9.3: an ENUMERATED value is named by its item), or null
///        with the encode failed: an unknown item of a newer schema version
///        is an unsupported extension (X.680 §52.1), and a number that is no item has no
///        XER form.
/// @param s    Stream to mark failed.
/// @param def  The ENUMERATED type.
/// @param ev   The value.
/// @return The item's identifier, or nullptr.
static const char* xer_enum_identifier(XerEncodeStream& s, const TypeDescriptor& def, const EnumValue& ev) {
    if (ev.is_unknown()) {
        s.set_encode_failed(enum_unknown_encode_error(def.name, ev, "XER").c_str());
        return nullptr;
    }
    long v = ev.value();
    const EnumSpec& spec = *def.enum_spec;
    int lo = 0, hi = spec.count - 1;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        if (spec.entries[mid].value == v) return spec.entries[mid].name;
        if (spec.entries[mid].value < v) lo = mid + 1; else hi = mid - 1;
    }
    s.set_encode_failed(enum_not_item_encode_error(def.name, v).c_str());
    return nullptr;
}

struct EnumeratedXerHandler final : IXerTypeHandler {
    /// @brief Encode an ENUMERATED as \c <Type><item/></Type> (X.693 §9.3).
    void encode(const XerCodec&, XerEncodeStream& s,
                const TypeDescriptor& def, const Asn1Object* src) const override {
        const char* name = xer_enum_identifier(s, def, *static_cast<const EnumValue*>(src));
        if (!name) return;
        s.os() << '<' << def.name << "><" << name << "/></" << def.name << ">\n";
    }
    /// @brief Decode \c <Type><item/></Type>; an unknown identifier of an
    ///        extensible type is kept as an unknown item (X.693 §8.6.4).
    DecodeResult decode(const XerCodec&, XerDecodeStream& s,
                        const TypeDescriptor& def, Asn1Object* dest) const override {
        auto outer = xer_detail::consume_tag(s);
        if (outer.name != def.name || outer.closing)
            return decode_err(DecodeError(std::string("XER: expected <") + def.name + ">"));
        auto inner = xer_detail::consume_tag(s);
        if (inner.name.empty() || inner.closing)
            return decode_err(DecodeError("XER: expected enum value tag"));
        if (!inner.self_closing) {
            auto close = xer_detail::consume_tag(s);
            if (!close.closing || close.name != inner.name)
                return decode_err(DecodeError("XER: malformed enum value tag"));
        }
        auto close_outer = xer_detail::consume_tag(s);
        if (!close_outer.closing || close_outer.name != def.name)
            return decode_err(DecodeError(std::string("XER: expected </") + def.name + ">"));
        if (set_enum_identifier(def, *static_cast<EnumValue*>(dest), inner.name))
            return decode_ok();
        return decode_err(DecodeError("XER: unknown enum value: " + inner.name));
    }
};

/// @brief Whether a SEQUENCE OF / SET OF with element type \p edef is
///        written as an "XMLValueList" (each value bare, no element tag)
///        rather than an "XMLDelimitedItemList".
/// @see X.680 §25.5 Table 5 — BOOLEAN, ENUMERATED and NULL; §25.6/§25.9 —
///      tags and type references are looked through.
static bool xer_value_list_element(const TypeDescriptor& edef) {
    if (edef.enum_spec) return true;
    Tag t = builtin_tag(edef);
    return t.cls == TagClass::Universal
        && (t.number == UniversalTag::Boolean || t.number == UniversalTag::Null);
}

struct SeqOfXerHandler final : IXerTypeHandler {
    /// @brief Write a SEQUENCE OF / SET OF as \c <name> + its elements +
    ///        \c </name>: an XMLDelimitedItemList (one element per line), or
    ///        for BOOLEAN/ENUMERATED/NULL elements an XMLValueList. An
    ///        ENUMERATED element holding an item of a newer schema version
    ///        has no identifier to write and fails the encode (X.680 §52.1:
    ///        kept for inspection only).
    /// @see X.680 §25.3-§25.11, X.693 §9.3.
    void encode(const XerCodec& codec, XerEncodeStream& s,
                const TypeDescriptor& def, const Asn1Object* src) const override {
        auto& os = s.os();
        const auto& spec  = *def.seq_of_spec;
        const auto& seq   = *static_cast<const SeqOfBase*>(src);
        std::size_t count = seq.count();
        const TypeDescriptor& edef = *spec.element;
        if (count == 0) {
            os << '<' << def.name << "></" << def.name << ">\n";
        } else if (xer_value_list_element(edef)) {
            encode_value_list(s, def, edef, seq, count);
        } else {
            os << '<' << def.name << '>';
            for (std::size_t i = 0; i < count; ++i) {
                const Asn1Object* eptr = seq.get_const(i);
                XerEncodeStream es = s.child();
                if (!edef.choice_spec) {
                    if (i == 0) os << '\n';
                    os << s.indent(1);
                }
                // X.693 §12: use declared element name when set, else edef.name
                if (spec.element_xer_tag) {
                    TypeDescriptor named = edef; named.name = spec.element_xer_tag;
                    codec.encode(es, named, eptr);
                } else {
                    codec.encode(es, edef, eptr);
                }
            }
            os << s.indent() << "</" << def.name << ">\n";
        }
    }
    /// @brief Read a SEQUENCE OF / SET OF written by encode(): an
    ///        XMLDelimitedItemList, or an XMLValueList for BOOLEAN /
    ///        ENUMERATED / NULL elements (X.693 §9.3). An ENUMERATED element
    ///        whose identifier the type does not define is kept as an unknown
    ///        item when the type is extensible (X.680 §52.1, X.693 §8.6.4),
    ///        and is an error otherwise.
    /// @param codec  The codec, for the elements' own decode.
    /// @param s      Input stream positioned at the opening tag.
    /// @param def    The SEQUENCE OF / SET OF type.
    /// @param dest   The SeqOfBase to fill.
    /// @return The first error, if any.
    DecodeResult decode(const XerCodec& codec, XerDecodeStream& s,
                        const TypeDescriptor& def, Asn1Object* dest) const override {
        {
            auto ti = xer_detail::consume_tag(s);
            if (ti.name != def.name || ti.closing || ti.self_closing)
                return decode_err(DecodeError(std::string("XER SEQUENCE OF: expected <") + def.name + ">"));
        }
        const auto& spec = *def.seq_of_spec;
        const TypeDescriptor& edef = *spec.element;
        SeqOfBase& seq = *static_cast<SeqOfBase*>(dest);
        std::size_t count = 0;
        for (;;) {
            auto ti = xer_detail::peek_tag(s);
            if (ti.closing && ti.name == def.name) { xer_detail::consume_tag(s); break; }
            if (ti.name.empty())
                return decode_err(DecodeError(
                    std::string("XER SEQUENCE OF: unexpected end in <") + def.name + ">"));
            seq.resize(++count);
            Asn1Object* eptr = seq.get_mut(count - 1);
            if (builtin_tag(edef) == Tag::universal(UniversalTag::Boolean)
                && (ti.name == "true" || ti.name == "false")) {
                // X.680 §25.5: BOOLEAN in SEQOF/SETOF — bare <true/> / <false/>
                auto vt = xer_detail::consume_tag(s);
                if (!vt.self_closing)
                    return decode_err(DecodeError("XER SEQOF BOOLEAN: expected <true/> or <false/>"));
                *static_cast<Boolean*>(eptr) = Boolean{vt.name == "true"};
            } else if (edef.enum_spec) {
                // X.693 §9.3: ENUMERATED in SEQOF/SETOF — bare <value/> (no type wrapper)
                auto vt = xer_detail::consume_tag(s);
                if (vt.closing || vt.name.empty())
                    return decode_err(DecodeError("XER SEQOF ENUM: expected value tag"));
                if (!vt.self_closing) {
                    auto cl = xer_detail::consume_tag(s);
                    if (!cl.closing || cl.name != vt.name)
                        return decode_err(DecodeError("XER SEQOF ENUM: malformed value tag"));
                }
                if (!set_enum_identifier(edef, *static_cast<EnumValue*>(eptr), vt.name))
                    return decode_err(DecodeError("XER SEQOF ENUM: unknown value: " + vt.name));
            } else {
                // X.693 §12: use declared element name when set, else edef.name
                if (spec.element_xer_tag) {
                    TypeDescriptor named = edef; named.name = spec.element_xer_tag;
                    auto r = codec.decode(s, named, eptr);
                    if (!r) return r;
                } else {
                    auto r = codec.decode(s, edef, eptr);
                    if (!r) return r;
                }
            }
        }
        return decode_ok();
    }
private:
    /// @brief Write an XMLValueList the way asn1c lays it out: SEQUENCE OF
    ///        values inline after \c <name>, SET OF values and NULL values
    ///        each on a new line, and the closing tag indented on the line
    ///        of the last value. A NULL value is the empty element
    ///        \c <Type/> of its type name (X.680 §25.4).
    /// @param s      Stream positioned at this SEQUENCE OF's own level.
    /// @param def    The SEQUENCE OF / SET OF descriptor.
    /// @param edef   Element descriptor (BOOLEAN, ENUMERATED or NULL).
    /// @param seq    The collection.
    /// @param count  Element count (non-zero).
    /// @see X.680 §25.3/§25.4 — XMLValueList, XMLValueOrEmpty.
    static void encode_value_list(XerEncodeStream& s, const TypeDescriptor& def,
                                  const TypeDescriptor& edef, const SeqOfBase& seq,
                                  std::size_t count) {
        auto& os = s.os();
        bool is_null = builtin_tag(edef) == Tag::universal(UniversalTag::Null);
        bool own_line = is_null || builtin_tag(def).number == UniversalTag::Set;
        os << '<' << def.name << '>';
        for (std::size_t i = 0; i < count; ++i) {
            const Asn1Object* eptr = seq.get_const(i);
            if (own_line) os << '\n' << s.indent(2);
            if (is_null) {
                os << '<' << edef.name << "/>";
            } else if (edef.enum_spec) {
                const char* name = xer_enum_identifier(s, edef, *static_cast<const EnumValue*>(eptr));
                if (!name) return;
                os << '<' << name << "/>";
            } else {
                os << (static_cast<const Boolean*>(eptr)->value() ? "<true/>" : "<false/>");
            }
        }
        os << s.indent() << "</" << def.name << ">\n";
    }
};

/// @brief XER form of a contained field (\c Containing<T>, X.682 §11):
///        hex, or the inner value as an XMLTypedValue in place of the hex
///        (X.680 §22.4, X.693 §3.2.12), or inline plus the raw bytes in an
///        XML comment (`inline_raw`, an extension). Decode accepts every form.
struct ContainedXer {
    static ContainedText mode(const TypeDescriptor& def, const ContainedOptions* opts) {
        return opts && opts->xer ? *opts->xer : def.contained->xer;
    }

    static void encode(const XerCodec& codec, XerEncodeStream& s,
                       const TypeDescriptor& def, const Asn1Object* src) {
        const auto& cb = *static_cast<const ContainedBase*>(src);
        const ContainedSpec& cs = *def.contained;
        std::vector<uint8_t> scratch;
        std::string err;
        auto wire = contained_wire_bytes(def, cb, ContainedEncoding::Ber, s.contained(), scratch, err);
        if (!err.empty()) s.set_encode_failed(err.c_str());
        auto& os = s.os();
        ContainedText m = mode(def, s.contained());
        if (m == ContainedText::Hex || !cb.has_value()) {
            os << '<' << def.name << '>';
            write_hex_bytes(os, wire);
            os << "</" << def.name << ">\n";
            return;
        }
        const TypeDescriptor& idef = *cs.inner_def;
        os << '<' << def.name << ">\n" << s.indent(1);
        XerEncodeStream is = s.child();
        if (idef.kind == TypeKind::Choice) {
            os << '<' << idef.name << '>';
            codec.encode(is, idef, cb.value_object());
            os << s.indent(1) << "</" << idef.name << ">\n";
        } else {
            codec.encode(is, idef, cb.value_object());
        }
        if (m == ContainedText::InlineRaw) {
            os << s.indent(1) << "<!-- raw: ";
            write_hex_bytes(os, wire);
            os << " -->\n";
        }
        os << s.indent() << "</" << def.name << ">\n";
    }

    static DecodeResult decode(const XerCodec& codec, XerDecodeStream& s,
                               const TypeDescriptor& def, Asn1Object* dest) {
        auto& cb = *static_cast<ContainedBase*>(dest);
        const ContainedSpec& cs = *def.contained;
        if (auto r = xer_detail::consume_open_tag(s, def.name); !r) return r;
        auto rem = s.remaining();
        auto p = xer_detail::skip_ws(rem, 0);
        bool typed = p + 1 < rem.size() && rem[p] == '<' && rem[p + 1] != '/' && rem[p + 1] != '!';
        if (!typed) {
            auto text = xer_detail::read_text_content(s);
            std::string raw = parse_hex_bytes(xer_detail::trim(text));
            cb.set_raw_from_wire({reinterpret_cast<const uint8_t*>(raw.data()), raw.size()}, ContainedEncoding::Ber);
            return xer_detail::consume_close_tag(s, def.name);
        }
        const TypeDescriptor& idef = *cs.inner_def;
        Asn1Object* inner = cb.emplace_value_object(*cs.ops);
        if (idef.kind == TypeKind::Choice) {
            if (auto r = xer_detail::consume_open_tag(s, idef.name); !r) return r;
            if (auto r = codec.decode(s, idef, inner); !r) return r;
            if (auto r = xer_detail::consume_close_tag(s, idef.name); !r) return r;
        } else if (auto r = codec.decode(s, idef, inner); !r) {
            return r;
        }
        // Optional `<!-- raw: HEX -->` (inline_raw): the authoritative bytes.
        std::string raw;
        bool have_raw = false;
        rem = s.remaining();
        p = xer_detail::skip_ws(rem, 0);
        if (rem.substr(p, 4) == "<!--") {
            auto end = rem.find("-->", p + 4);
            if (end == std::string_view::npos) return decode_err(DecodeError("XER: unterminated comment"));
            auto body = xer_detail::trim(rem.substr(p + 4, end - p - 4));
            if (body.substr(0, 4) == "raw:") {
                raw = parse_hex_bytes(xer_detail::trim(body.substr(4)));
                have_raw = true;
            }
            s.advance(end + 3);
        }
        // XER/JER carry an outer-encoding field's contents as BER (the
        // same rules their hex form uses, see ContainedXer/ContainedJer).
        ContainedEncoding enc = cs.encoding == ContainedEncoding::Outer ? ContainedEncoding::Ber : cs.encoding;
        if (!have_raw) {
            const ContainedDecoders& reg = s.contained() ? s.contained()->registry() : ContainedDecoders::defaults();
            std::vector<uint8_t> out;
            std::string err;
            ContainedEncodeArgs ea{*inner, cs, enc, reg, s.contained()};
            if (!ContainedDecoders::encode_value(ea, out, err))
                return decode_err(DecodeError(std::string(def.name) + ": " + err));
            raw.assign(reinterpret_cast<const char*>(out.data()), out.size());
        }
        cb.set_raw_for_value({reinterpret_cast<const uint8_t*>(raw.data()), raw.size()}, enc);
        return xer_detail::consume_close_tag(s, def.name);
    }
};

struct SequenceXerHandler final : IXerTypeHandler {
    /// @brief Encode a SEQUENCE/SET as an element per present member
    ///        (X.693 §9.3); a member holding a CHOICE alternative of a newer
    ///        schema version is left out (optional_member_encoded); as a
    ///        mandatory member of a present extension addition group it
    ///        fails the encode (optional_member_encoded).
    /// @param s    Output stream; marked failed as described.
    /// @param def  The SEQUENCE/SET type.
    /// @param src  The value to write.
    void encode(const XerCodec& codec, XerEncodeStream& s,
                const TypeDescriptor& def, const Asn1Object* src) const override {
        auto& os = s.os();
        const auto& spec = *def.sequence_spec;
        bool any_present = false;
        for (int i = 0; i < spec.count; ++i) {
            const auto& mbr = spec.members[i];
            if (!mbr.type_descriptor) continue;
            if (mbr.optional && !optional_member_encoded(spec, i, src)) continue;
            any_present = true;
            break;
        }
        if (!any_present) {
            os << '<' << def.name << "></" << def.name << ">\n";
            return;
        }
        os << '<' << def.name << ">\n";
        // Contained members (sorted indices), walked by a cursor so a
        // member costs one compare; only for a type that has any.
        const int* cnext = def.has_contained ? spec.contained_members : nullptr;
        const int* cend  = def.has_contained ? spec.contained_members + spec.contained_count : nullptr;
        for (int i = 0; i < spec.count; ++i) {
            bool contained = cnext != cend && *cnext == i;
            if (contained) ++cnext;
            const auto& mbr = spec.members[i];
            if (!mbr.type_descriptor) continue;
            if (mbr.optional && !optional_member_encoded(spec, i, src)) continue;
            const Asn1Object* mptr = mbr.optional_ops.member_ptr(src, mbr.offset);
            TypeDescriptor mdef = *mbr.type_descriptor;
            mdef.name = mbr.name;
            if (contained) {
                os << s.indent(1);
                XerEncodeStream ms = s.child();
                ContainedXer::encode(codec, ms, mdef, mptr);
            } else if (mdef.choice_spec) {
                os << s.indent(1) << '<' << mbr.name << '>';
                XerEncodeStream ms = s.child();
                codec.encode(ms, mdef, mptr);
                os << s.indent(1) << "</" << mbr.name << ">\n";
            } else {
                os << s.indent(1);
                XerEncodeStream ms = s.child();
                codec.encode(ms, mdef, mptr);
            }
        }
        os << s.indent() << "</" << def.name << ">\n";
    }
    DecodeResult decode(const XerCodec& codec, XerDecodeStream& s,
                        const TypeDescriptor& def, Asn1Object* dest) const override {
        {
            auto ti = xer_detail::consume_tag(s);
            if (ti.name != def.name || ti.closing || ti.self_closing)
                return decode_err(DecodeError(
                    std::string("XER SEQUENCE: expected <") + def.name + ">"));
        }
        const auto& spec = *def.sequence_spec;
        // Contained members (sorted indices), walked by a cursor so a
        // member costs one compare; only for a type that has any.
        const int* cnext = def.has_contained ? spec.contained_members : nullptr;
        const int* cend  = def.has_contained ? spec.contained_members + spec.contained_count : nullptr;
        for (int i = 0; i < spec.count; ++i) {
            bool contained = cnext != cend && *cnext == i;
            if (contained) ++cnext;
            const auto& mbr = spec.members[i];
            if (!mbr.type_descriptor) continue;
            if (mbr.optional) {
                auto pk = xer_detail::peek_tag(s);
                bool present = (pk.name == mbr.name && !pk.closing && !pk.self_closing);
                mbr.optional_ops.set_present(dest, present);
                if (!present) continue;
            }
            Asn1Object* mptr = mbr.optional_ops.member_ptr(dest, mbr.offset);
            TypeDescriptor mdef = *mbr.type_descriptor;
            mdef.name = mbr.name;
            if (contained) {
                if (auto r = ContainedXer::decode(codec, s, mdef, mptr); !r) return r;
            } else if (mdef.choice_spec) {
                if (auto r = xer_detail::consume_open_tag(s, mbr.name); !r) return r;
                auto r = codec.decode(s, mdef, mptr);
                if (!r) return r;
                if (auto r2 = xer_detail::consume_close_tag(s, mbr.name); !r2) return r2;
            } else {
                auto r = codec.decode(s, mdef, mptr);
                if (!r) return r;
            }
        }
        {
            auto ti = xer_detail::consume_tag(s);
            if (ti.name != def.name || !ti.closing)
                return decode_err(DecodeError(
                    std::string("XER SEQUENCE: expected </") + def.name + ">"));
        }
        // Contained fields that arrived as hex: decode their inner value
        // (those given inline are already decoded).
        if (def.has_contained) {
            std::string err;
            if (!decode_contained_members(def, dest, ContainedEncoding::Ber, s.depth(), s.contained(), err))
                return decode_err(DecodeError(std::string(def.name) + "." + err));
        }
        return decode_ok();
    }
};

struct ChoiceXerHandler final : IXerTypeHandler {
    /// @brief Write a CHOICE as its selected alternative's element inside
    ///        \c <name> (X.693 §9.3, X.680 §29). A CHOICE with nothing
    ///        selected fails the encode; one holding an alternative of a
    ///        newer schema version fails with choice_unknown_encode_error:
    ///        it is an unsupported extension, kept for inspection, which no
    ///        encoder writes (X.680 §52.1).
    /// @param codec  The codec, for the alternative's own encode.
    /// @param s      Output stream; marked failed as described.
    /// @param def    The CHOICE type (def.choice_spec non-null).
    /// @param src    The ChoiceInterface to write.
    void encode(const XerCodec& codec, XerEncodeStream& s,
                const TypeDescriptor& def, const Asn1Object* src) const override {
        auto& os = s.os();
        const auto& spec = *def.choice_spec;
        const ChoiceInterface* ch = static_cast<const ChoiceInterface*>(src);
        int pr = ch->_present;
        if (pr <= 0 || pr > spec.count) {
            auto ext = ch->unknown_extension();
            std::string reason = ext
                ? choice_unknown_encode_error(def.name, *ext, "XER")
                : std::string("CHOICE ") + def.name + ": no alternative selected";
            s.set_encode_failed(reason.c_str());
            return;
        }
        const auto& alt = spec.alternatives[pr - 1];
        if (!alt.type_descriptor) { s.set_encode_failed((std::string("CHOICE ") + def.name + ": alternative " + alt.name + " has no codec").c_str()); return; }
        TypeDescriptor adef = *alt.type_descriptor;
        adef.name = alt.name;
        const Asn1Object* mptr = alt.get_const_fn(ch);
        if (def.has_contained && adef.contained) {
            os << '\n' << s.indent(1);
            XerEncodeStream as = s.child();
            ContainedXer::encode(codec, as, adef, mptr);
        } else if (adef.choice_spec) {
            os << '\n' << s.indent(1) << '<' << alt.name << '>';
            XerEncodeStream as = s.child();
            codec.encode(as, adef, mptr);
            os << s.indent(1) << "</" << alt.name << ">\n";
        } else {
            os << '\n' << s.indent(1);
            XerEncodeStream as = s.child();
            codec.encode(as, adef, mptr);
        }
    }
    /// @brief Decode a CHOICE (BASIC-XER, X.680 XMLChoiceValue): the element name picks the
    ///        alternative, selected with emplace_alt before its content is
    ///        decoded; a failing content leaves it selected with a partial value.
    DecodeResult decode(const XerCodec& codec, XerDecodeStream& s,
                        const TypeDescriptor& def, Asn1Object* dest) const override {
        auto ti = xer_detail::peek_tag(s);
        const auto& spec = *def.choice_spec;
        ChoiceInterface* ch = static_cast<ChoiceInterface*>(dest);
        for (int i = 0; i < spec.count; ++i) {
            const auto& alt = spec.alternatives[i];
            if (ti.name != alt.name) continue;
            if (!alt.type_descriptor)
                return decode_err(DecodeError(
                    std::string("XER CHOICE: no descriptor for ") + alt.name));
            TypeDescriptor adef = *alt.type_descriptor;
            adef.name = alt.name;
            if (ch->_present != i + 1) {
                ch->emplace_alt(alt, i + 1);
            }
            Asn1Object* mptr = alt.get_mut_fn(ch);
            if (def.has_contained && adef.contained) {
                if (auto r = ContainedXer::decode(codec, s, adef, mptr); !r) return r;
            } else if (adef.choice_spec) {
                if (auto r = xer_detail::consume_open_tag(s, alt.name); !r) return r;
                auto r = codec.decode(s, adef, mptr);
                if (!r) return r;
                if (auto r2 = xer_detail::consume_close_tag(s, alt.name); !r2) return r2;
            } else {
                auto r = codec.decode(s, adef, mptr);
                if (!r) return r;
            }
            if (!def.has_contained) return decode_ok();
            std::string err;
            if (!decode_contained_alternative(def, dest, ContainedEncoding::Ber, s.depth(), s.contained(), err))
                return decode_err(DecodeError(std::string(def.name) + "." + err));
            return decode_ok();
        }
        return decode_err(DecodeError(
            std::string("XER CHOICE: unknown alternative <") + std::string(ti.name) + ">"));
    }
};

// ---------------------------------------------------------------------------
// Singletons

static const ErrorXerHandler           s_error;
static const NullXerHandler            s_null;
static const BooleanXerHandler         s_boolean;
static const IntegerXerHandler         s_integer;
static const RealXerHandler            s_real;
static const BitStringXerHandler       s_bitstring;
static const OctetStringXerHandler     s_octetstring;
static const OidXerHandler             s_oid;
static const RelOidXerHandler          s_reloid;
static const UtcTimeXerHandler         s_utctime;
static const GenTimeXerHandler         s_gentime;
static const XerStringHandler          s_xer_string;
static const HexStringXerHandler       s_hex_string;
static const BmpStringXerHandler       s_bmp_string;
static const UniversalStringXerHandler s_universal_string;
static const AnyXerHandler             s_any;
static const EnumeratedXerHandler      s_enumerated;
static const SeqOfXerHandler           s_seqof;
static const SequenceXerHandler        s_sequence;
static const ChoiceXerHandler          s_choice;

} // anonymous namespace

// ---------------------------------------------------------------------------
// Dispatch tables

const IXerTypeHandler* const XerCodec::comp_dispatch_[6] = {
    &s_error,      // [0] Primitive — routed to prim_dispatch_, never lands here
    &s_any,        // [1] Any
    &s_enumerated, // [2] Enumerated
    &s_sequence,   // [3] Sequence / SET
    &s_choice,     // [4] Choice
    &s_seqof,      // [5] SeqOf / SET OF
};

const IXerTypeHandler* const XerCodec::prim_dispatch_[32] = {
    &s_error,          // [ 0] EndOfContents
    &s_boolean,        // [ 1] Boolean
    &s_integer,        // [ 2] Integer
    &s_bitstring,      // [ 3] BitString
    &s_octetstring,    // [ 4] OctetString (base64)
    &s_null,           // [ 5] Null
    &s_oid,            // [ 6] OID
    &s_xer_string,     // [ 7] ObjectDescriptor
    &s_error,          // [ 8] External
    &s_real,           // [ 9] Real
    &s_error,          // [10] Enumerated   — TypeKind::Enumerated → comp_dispatch_
    &s_error,          // [11] EmbeddedPdv
    &s_xer_string,     // [12] Utf8String
    &s_reloid,         // [13] RelativeOid
    &s_error,          // [14] (unassigned)
    &s_error,          // [15] (unassigned)
    &s_error,          // [16] Sequence     — TypeKind::Sequence → comp_dispatch_
    &s_error,          // [17] Set          — TypeKind::Sequence → comp_dispatch_
    &s_xer_string,     // [18] NumericString
    &s_xer_string,     // [19] PrintableString
    &s_hex_string,     // [20] T61String
    &s_hex_string,     // [21] VideotexString
    &s_xer_string,     // [22] Ia5String
    &s_utctime,        // [23] UtcTime
    &s_gentime,        // [24] GeneralizedTime
    &s_hex_string,     // [25] GraphicString
    &s_xer_string,     // [26] VisibleString
    &s_hex_string,     // [27] GeneralString
    &s_universal_string,// [28] UniversalString
    &s_error,          // [29] CharacterString
    &s_bmp_string,     // [30] BmpString
    &s_error,          // [31] LongForm
};

// ---------------------------------------------------------------------------
// XerCodec public entry points

namespace {

// X.680 §16.2 / X.693 §8.3.1: the XML *document element* (the outermost
// value in a standalone XER encoding) is always an "XMLTypedValue" —
// `<TypeName>...</TypeName>` — regardless of what kind of type it is.
// Every other type already produces this shape at any nesting depth
// (SEQUENCE/SET/ENUMERATED/etc. always write their own name as a
// wrapper), so it's only visible for CHOICE: X.693's *member*-position
// rule for CHOICE genuinely has no wrapper (the alternative's own tag is
// enough — see ChoiceXerHandler's own doc), which is right for CHOICE
// nested inside a SEQUENCE/SET/CHOICE, but wrong at the true document
// root, where there's no enclosing member to supply one (confirmed
// against real asn1c output, which does wrap: `<Alt4>\n<str>j</str>
// </Alt4>`, not `<str>j</str>`).
//
// `XerCodec::encode` is the single funnel every recursive XER encode
// passes through (composite handlers call back into `codec.encode`,
// never straight into a nested handler), so counting its calls on the
// stream tells the outermost call from every nested one. Decode needs no
// counter of its own: a CHOICE is at the root exactly when it is the
// first constructed level the stream's `DecodeDepth` holds.

/// @brief One \c XerCodec::encode call in progress on a stream's
///        \c codec_calls() count, released on scope exit.
class XerEncodeCallScope {
    int& calls_;
public:
    explicit XerEncodeCallScope(int& calls) : calls_(calls) { ++calls_; }
    ~XerEncodeCallScope() { --calls_; }
    XerEncodeCallScope(const XerEncodeCallScope&) = delete;
    XerEncodeCallScope& operator=(const XerEncodeCallScope&) = delete;
    /// @return True inside the outermost encode call on the stream.
    bool is_root() const { return calls_ == 1; }
};

} // namespace

void XerCodec::encode(IEncodeStream& dst,
                      const TypeDescriptor& def,
                      const Asn1Object* src) const
{
    validate_on_encode("XER", def, src);
    auto& s = static_cast<XerEncodeStream&>(dst);
    XerEncodeCallScope scope{s.codec_calls()};
    bool wrap = scope.is_root() && def.kind == TypeKind::Choice;
    if (wrap) s.os() << '<' << def.name << '>';
    if (def.kind == TypeKind::Primitive)
        // prim_dispatch_ is indexed by the builtin's universal tag number
        // (builtin_tag), to pick which XER rendering style applies — never
        // by def.tag itself, which is the type's *wire* tag and can be
        // context/application/private class after the type assignment's
        // own [n] (X.680 §31.2), IMPLICIT or EXPLICIT. Its number can
        // coincide with a *different* builtin's universal tag number
        // (e.g. [APPLICATION 3] matches BIT STRING's universal tag 3).
        prim_dispatch_[builtin_tag(def).number]->encode(*this, s, def, src);
    else
        comp_dispatch_[(int)def.kind]->encode(*this, s, def, src);
    // The alternative's element already ends with a newline (ChoiceXerHandler
    // writes each alternative as a complete line), so the closing tag
    // follows directly, as in asn1c's output.
    if (wrap) s.os() << "</" << def.name << ">\n";
}

DecodeResult XerCodec::decode(IDecodeStream& src,
                               const TypeDescriptor& def,
                               Asn1Object* dest) const
{
    auto& s = static_cast<XerDecodeStream&>(src);
    DecodeDepthGuard depth_guard{s.depth(), def};
    if (depth_guard.exceeded()) return decode_err(DecodeError(DecodeDepthGuard::message(def)));
    bool wrap = def.kind == TypeKind::Choice && s.depth().levels() == 1;
    if (wrap) {
        if (auto r = xer_detail::consume_open_tag(s, def.name); !r) return r;
    }
    DecodeResult res = decode_ok();
    if (def.kind == TypeKind::Primitive)
        // See the matching comment in encode() above.
        res = prim_dispatch_[builtin_tag(def).number]->decode(*this, s, def, dest);
    else
        res = comp_dispatch_[(int)def.kind]->decode(*this, s, def, dest);
    if (!res) return res;
    if (wrap) {
        if (auto r = xer_detail::consume_close_tag(s, def.name); !r) return r;
    }
    validate_on_decode("XER", def, dest);
    return res;
}

} // namespace asn1
