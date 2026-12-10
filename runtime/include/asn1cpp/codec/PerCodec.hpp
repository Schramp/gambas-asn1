#pragma once
#include <algorithm>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <numeric>
#include <vector>
#include <span>
#include "ICodec.hpp"
#include "Constraints.hpp"
#include "Debug.hpp"
#include "DecodeDepth.hpp"
#include "../Tag.hpp"
#include "../Asn1Object.hpp"
#include "../SeqOfBase.hpp"
#include "../types/Real.hpp"
#include "../types/BitString.hpp"
#include "../types/OctetString.hpp"
#include "../types/Oid.hpp"
#include "../types/Strings.hpp"
#include "../codec/BerWriter.hpp"
#include "../codec/BerReader.hpp"

namespace asn1 { struct ContainedOptions; }

namespace asn1 {

// ---------------------------------------------------------------------------
// Bit-level stream wrappers for PER (UPER)

/// @brief \c IEncodeStream adapter for PER — writes bit-by-bit into a \c std::vector<uint8_t>.
///
/// Construct on the stack, pass by reference to \c PerCodec::encode().
/// @code
/// std::vector<uint8_t> buf;
/// asn1::PerEncodeStream s{buf};
/// asn1::PerCodec::instance().encode(s, MyType::asn_DEF, &obj);
/// s.flush();  // pad final byte
/// @endcode
/// @see X.691 — Packed Encoding Rules (PER).
class PerEncodeStream : public IEncodeStream {
    std::vector<uint8_t>& buf_;
    const ContainedOptions* contained_ = nullptr;
    uint8_t current_{0};
    int     bits_{0};
    bool    encode_failed_{false};

    void put_bits_impl(uint64_t value, int n) {
        for (int i = n - 1; i >= 0; --i) {
            int bit = (value >> i) & 1;
            current_ |= static_cast<uint8_t>(bit << (7 - bits_));
            if (++bits_ == 8) { buf_.push_back(current_); current_ = 0; bits_ = 0; }
        }
    }
public:
    /// @brief Construct wrapping \p buf.  \p buf must outlive this stream.
    explicit PerEncodeStream(std::vector<uint8_t>& buf) : buf_(buf) {}

    /// @brief Contained-value settings of this encode (nullptr: defaults).
    const ContainedOptions* contained() const { return contained_; }
    /// @brief Set the contained-value settings (registry for re-encoding
    ///        modified contained values).
    void set_contained(const ContainedOptions* c) { contained_ = c; }

    /// @brief Current write position in bits (committed bytes × 8 + pending bits).
    int bit_pos() const { return static_cast<int>(buf_.size()) * 8 + bits_; }

    /// @brief Write the low \p n bits of \p value MSB-first.
    void put_bits(uint64_t value, int n) {
        if (n > 0 && (debug_flags() & DBG_PER)) {
            int off = bit_pos();
            std::fprintf(stderr, "[PER-ENC] @%4d +%2d ", off, n);
            for (int i = n-1; i >= 0; --i) std::fprintf(stderr, "%d", (int)((value>>i)&1));
            std::fprintf(stderr, " (%llu)\n", (unsigned long long)value);
        }
        put_bits_impl(value, n);
    }

    // put_bits(val, n, field_name) — named overload.
    // Compile with -DASN1CPP_PER_TRACE to include field-name logging (runtime-gated by DBG_PER).
    // Without ASN1CPP_PER_TRACE: field_name discarded, delegates to put_bits(val, n).
    void put_bits(uint64_t value, int n, const char* field_name) {
#ifdef ASN1CPP_PER_TRACE
        if (n > 0 && (debug_flags() & DBG_PER)) {
            int off = bit_pos();
            std::fprintf(stderr, "[PER-ENC] @%4d +%2d %-24s ", off, n, field_name);
            for (int i = n-1; i >= 0; --i) std::fprintf(stderr, "%d", (int)((value>>i)&1));
            std::fprintf(stderr, " (%llu)\n", (unsigned long long)value);
        }
        put_bits_impl(value, n);
#else
        (void)field_name;
        put_bits(value, n);
#endif
    }

    /// @brief Pad and flush the current partial byte to the buffer.
    /// Must be called after the last \c put_bits() to ensure the final byte is committed.
    void flush() {
        if (bits_ > 0 || buf_.empty()) { buf_.push_back(current_); current_ = 0; bits_ = 0; }
    }

    /// @brief Signal a constraint violation during encode.
    /// The caller must return immediately after calling this; bits already in the buffer
    /// are discarded by the call site on encode failure.
    void set_encode_failed(const char* reason) {
        encode_failed_ = true;
        if (debug_flags() & DBG_PER)
            std::fprintf(stderr, "[PER-ENC] constraint violation: %s\n", reason);
    }
    /// @return True if any constraint violation was signalled during this encode.
    bool encode_failed() const { return encode_failed_; }

    std::vector<uint8_t>& buf() { return buf_; }
};

/// @brief \c IDecodeStream adapter for PER — reads bit-by-bit from a byte span.
///
/// Construct on the stack, pass by reference to \c PerCodec::decode().
/// @code
/// asn1::PerDecodeStream s{data_span};
/// MyType obj{};
/// auto ok = asn1::PerCodec::instance().decode(s, MyType::asn_DEF, &obj);
/// @endcode
/// @see X.691 — Packed Encoding Rules (PER).
class PerDecodeStream : public IDecodeStream {
    std::span<const uint8_t> buf_;
    int byte_pos_{0};
    int bit_pos_{0};
    int skipped_ext_count_{0};
    DecodeDepth depth_;
    const ContainedOptions* contained_ = nullptr;
public:
    /// @brief Construct over \p buf.  \p buf must outlive this stream.
    explicit PerDecodeStream(std::span<const uint8_t> buf) : buf_(buf) {}
    /// @brief Construct over \p buf at nesting depth \p depth with
    ///        contained-value settings \p contained (the bytes of a contained
    ///        value, decoded at the depth of its field).
    PerDecodeStream(std::span<const uint8_t> buf, const DecodeDepth& depth,
                    const ContainedOptions* contained)
        : buf_(buf), depth_(depth), contained_(contained) {}

    /// @brief Create a stream over an open type's octets (X.691 §11.2), at
    ///        this stream's decode nesting depth.
    /// @param buf  The open type's contents; must outlive the new stream.
    PerDecodeStream sub(std::span<const uint8_t> buf) const {
        PerDecodeStream s{buf};
        s.depth_ = depth_;
        s.contained_ = contained_;
        return s;
    }

    /// @brief The decode nesting depth; see \c DecodeDepth.
    DecodeDepth& depth() { return depth_; }
    /// @brief Contained-value settings of this decode (nullptr: defaults).
    const ContainedOptions* contained() const { return contained_; }
    /// @brief Set the contained-value settings; sub-streams inherit them.
    void set_contained(const ContainedOptions* c) { contained_ = c; }
    /// @brief Byte offset just past the last bit read (for a contained
    ///        value's trailing-octet check).
    std::size_t bytes_used() const {
        return static_cast<std::size_t>(byte_pos_) + (bit_pos_ ? 1u : 0u);
    }

    /// @brief Number of extensions this schema version does not know, skipped
    ///        or kept as an unknown CHOICE alternative, since the last
    ///        \c reset_skipped_extensions().
    /// Non-zero indicates a version skew between encoder and decoder schemas.
    int  skipped_extensions() const { return skipped_ext_count_; }
    /// @brief Reset the skipped-extension counter to zero.
    void reset_skipped_extensions()  { skipped_ext_count_ = 0; }

    /// @brief Return true when all input bits have been consumed.
    bool at_end() const override {
        return byte_pos_ >= static_cast<int>(buf_.size());
    }

    /// @brief Read and consume \p n bits, returning them as a \c uint64_t (MSB-first).
    Expected<uint64_t, DecodeError> get_bits(int n) {
        int off = bit_pos();
        uint64_t result = 0;
        for (int i = 0; i < n; ++i) {
            if (byte_pos_ >= static_cast<int>(buf_.size())) {
                if (debug_flags() & DBG_PER)
                    std::fprintf(stderr, "[PER-DEC] @%4d +%2d EOF (total=%d)\n",
                                 off, n, total_bits());
                return make_unexpected<uint64_t, DecodeError>(
                    DecodeError("PER: unexpected end of data"));
            }
            int bit = (buf_[byte_pos_] >> (7 - bit_pos_)) & 1;
            result = (result << 1) | static_cast<uint64_t>(bit);
            if (++bit_pos_ == 8) { ++byte_pos_; bit_pos_ = 0; }
        }
        if (debug_flags() & DBG_PER) {
            std::fprintf(stderr, "[PER-DEC] @%4d +%2d ", off, n);
            for (int i = n-1; i >= 0; --i) std::fprintf(stderr, "%d", (int)((result>>i)&1));
            std::fprintf(stderr, " (%llu)\n", (unsigned long long)result);
        }
        return result;
    }

    /// @brief Whole octets left to read from the current bit position.
    std::size_t remaining_octets() const {
        const std::size_t used = static_cast<std::size_t>(byte_pos_) + (bit_pos_ ? 1u : 0u);
        return used >= buf_.size() ? 0 : buf_.size() - used;
    }

    /// @brief Read and consume \p n whole octets into \p out in one step:
    ///        a memcpy at an octet boundary, else two shifts per octet. Used
    ///        by per_detail::append_octets for open types (X.691 §11.2) and
    ///        OCTET STRING contents (§17), instead of one get_bits(8) per octet.
    /// @param out  Destination of \p n octets.
    /// @param n    Number of octets.
    /// @return The error when fewer than \p n octets remain; nothing is consumed then.
    DecodeResult get_octets(uint8_t* out, std::size_t n) {
        if (n > remaining_octets()) {
            if (debug_flags() & DBG_PER)
                std::fprintf(stderr, "[PER-DEC] @%4d +%zu octets EOF (total=%d)\n", bit_pos(), n, total_bits());
            return decode_err(DecodeError("PER: unexpected end of data"));
        }
        if (n == 0) return decode_ok();
        const uint8_t* src = buf_.data() + byte_pos_;
        if (bit_pos_ == 0) {
            std::memcpy(out, src, n);
        } else {
            const int sh = bit_pos_;
            for (std::size_t i = 0; i < n; ++i)
                out[i] = static_cast<uint8_t>((src[i] << sh) | (src[i + 1] >> (8 - sh)));
        }
        if (debug_flags() & DBG_PER) {
            std::fprintf(stderr, "[PER-DEC] @%4d +%zu octets:", bit_pos(), n);
            for (std::size_t i = 0; i < n; ++i) std::fprintf(stderr, " %02x", out[i]);
            std::fprintf(stderr, "\n");
        }
        byte_pos_ += static_cast<int>(n);
        return decode_ok();
    }

private:
    friend class PerCodec;
    int  bit_pos()    const { return byte_pos_ * 8 + bit_pos_; }
    int  total_bits() const { return static_cast<int>(buf_.size()) * 8; }
    DecodeResult skip_open_type();          // defined in PerCodec.cpp
    void increment_skipped_extensions() { ++skipped_ext_count_; }
};

// ---------------------------------------------------------------------------
// PER inline helpers (accessible to handler classes and callers)

namespace per_detail {

/// Fragment granularity of X.691 §10.9.3.8: 16K items.
inline constexpr std::size_t kFragmentUnit = 16384;

/// @brief X.691 §10.9.3.6–10.9.3.7 length determinant for \p n < 16K:
///        short form (≤127, one octet) or long form (two octets, top bits
///        0b10). A count of 16K or more is only valid together with its
///        items, through put_length_and_items().
inline void put_length(PerEncodeStream& stream, std::size_t n) {
    assert(n < kFragmentUnit && "lengths >= 16K need put_length_and_items");
    if (n <= 127) {
        stream.put_bits(n, 8);
    } else {
        stream.put_bits(0x80 | (n >> 8), 8);
        stream.put_bits(n & 0xFF, 8);
    }
}

/// @brief Decode counterpart of put_length(); a fragment header (0b11) is
///        an error here, since only get_length_and_items() consumes fragments.
inline Expected<std::size_t, DecodeError> get_length(PerDecodeStream& stream) {
    auto first = stream.get_bits(8);
    if (!first) return make_unexpected<std::size_t, DecodeError>(first.error());
    if (!(*first & 0x80)) return static_cast<std::size_t>(*first);
    if ((*first & 0xC0) == 0x80) {
        auto second = stream.get_bits(8);
        if (!second) return make_unexpected<std::size_t, DecodeError>(second.error());
        return static_cast<std::size_t>((*first & 0x3F) << 8 | *second);
    }
    return make_unexpected<std::size_t, DecodeError>(
        DecodeError("PER: fragmented length where a single length is required"));
}

/// @brief Writes a general length determinant for \p n items followed by
///        the items, fragmenting at 16K (X.691 §10.9.3.5–10.9.3.8).
/// @param n     Total item count (octets, bits, characters or components).
/// @param items Callable `(std::size_t from, std::size_t to)` writing the
///              items with indices in [from, to).
/// @note While 16K or more items remain, a header octet 0b11000kkk
///       announces k (1..4) blocks of 16K items, then the remaining count is
///       encoded the same way; a remainder of 0 yields the trailing 00 octet
///       of the §10.9.3.8.3 note.
template<typename WriteItems>
inline void put_length_and_items(PerEncodeStream& stream, std::size_t n, WriteItems&& items) {
    std::size_t start = 0;
    for (;;) {
        std::size_t rem = n - start;
        if (rem < kFragmentUnit) {
            put_length(stream, rem);
            items(start, n);
            return;
        }
        std::size_t k = std::min<std::size_t>(rem / kFragmentUnit, 4);
        stream.put_bits(0xC0 | k, 8);
        items(start, start + k * kFragmentUnit);
        start += k * kFragmentUnit;
    }
}

/// @brief Decode counterpart of put_length_and_items(): reads every
///        fragment, handing each item count to \p items.
/// @param items Callable `(std::size_t m) -> DecodeResult` reading m items.
/// @return The total item count.
template<typename ReadItems>
inline Expected<std::size_t, DecodeError> get_length_and_items(PerDecodeStream& stream, ReadItems&& items) {
    std::size_t total = 0;
    for (;;) {
        auto first = stream.get_bits(8);
        if (!first) return make_unexpected<std::size_t, DecodeError>(first.error());
        if ((*first & 0xC0) == 0xC0) {
            std::size_t k = *first & 0x3F;
            if (k < 1 || k > 4)
                return make_unexpected<std::size_t, DecodeError>(
                    DecodeError("PER: fragment multiplier outside 1..4"));
            if (auto r = items(k * kFragmentUnit); !r)
                return make_unexpected<std::size_t, DecodeError>(r.error());
            total += k * kFragmentUnit;
            continue;
        }
        std::size_t n = *first;
        if (*first & 0x80) {
            auto second = stream.get_bits(8);
            if (!second) return make_unexpected<std::size_t, DecodeError>(second.error());
            n = ((*first & 0x3F) << 8) | *second;
        }
        if (auto r = items(n); !r)
            return make_unexpected<std::size_t, DecodeError>(r.error());
        return total + n;
    }
}

/// @brief General length plus octets (open types, OID/REAL contents).
inline void put_octets(PerEncodeStream& stream, const uint8_t* data, std::size_t n) {
    put_length_and_items(stream, n, [&](std::size_t from, std::size_t to) {
        for (std::size_t i = from; i < to; ++i) stream.put_bits(data[i], 8);
    });
}

/// @brief Append \p m octets from \p stream to \p out (a byte container
///        with resize/data: \c std::vector<uint8_t>, \c std::string). The
///        count is checked against the input first, so a length determinant
///        larger than the input allocates nothing.
/// @param stream  Stream positioned at the octets.
/// @param out     Container the octets are appended to; unchanged on error.
/// @param m       Number of octets.
/// @return The error when fewer than \p m octets remain.
template<typename Out>
inline DecodeResult append_octets(PerDecodeStream& stream, Out& out, std::size_t m) {
    if (m > stream.remaining_octets())
        return stream.get_octets(nullptr, m);  // reports the end of data
    const std::size_t at = out.size();
    out.resize(at + m);
    return stream.get_octets(reinterpret_cast<uint8_t*>(out.data()) + at, m);
}

/// @brief Decode counterpart of put_octets(), appending the octets to \p out
///        (see append_octets). Length determinant and fragments per X.691
///        §11.9; each fragment's octets are read in one step.
/// @param stream  Stream positioned at the length determinant.
/// @param out     Container the octets are appended to.
/// @return The read error, if any; \p out then holds the octets of the
///         fragments read completely.
template<typename Out>
inline DecodeResult get_octets_into(PerDecodeStream& stream, Out& out) {
    auto n = get_length_and_items(stream, [&](std::size_t m) { return append_octets(stream, out, m); });
    if (!n) return decode_err(n.error());
    return decode_ok();
}

/// @brief Decode counterpart of put_octets().
/// @param stream  Stream positioned at the length determinant.
/// @return The octets, or the read error.
inline Expected<std::vector<uint8_t>, DecodeError> get_octets(PerDecodeStream& stream) {
    std::vector<uint8_t> out;
    if (auto r = get_octets_into(stream, out); !r)
        return make_unexpected<std::vector<uint8_t>, DecodeError>(r.error());
    return out;
}

/// @brief Read \p n octets (a known-length field, e.g. a fixed-size OCTET STRING).
/// @param stream  Stream positioned at the octets.
/// @param n       Number of octets.
/// @return The octets, or the read error.
inline Expected<std::vector<uint8_t>, DecodeError> read_bytes(PerDecodeStream& stream, std::size_t n) {
    std::vector<uint8_t> out;
    if (auto r = append_octets(stream, out, n); !r)
        return make_unexpected<std::vector<uint8_t>, DecodeError>(r.error());
    return out;
}

template<typename T>
inline void encode_ber_content(PerEncodeStream& stream, const Asn1Object* src) {
    std::vector<uint8_t> ber;
    { BerWriter w{ber}; BerTraits<T>::encode(w, *static_cast<const T*>(src)); }
    uint8_t content_len = ber[1];
    put_length(stream, content_len);
    for (int i = 0; i < content_len; ++i) stream.put_bits(ber[2 + i], 8);
}

template<typename T>
inline DecodeResult decode_ber_content(PerDecodeStream& stream, Asn1Object* dest) {
    auto len_r = get_length(stream);
    if (!len_r) return decode_err(len_r.error());
    auto content = read_bytes(stream, *len_r);
    if (!content) return decode_err(content.error());
    std::vector<uint8_t> ber;
    const auto tag = BerTraits<T>::tag();
    ber.push_back(static_cast<uint8_t>(tag.number));
    ber.push_back(static_cast<uint8_t>(*len_r));
    ber.insert(ber.end(), content->begin(), content->end());
    BerReader r{ber};
    auto v = BerTraits<T>::decode(r);
    if (!v) return decode_err(v.error());
    *static_cast<T*>(dest) = *v;
    return decode_ok();
}

} // namespace per_detail

// ---------------------------------------------------------------------------
// Per-type handler interface

class PerCodec;

/// @brief Internal per-type PER handler interface.
/// Not part of the public API — use \c PerCodec directly.
struct IPerTypeHandler {
    virtual ~IPerTypeHandler() = default;
    virtual void encode(const PerCodec& codec, PerEncodeStream& stream,
                        const TypeDescriptor& def, const Asn1Object* src) const = 0;
    virtual DecodeResult decode(const PerCodec& codec, PerDecodeStream& stream,
                                const TypeDescriptor& def, Asn1Object* dest) const = 0;
};

// ---------------------------------------------------------------------------
// PerCodec — generic PER encode/decode driven by TypeDescriptor tables

/// @brief PER codec singleton: the UNALIGNED variant (UPER, X.691 §10–§30).
///        The ALIGNED variant (APER) is not implemented.
///
/// The interface mirrors \c BerCodec and \c XerCodec; all encode/decode logic is
/// table-driven.  The singleton is stateless and thread-safe.
///
/// **Note:** PER support is fully implemented for all SEQUENCE, CHOICE, SEQUENCE OF,
/// ENUMERATED, INTEGER (constrained), and common string types.  Verify constraint
/// coverage for your schema before using in production.
///
/// @see X.691 — Packed Encoding Rules; \c BerCodec — BER equivalent.
class PerCodec : public ICodec {
public:
    /// @brief Return the process-wide \c PerCodec singleton.
    static PerCodec& instance() {
        static PerCodec inst;
        return inst;
    }

    /// @brief Return \c "PER".
    const char* name() const override { return "PER"; }

    /// @brief PER-encode \p src into the \c PerEncodeStream wrapped by \p dst.
    /// Call \c PerEncodeStream::flush() after encode to commit the final partial byte.
    /// @param dst  Must be a \c PerEncodeStream.
    /// @param def  TypeDescriptor of the value.
    /// @param src  Source object; must not be null.
    void encode(IEncodeStream& dst,
                const TypeDescriptor& def,
                const Asn1Object* src) const override;

    /// @brief PER-decode from \p src into \p dest.
    /// \p dest must be default-constructed before the call.
    /// @param src   Must be a \c PerDecodeStream.
    /// @param def   TypeDescriptor of the expected type.
    /// @param dest  Pre-allocated, default-constructed target object.
    /// @return \c DecodeResult — check with \c .has_value().
    DecodeResult decode(IDecodeStream& src,
                        const TypeDescriptor& def,
                        Asn1Object* dest) const override;

    // Codec-internal helpers — for use by PerCodec handler classes only.
    static int           stream_bit_pos(const PerEncodeStream& s) { return s.bit_pos(); }
    static int           stream_bit_pos(const PerDecodeStream& s) { return s.bit_pos(); }
    static int           stream_total_bits(const PerDecodeStream& s) { return s.total_bits(); }
    static DecodeResult  skip_ext(PerDecodeStream& s) { return s.skip_open_type(); }
    /// @brief Read the open-type octets (X.691 §11.2) of an extension this
    ///        schema version does not know into \p out, counted like a
    ///        skipped one. Appends straight into the caller's storage, so an
    ///        unknown CHOICE alternative is copied once.
    /// @param s    Stream positioned at the open-type field.
    /// @param out  Byte container the octets are appended to.
    /// @return The read error, if any.
    template<typename Out>
    static DecodeResult take_ext(PerDecodeStream& s, Out& out) {
        auto r = per_detail::get_octets_into(s, out);
        if (r) s.increment_skipped_extensions();
        return r;
    }
};

} // namespace asn1
