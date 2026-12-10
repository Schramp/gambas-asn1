#include "CppBackend.hpp"
#include "asn1cpp/Tag.hpp"
#include "asn1cpp/codec/Constraints.hpp"
#include <algorithm>
#include <array>
#include <cmath>
#include <limits>
#include <set>

namespace asn1::codegen {

/// @brief Format a tag decision as a C++ `asn1::Tag{...}` literal string.
/// @param tag_spec The decision to format (class, number, encoding form).
/// @return A C++ expression string, e.g. `"asn1::Tag{asn1::TagClass::Context, 1, false}"`.
std::string CppBackend::format_tag_literal(const TypeTagSpec& tag_spec) const {
    static constexpr const char* kTagClassLiterals[4] = {
        "asn1::TagClass::Universal", "asn1::TagClass::Application",
        "asn1::TagClass::Private", "asn1::TagClass::Context"};
    return std::format("asn1::Tag{{{}, {}, {}}}", kTagClassLiterals[tag_class_index(tag_spec.cls)],
                        tag_spec.number, tag_spec.constructed ? "true" : "false");
}

/// @brief Format a resolved TypeDescriptorRefSpec as a C++ reference
///        expression to the target's `TypeDescriptor`. Generator decides
///        *which* form applies (needs resolver access); this only renders
///        the C++ syntax.
/// @param spec The resolved decision (kind + builtin/name).
/// @return A C++ expression string, e.g. `"&asn1::asn_DEF_Integer"`,
///         `"&Foo::asn_DEF"`, `"&asn_DEF_Bar"`, or `"nullptr"`.
std::string CppBackend::format_type_descriptor_ref(const TypeDescriptorRefSpec& spec) const {
    using BT = ast::BuiltinType;
    switch (spec.kind) {
    case TypeDescriptorRefKind::Builtin:
        switch (spec.builtin) {
        case BT::Integer:           return "&asn1::asn_DEF_Integer";
        case BT::Boolean:           return "&asn1::asn_DEF_Boolean";
        case BT::Null:              return "&asn1::asn_DEF_Null";
        case BT::Real:              return "&asn1::asn_DEF_Real";
        case BT::BitString:         return "&asn1::asn_DEF_BitString";
        case BT::ObjectIdentifier:  return "&asn1::asn_DEF_Oid";
        case BT::RelativeOid:       return "&asn1::asn_DEF_RelativeOid";
        case BT::UtcTime:           return "&asn1::asn_DEF_UtcTime";
        case BT::GeneralizedTime:   return "&asn1::asn_DEF_GeneralizedTime";
        case BT::OctetString:       return "&asn1::asn_DEF_OctetString";
        case BT::Utf8String:        return "&asn1::asn_DEF_Utf8String";
        case BT::Ia5String:         return "&asn1::asn_DEF_Ia5String";
        case BT::NumericString:     return "&asn1::asn_DEF_NumericString";
        case BT::PrintableString:   return "&asn1::asn_DEF_PrintableString";
        case BT::T61String:         return "&asn1::asn_DEF_T61String";
        case BT::VisibleString:     return "&asn1::asn_DEF_VisibleString";
        case BT::GeneralString:     return "&asn1::asn_DEF_GeneralString";
        case BT::GraphicString:     return "&asn1::asn_DEF_GraphicString";
        case BT::UniversalString:   return "&asn1::asn_DEF_UniversalString";
        case BT::BmpString:         return "&asn1::asn_DEF_BmpString";
        case BT::VideotexString:    return "&asn1::asn_DEF_VideotexString";
        case BT::ObjectDescriptor:  return "&asn1::asn_DEF_ObjectDescriptor";
        case BT::Any:               return "&asn1::asn_DEF_Any";
        default:                    return "nullptr";
        }
    case TypeDescriptorRefKind::ClassScoped:  return std::format("&{}::asn_DEF", spec.name);
    case TypeDescriptorRefKind::FreeStanding: return std::format("&asn_DEF_{}", spec.name);
    case TypeDescriptorRefKind::MemberOwnTable: return "&" + spec.name;
    case TypeDescriptorRefKind::None:
    default:                                  return "nullptr";
    }
}

/// @brief Format an X.693 §21 XER encoding decision as a C++ `asn1::XerEncoding::...` literal.
/// @param enc The resolved encoding (Default/Base64/Utf8).
/// @return The matching runtime enumerator's fully-qualified name.
std::string xer_encoding_literal(ast::XerEncoding enc) {
    switch (enc) {
    case ast::XerEncoding::Base64: return "asn1::XerEncoding::Base64";
    case ast::XerEncoding::Utf8:   return "asn1::XerEncoding::Utf8";
    default:                       return "asn1::XerEncoding::Default";
    }
}

/// @brief Name stem of the runtime's built-in alphabet tables for a
///        restricted string type (`asn1::k_<stem>_alpha` / `k_<stem>_enc`
///        in `<asn1cpp/codec/Alphabets.hpp>`), or nullptr for types without
///        a fixed alphabet.
/// @param bt  Built-in type tag.
/// @return `"numeric"`, `"printable"`, `"ia5"`, `"visible"`, or nullptr.
/// @see X.680 §41 — restricted character string types and their alphabets.
static const char* builtin_alphabet_stem(ast::BuiltinType bt) {
    using BT = ast::BuiltinType;
    switch (bt) {
    case BT::NumericString:   return "numeric";
    case BT::PrintableString: return "printable";
    case BT::Ia5String:       return "ia5";
    case BT::VisibleString:   return "visible";
    default:                  return nullptr;
    }
}

/// @brief Generate the alphabet constraint fields of a restricted string
///        subtype without a FROM: the built-in type's own tables.
///
/// Points straight at the runtime's `inline constexpr` tables rather than
/// copying the fields of the built-in `asn_DEF_*`: an `extern const`
/// object's members are no constant expression, so a copy would make the
/// generated descriptor dynamically initialized, in an order across
/// translation units that C++ leaves unspecified. `alphabet_bits` stays 0,
/// as in the built-in descriptors: PER encodes these types with the
/// type's own character width, not the table index.
///
/// @param bt  Built-in type whose alphabet the subtype keeps.
/// @return Constraint fragment, e.g. `", .alphabet=asn1::k_numeric_alpha, …"`, or `""`.
/// @see X.680 §41; X.691 §30.5.
static std::string builtin_alphabet_refs(ast::BuiltinType bt) {
    const char* stem = builtin_alphabet_stem(bt);
    if (!stem) return "";
    return std::format(
        ", .alphabet=asn1::k_{0}_alpha"
        ", .alphabet_size=sizeof(asn1::k_{0}_alpha)"
        ", .encode_table=asn1::k_{0}_enc",
        stem);
}

/// @brief Emit static FROM-alphabet lookup tables (decode + encode arrays)
///        into a generated `.cpp` file.
/// @param os       Output stream for the generated `.cpp` file.
/// @param prefix   Name prefix used for the static arrays (e.g. `"asn_FROM_MyStr"`).
/// @param alphabet Sorted FROM-alphabet character values (non-empty).
/// @see X.691 §26.5 — known-multiplier character string PER encoding.
void emit_from_alphabet_arrays(std::ostream& os, const std::string& prefix,
                                const std::vector<uint8_t>& alphabet) {
    // Decode table: alphabet[constrained_idx] → char value (sorted, same as input).
    os << std::format("static const uint8_t {}_alpha[{}] = {{", prefix, alphabet.size());
    for (int i = 0; i < static_cast<int>(alphabet.size()); ++i) {
        if (i) os << ", ";
        os << static_cast<int>(alphabet[i]);
    }
    os << "};\n";
    // Encode table: encode_table[char_value] → constrained_idx, or 0xFFFF if not in alphabet.
    std::array<uint16_t, 256> enc;
    enc.fill(0xFFFFu);
    for (int i = 0; i < static_cast<int>(alphabet.size()); ++i)
        enc[alphabet[i]] = static_cast<uint16_t>(i);
    os << std::format("static const uint16_t {}_enc[256] = {{\n", prefix);
    for (int i = 0; i < 256; ++i) {
        if (i % 16 == 0) os << "  ";
        if (enc[i] == 0xFFFFu) os << "0xFFFFu";
        else                   os << enc[i];
        if (i < 255) os << (i % 16 == 15 ? ",\n" : ", ");
    }
    os << "\n};\n";
}

/// @brief Return a `Constraints` aggregate-initializer string for a character string type.
/// @param flags         Constraints::flags bitmask (SIZE_CONSTRAINED, EXTENSIBLE, …).
/// @param sc_range_bits Bits needed for SIZE range encoding.
/// @param sc_lower      SIZE lower bound.
/// @param sc_upper      SIZE upper bound.
/// @param alphabet      Sorted FROM-alphabet character values; empty = no FROM constraint.
/// @param alpha_prefix  Name prefix of the static arrays emitted by emit_from_alphabet_arrays;
///                      empty when alphabet is empty.
/// @param builtin_bt    Base string type whose built-in alphabet tables the subtype keeps
///                      when there is a SIZE constraint but no FROM constraint. nullopt = skip.
/// @return Initializer string, e.g. `"{ .flags=8, .size_lower=6, .size_upper=6, … }"`.
/// @see X.691 §26.5 (character string PER encoding); X.691 §12 (size constraints).
std::string make_string_constraints_init(
    int flags, int sc_range_bits, int64_t sc_lower, int64_t sc_upper,
    const std::vector<uint8_t>& alphabet,
    const std::string& alpha_prefix,
    std::optional<ast::BuiltinType> builtin_bt) {
    int val_lb      = alphabet.empty() ? 0 : static_cast<int>(alphabet[0]);
    int val_ub      = alphabet.empty() ? 0 : static_cast<int>(alphabet.back());
    int alpha_bits  = alphabet.empty() ? 0
        : Backend::alphabet_bits_for(static_cast<int>(alphabet.size()));
    // When builtin_bt is set, alphabet_bits keeps its default 0, as in the built-in
    // descriptor (see builtin_alphabet_refs).
    std::string s;
    if (builtin_bt) {
        s = std::format(
            "{{ .flags={}, .lower_bound={}, .upper_bound={}, "
            ".size_range_bits={}, .size_lower={}, .size_upper={}",
            flags, val_lb, val_ub, sc_range_bits, sc_lower, sc_upper);
    } else {
        s = std::format(
            "{{ .flags={}, .lower_bound={}, .upper_bound={}, "
            ".size_range_bits={}, .size_lower={}, .size_upper={}, .alphabet_bits={}",
            flags, val_lb, val_ub, sc_range_bits, sc_lower, sc_upper, alpha_bits);
    }
    if (!alphabet.empty() && !alpha_prefix.empty()) {
        // FROM constraint: emit inline static arrays.
        s += std::format(
            ", .alphabet={0}_alpha, .alphabet_size={1}u, .encode_table={0}_enc",
            alpha_prefix, alphabet.size());
    } else if (builtin_bt) {
        // No FROM constraint but restricted type: the built-in type's own tables.
        s += builtin_alphabet_refs(*builtin_bt);
    }
    s += " }";
    return s;
}

void emit_type_descriptor(std::ostream& os,
                           const std::string& cname,
                           const std::string& xer_name,
                           const std::string& tag_expr,
                           bool has_enum, bool has_seq,
                           bool has_choice, bool has_seqof,
                           const std::string& kind,
                           const std::string& per_handler,
                           const std::string& ber_handler,
                           bool use_class_scope,
                           // True when this type's own top-level [n] tag
                           // is EXPLICIT (X.690 §8.14.3; tag_expr is the
                           // outer wrapper tag, natural_tag_expr the real
                           // inner tag BerCodec::encode/decode wraps and
                           // unwraps around). natural_tag_expr — the
                           // builtin's universal tag — is non-empty whenever
                           // tag_expr is not that universal tag, IMPLICIT or
                           // EXPLICIT (X.680 §31.2). Both are appended as
                           // trailing TypeDescriptor::is_explicit/natural_tag
                           // field values; an untagged type emits nothing
                           // extra and relies on the fields' default member
                           // initializers, as xer_encoding does.
                           bool is_explicit,
                           const std::string& natural_tag_expr,
                           bool has_contained) {
    auto sp = [&](bool h) -> std::string {
        if (!h) return "nullptr";
        return use_class_scope ? std::format("&{}::asn_SPC", cname)
                               : std::format("&asn_SPC_{}", cname);
    };
    if (use_class_scope)
        os << std::format("const asn1::TypeDescriptor {}::asn_DEF = {{\n", cname);
    else
        os << std::format("const asn1::TypeDescriptor asn_DEF_{} = {{\n", cname);
    os << std::format("    \"{}\",\n", xer_name);
    os << std::format("    {},\n", tag_expr);
    os << std::format("    {}, {}, {}, {}, {{}} /* constraints */,\n",
                      sp(has_enum), sp(has_seq), sp(has_choice), sp(has_seqof));
    os << std::format("    false, {} /* kind */,\n", kind);
    os << std::format("    {} /* per_handler */,\n", per_handler);
    os << std::format("    {} /* ber_handler */,\n", ber_handler);
    os << std::format("    asn1::TypeLifecycleOps(asn1::TypeTag<{}>{{}}) /* lifecycle */,\n", cname);
    if (has_contained) {
        os << std::format("    asn1::XerEncoding::Default, {}, {}, nullptr, true /* is_explicit, natural_tag, contained, has_contained */\n",
                          is_explicit ? "true" : "false", natural_tag_expr.empty() ? "{}" : natural_tag_expr);
    } else if (is_explicit || !natural_tag_expr.empty()) {
        os << std::format("    asn1::XerEncoding::Default, {}, {} /* is_explicit, natural_tag */\n",
                          is_explicit ? "true" : "false", natural_tag_expr);
    }
    os << "};\n\n";
}

/// @brief Emit the header part of an ENUMERATED type: an `asn1::EnumValue`
///        subclass with the values as a plain inner enum, comparable
///        with another value and with an `Enm` constant in either order.
///
/// An extensible type also gets the enumerator `UnknownItem`, which
/// `present()` returns for an item of a newer schema version (X.680 §52.1)
/// so a `switch` can never take an item's branch for it. Its value is the
/// smallest number that is no item. ASN.1 identifiers start with a lowercase
/// letter (X.680 §12.3), so the name cannot clash with an item. `set(long)`
/// takes items only; the encoders refuse anything else.
/// @param spec  Backend-agnostic ENUMERATED decision.
/// @param os    Declaration (.hpp) buffer.
/// @see X.680 §20 (enumerated type).
void CppBackend::emit_enumerated_declaration(const EnumeratedSpec& spec, std::ostream& os) const {
    const std::string& cname = spec.type_name;

    // class inheriting EnumValue — plain inner enum so values leak into class scope
    os << std::format("class {} : public asn1::EnumValue {{\npublic:\n", cname);
    // Enum values are plain enum (not enum class) — they inject into class scope.
    // Reserve all generated method names so values can't clash with them.
    os << "    enum Enm : long {\n";
    for (const auto& v : spec.values) {
        os << std::format("        {} = {},\n",
            escape(type_name(v.asn1_name), {"present", "value_", "value", "set", "set_item", "Enm", "unknown_", "Unknown",
                                       "UnknownItem", "is_unknown",
                                       "unknown_kind", "set_unknown_value", "set_unknown_ordinal",
                                       "set_unknown_identifier"}),
            cpp_int64_literal(v.value));
    }
    if (spec.extensible) {
        std::set<int64_t> used;
        for (const auto& v : spec.values) used.insert(v.value);
        int64_t sentinel = std::numeric_limits<int64_t>::min();
        while (used.count(sentinel)) ++sentinel;
        os << "        /* extensible */\n";
        os << std::format("        UnknownItem = {},\n", cpp_int64_literal(sentinel));
    }
    os << "    };\n";
    os << std::format("    {}() = default;\n", cname);
    os << std::format("    {}(Enm v) {{ set_item(static_cast<long>(v)); }}\n", cname);
    os << std::format("    {}& operator=(Enm v) {{ set_item(static_cast<long>(v)); return *this; }}\n", cname);
    os << "    bool set(long v) { if (asn_SPC.find(v) < 0) return false; set_item(v); return true; }\n";
    // Only operator== is emitted: C++20 rewrites != and the reversed operand
    // order from it. Value-to-value comparison is EnumValue's hidden friend.
    if (spec.extensible) {
        os << "    Enm present() const { return is_unknown() ? UnknownItem : static_cast<Enm>(value_); }\n";
        os << "    bool operator==(Enm v) const { return is_unknown() ? v == UnknownItem : value_ == static_cast<long>(v); }\n";
    } else {
        os << "    Enm present() const { return static_cast<Enm>(value_); }\n";
        os << "    bool operator==(Enm v) const { return value_ == static_cast<long>(v); }\n";
    }
    os << std::format("    static const asn1::EnumEntry    asn_MAP_value2enum[{}];\n",
                       static_cast<int>(spec.values.size()));
    os << "    static const asn1::EnumSpec     asn_SPC;\n";
    os << "    static const asn1::TypeDescriptor asn_DEF;\n";
    os << "};\n\n";
}

/// @brief Emit the tables of an ENUMERATED type: the value-sorted
///        `asn_MAP_value2enum`, the PER root-value order, `asn_SPC` and `asn_DEF`.
/// @param spec  Backend-agnostic ENUMERATED decision.
/// @param os    Definition (.cpp) buffer.
/// @see X.691 §14 (PER enumerated index in root-value order).
void CppBackend::emit_enumerated_definition(const EnumeratedSpec& spec, std::ostream& os) const {
    const std::string& cname = spec.type_name;

    // value2enum table (sorted by value for binary search)
    const auto& sorted = spec.sorted_values;

    os << std::format("const asn1::EnumEntry {}::asn_MAP_value2enum[] = {{\n", cname);
    for (const auto& v : sorted)
        os << std::format("    {{ {}, \"{}\" }},\n", cpp_int64_literal(v.value), v.asn1_name);
    os << "};\n\n";

    // PER: root values in definition order (ordinal -> value mapping). File-local — not in header.
    os << std::format("static const long asn_PER_{}_value_order[] = {{\n", cname);
    for (int i = 0; i < spec.root_count; ++i)
        os << std::format("    {},\n", cpp_int64_literal(spec.values[i].value));
    os << "};\n\n";

    // EnumSpec
    os << std::format("const asn1::EnumSpec {}::asn_SPC = {{\n", cname);
    os << std::format("    {}::asn_MAP_value2enum,\n", cname);
    os << std::format("    {},\n", static_cast<int>(sorted.size()));
    os << std::format("    {}, /* extensible */\n", spec.extensible ? "true" : "false");
    os << std::format("    {}, /* root_count */\n", spec.root_count);
    os << std::format("    asn_PER_{}_value_order\n", cname);
    os << "};\n\n";

    // TypeDescriptor
    // Honor a top-level [n] IMPLICIT/EXPLICIT tag on this
    // type assignment itself (X.690 §8.14) — nullopt only for CHOICE
    // (natural_tag_spec_for), never for ENUMERATED, so the fallback is
    // defensive, not a live case.
    emit_type_descriptor(os, cname, spec.xer_name,
        spec.tag ? format_tag_literal(*spec.tag) : "asn1::Tag{}",
        true, false, false, false, "asn1::TypeKind::Enumerated",
        "&asn1::per_enumerated_handler", "&asn1::ber_enumerated_handler",
        /*use_class_scope=*/true, spec.is_explicit,
        spec.natural_tag ? format_tag_literal(*spec.natural_tag) : "");
}

void CppBackend::emit_enumerated(const EnumeratedSpec& spec, TypeOutputSession& session) const {
    emit_enumerated_declaration(spec, session.buffer(declaration_extension()));
    emit_enumerated_definition(spec, session.buffer(definition_extension()));
}

/// @brief Format an int64_t as a C++ expression of type int64_t; INT64_MIN
///        becomes `(-9223372036854775807 - 1)` (see CppBackend.hpp).
/// @param v  Value to format.
/// @return The expression text.
std::string cpp_int64_literal(int64_t v) {
    if (v == std::numeric_limits<int64_t>::min()) return "(-9223372036854775807 - 1)";
    return std::to_string(v);
}

/// @brief Format a double as a C++ expression of type double that yields
///        exactly that value: the shortest round-trip decimal, with `.0`
///        added when it has no point or exponent (so -0 keeps its sign), or
///        `std::numeric_limits<double>::infinity()` for ±infinity.
/// @param d  Value to format; not NaN.
/// @return The expression text.
std::string cpp_double_literal(double d) {
    if (std::isinf(d))
        return d > 0 ? "std::numeric_limits<double>::infinity()"
                     : "-std::numeric_limits<double>::infinity()";
    std::string s = std::format("{}", d);
    if (s.find_first_of(".e") == std::string::npos) s += ".0";
    return s;
}

/// @brief Build the `asn1::Constraints` designated initializer for an
///        INTEGER's PER value range.
/// @param flags       CONSTRAINED / SEMI_CONSTRAINED / EXTENSIBLE bits.
/// @param range_bits  Bits for the constrained whole number; -1 when semi-constrained.
/// @param int_kind    Storage kind (INT_S64, INT_U64, ...).
/// @param lower_s64, upper_s64  Bounds as int64_t.
/// @param lower_u64, upper_u64  Bounds as uint64_t (INT_U64 storage).
/// @return Initializer text, e.g. `"{ .flags=1, .range_bits=8, ... }"`.
/// @see X.691 §13 (constrained whole number), §12.2 (INTEGER).
std::string make_integer_pc(int flags, int range_bits, int int_kind,
                             int64_t lower_s64, int64_t upper_s64,
                             uint64_t lower_u64, uint64_t upper_u64) {
    return std::format(
        "{{ .flags={}, .range_bits={}, .int_kind={}, "
        ".lower_bound={}, .upper_bound={}, "
        ".lower_u64={:#x}u, .upper_u64={:#x}u, "
        ".lower_hi=0, .lower_lo=0, .upper_hi=0, .upper_lo=0 }}",
        flags, range_bits, int_kind,
        cpp_int64_literal(lower_s64), cpp_int64_literal(upper_s64),
        lower_u64, upper_u64);
}

/// @brief Format the Constraints initializer of a REAL value range.
/// @param r  Backend-agnostic range and base constraint; `has_table()` true.
/// @return Initializer text, e.g. `"{ .flags=32, .real_lower=0.0, .real_upper=100.0 }"`,
///         read by asn1::Real::validate(), RandomFiller and the JER REAL handler.
/// @see X.680 §47.4 (ValueRange, open endpoints); X.697 §23.1.4 (base 10 only).
std::string make_real_constraints_init(const RealRangeSpec& r) {
    int flags = (r.present ? asn1::Constraints::REAL_RANGE : 0)
              | (r.base10_only ? asn1::Constraints::REAL_BASE_10 : 0)
              | (r.lower_open ? asn1::Constraints::REAL_LOWER_OPEN : 0)
              | (r.upper_open ? asn1::Constraints::REAL_UPPER_OPEN : 0)
              | (r.extensible ? asn1::Constraints::EXTENSIBLE : 0);
    return std::format("{{ .flags={}, .real_lower={}, .real_upper={} }}",
                       flags, cpp_double_literal(r.lower), cpp_double_literal(r.upper));
}

/// @brief Emit the header part of a named INTEGER type: the storage alias,
///        one `int64_t` constant per named number, and the `asn_DEF` extern.
/// @param spec  Backend-agnostic INTEGER decision.
/// @param os    Declaration (.hpp) buffer.
/// @see X.680 §19 (integer type, named numbers).
///
/// The alias storage for I128/ARBITRARY is `__int128`/`std::vector<uint8_t>`,
/// not native_int_type()'s asn1::BigInteger/asn1::ArbitraryInteger: those
/// wrappers have deleted constructors, so an alias to them is unusable.
void CppBackend::emit_integer_declaration(const IntegerSpec& spec, std::ostream& os) const {
    const std::string& cname = spec.type_name;

    std::string cpp_storage;
    switch (spec.storage_kind) {
        case IntStorageKind::U64:       cpp_storage = "asn1::UInteger"; break;
        case IntStorageKind::I128:      cpp_storage = "__int128"; break;
        case IntStorageKind::ARBITRARY: cpp_storage = "std::vector<uint8_t>"; break;
        default:                        cpp_storage = "asn1::Integer"; break;
    }
    os << std::format("using {} = {};\n\n", cname, cpp_storage);

    for (const auto& v : spec.named_values)
        os << std::format("inline constexpr int64_t {}_{} = {};\n",
                           cname, value_name(v.asn1_name), cpp_int64_literal(v.value));
    if (!spec.named_values.empty()) os << "\n";

    os << std::format("extern const asn1::TypeDescriptor asn_DEF_{};\n", cname);
}

// Moved from Generator::emit_integer_definition — same output, now driven by the
// backend-agnostic IntegerSpec instead of ast::TypeDef /
// Generator::extract_integer_range(). Hand-rolls its own TypeDescriptor
// emission (doesn't reuse emit_type_descriptor) because INTEGER's
// `.constraints` field holds a real populated Constraints value, not the
// enum/seq/choice/seqof sub-descriptor pointers emit_type_descriptor emits.
void CppBackend::emit_integer_definition(const IntegerSpec& spec, std::ostream& os) const {
    const std::string& cname = spec.type_name;

    int ik = (spec.storage_kind == IntStorageKind::U64)       ? asn1::Constraints::INT_U64
           : (spec.storage_kind == IntStorageKind::I128)      ? asn1::Constraints::INT_I128
           : (spec.storage_kind == IntStorageKind::ARBITRARY) ? asn1::Constraints::INT_ARBITRARY
           : asn1::Constraints::INT_S64;

    os << std::format("const asn1::TypeDescriptor asn_DEF_{} = {{\n", cname);
    os << std::format("    \"{}\",\n", spec.xer_name);
    // Honor a top-level [n] IMPLICIT/EXPLICIT tag on this
    // type assignment itself (X.690 §8.14) — see emit_enumerated_definition's
    // matching comment.
    os << std::format("    {},\n", spec.tag ? format_tag_literal(*spec.tag) : "asn1::Tag{}");
    os << "    nullptr, nullptr, nullptr, nullptr,\n";
    if (spec.has_constraint) {
        if (spec.semi_constrained) {
            int flags = asn1::Constraints::SEMI_CONSTRAINED
                      | (spec.extensible ? asn1::Constraints::EXTENSIBLE : 0);
            os << std::format("    {} /* constraints — semi-constrained */,\n",
                make_integer_pc(flags, -1, ik, spec.lower_s64, 0,
                    spec.lower_u64, std::numeric_limits<uint64_t>::max()));
        } else if (spec.hi_is_large) {
            int flags = asn1::Constraints::CONSTRAINED
                      | (spec.extensible ? asn1::Constraints::EXTENSIBLE : 0);
            os << std::format("    {} /* constraints — constrained large (up to UINT64_MAX) */,\n",
                make_integer_pc(flags, spec.range_bits, ik, spec.lower_s64, spec.upper_s64,
                    spec.lower_u64, spec.upper_u64));
        } else {
            int flags = asn1::Constraints::CONSTRAINED
                      | (spec.extensible ? asn1::Constraints::EXTENSIBLE : 0);
            os << std::format("    {} /* constraints */,\n",
                make_integer_pc(flags, spec.range_bits, ik, spec.lower_s64, spec.upper_s64,
                    spec.lower_u64, spec.upper_u64));
        }
    } else {
        os << "    {} /* constraints — unconstrained */,\n";
    }
    const char* per_h = (ik == asn1::Constraints::INT_U64)
        ? "&asn1::per_uinteger_handler" : "&asn1::per_integer_handler";
    const char* ber_h = (ik == asn1::Constraints::INT_U64)
        ? "&asn1::ber_uinteger_handler" : "&asn1::ber_integer_handler";
    const char* cpp_t = (ik == asn1::Constraints::INT_U64)
        ? "asn1::UInteger" : "asn1::Integer";
    os << std::format("    false, asn1::TypeKind::Primitive,\n");
    os << std::format("    {} /* per_handler */,\n", per_h);
    os << std::format("    {} /* ber_handler */,\n", ber_h);
    os << std::format("    asn1::TypeLifecycleOps(asn1::TypeTag<{}>{{}}) /* lifecycle */,\n", cpp_t);
    // Trailing EXPLICIT-wrap fields (X.690 §8.14.3) — see emit_type_descriptor's own doc.
    if (spec.natural_tag) {
        os << std::format("    asn1::XerEncoding::Default, {}, {} /* is_explicit, natural_tag */\n",
                          spec.is_explicit ? "true" : "false", format_tag_literal(*spec.natural_tag));
    }
    os << "};\n";
}

void CppBackend::emit_integer(const IntegerSpec& spec, TypeOutputSession& session) const {
    emit_integer_declaration(spec, session.buffer(declaration_extension()));
    emit_integer_definition(spec, session.buffer(definition_extension()));
}

/// @brief Emit the `.cpp` TypeDescriptor for a builtin-alias type.
/// @param spec Resolved, backend-agnostic decision (see BuiltinAliasSpec).
/// @param os   Output stream to write to.
/// @brief PER codec-handler LUT indexed by ast::BuiltinType (Boolean=0 ..
///        Any=23). Integer and Enumerated entries are never looked up
///        (those builtins are handled by separate emit functions) — kept
///        for direct index alignment with the enum.
/// @note Shared between emit_builtin_alias_definition (top-level builtin-alias
///       types) and emit_member_type_descriptor (inline-constrained
///       SIZE-able members) — both need the same builtin-type -> handler
///       mapping.
static const char* per_handler_for_builtin(ast::BuiltinType bt) {
    static const char* const lut[] = {
        "&asn1::per_boolean_handler",    // Boolean       = 0
        "&asn1::per_integer_handler",    // Integer       = 1  (unreachable)
        "&asn1::per_bitstring_handler",  // BitString     = 2
        "&asn1::per_octetstring_handler",// OctetString   = 3
        "&asn1::per_null_handler",       // Null          = 4
        "&asn1::per_oid_handler",        // ObjectIdentifier = 5
        "&asn1::per_reloid_handler",     // RelativeOid   = 6
        "&asn1::per_real_handler",       // Real          = 7
        "&asn1::per_enumerated_handler", // Enumerated    = 8  (unreachable)
        "&asn1::per_string_handler",     // Utf8String    = 9
        "&asn1::per_string_handler",     // NumericString = 10
        "&asn1::per_string_handler",     // PrintableString=11
        "&asn1::per_string_handler",     // T61String     = 12
        "&asn1::per_string_handler",     // VideotexString= 13
        "&asn1::per_string_handler",     // Ia5String     = 14
        "&asn1::per_string_handler",     // GraphicString = 15
        "&asn1::per_string_handler",     // VisibleString = 16
        "&asn1::per_string_handler",     // GeneralString = 17
        "&asn1::per_string_handler",     // UniversalString=18
        "&asn1::per_string_handler",     // BmpString     = 19
        "&asn1::per_string_handler",     // ObjectDescriptor=20
        "&asn1::per_string_handler",     // UtcTime       = 21
        "&asn1::per_string_handler",     // GeneralizedTime=22
        "&asn1::per_any_handler",        // Any           = 23
    };
    return lut[static_cast<int>(bt)];
}

/// @brief BER codec-handler LUT indexed by ast::BuiltinType. See
///        per_handler_for_builtin's note — same sharing rationale.
static const char* ber_handler_for_builtin(ast::BuiltinType bt) {
    static const char* const lut[] = {
        "&asn1::ber_boolean_handler",    // Boolean       = 0
        "&asn1::ber_integer_handler",    // Integer       = 1  (unreachable)
        "&asn1::ber_bitstring_handler",  // BitString     = 2
        "&asn1::ber_octetstring_handler",// OctetString   = 3
        "&asn1::ber_null_handler",       // Null          = 4
        "&asn1::ber_oid_handler",        // ObjectIdentifier = 5
        "&asn1::ber_reloid_handler",     // RelativeOid   = 6
        "&asn1::ber_real_handler",       // Real          = 7
        "&asn1::ber_enumerated_handler", // Enumerated    = 8  (unreachable)
        "&asn1::ber_string_handler",     // Utf8String    = 9
        "&asn1::ber_string_handler",     // NumericString = 10
        "&asn1::ber_string_handler",     // PrintableString=11
        "&asn1::ber_string_handler",     // T61String     = 12
        "&asn1::ber_string_handler",     // VideotexString= 13
        "&asn1::ber_string_handler",     // Ia5String     = 14
        "&asn1::ber_string_handler",     // GraphicString = 15
        "&asn1::ber_string_handler",     // VisibleString = 16
        "&asn1::ber_string_handler",     // GeneralString = 17
        "&asn1::ber_string_handler",     // UniversalString=18
        "&asn1::ber_string_handler",     // BmpString     = 19
        "&asn1::ber_string_handler",     // ObjectDescriptor=20
        "&asn1::ber_utctime_handler",    // UtcTime       = 21
        "&asn1::ber_gentime_handler",    // GeneralizedTime=22
        "&asn1::ber_any_handler",        // Any           = 23
    };
    return lut[static_cast<int>(bt)];
}

/// @brief Emit the TypeDescriptor of a builtin type assignment (\c T ::= OCTET STRING
///        (SIZE (1..8)), \c T ::= IA5String (FROM ("a".."z")), …), with its
///        Constraints table. A SIZE or FROM constraint on a string or BIT
///        STRING type is a length/alphabet constraint, not a value range
///        (X.680 §51.5, §51.7), so it sets SIZE_CONSTRAINED and the alphabet
///        fields, never the value-range CONSTRAINED bit. An ANY type
///        assignment carries is_any and TypeKind::Any, as the runtime's own
///        asn_DEF_Any does: its value is a complete encoding (X.690 §8.14
///        for a tagged one), which RandomFiller and TableDump key on.
/// @param spec  backend-agnostic decisions for the type assignment.
/// @param os    the definition (.cpp) stream.
void CppBackend::emit_builtin_alias_definition(const BuiltinAliasSpec& spec, std::ostream& os) const {
    const std::string& cname = spec.type_name;

    const char* per_h = per_handler_for_builtin(spec.builtin_type);
    const char* ber_h = ber_handler_for_builtin(spec.builtin_type);

    bool needs_per = !spec.alphabet.empty() || spec.has_size_constraint || spec.named_bits;

    // Emit FROM-alphabet static arrays before the TypeDescriptor so they can be
    // referenced by the Constraints initializer inside it.
    std::string alpha_prefix;
    if (!spec.alphabet.empty()) {
        alpha_prefix = std::format("asn_FROM_{}", cname);
        emit_from_alphabet_arrays(os, alpha_prefix, spec.alphabet);
    }

    os << std::format("const asn1::TypeDescriptor asn_DEF_{} = {{\n", cname);
    os << std::format("    \"{}\",\n", spec.xer_name);
    os << std::format("    {},\n", spec.tag ? format_tag_literal(*spec.tag) : "asn1::Tag{}");
    os << "    nullptr, nullptr, nullptr, nullptr,\n";

    if (needs_per) {
        int flags = (spec.size_bounded ? asn1::Constraints::SIZE_CONSTRAINED : 0)
                  | (spec.extensible ? asn1::Constraints::EXTENSIBLE : 0)
                  | (spec.named_bits ? asn1::Constraints::NAMED_BITS : 0)
                  | (spec.per_size_invisible ? asn1::Constraints::PER_SIZE_INVISIBLE : 0)
                  | (spec.has_size_constraint && !spec.size_bounded && spec.size_lower > 0
                     ? asn1::Constraints::SIZE_LOWER_BOUND : 0);
        std::optional<ast::BuiltinType> bbt = spec.alphabet.empty()
            ? std::optional{spec.builtin_type} : std::nullopt;
        os << "    " << make_string_constraints_init(flags, spec.size_range_bits,
                                                      spec.size_lower, spec.size_upper,
                                                      spec.alphabet, alpha_prefix, bbt)
           << " /* constraints */,\n";
    } else if (spec.real_range.has_table()) {
        os << "    " << make_real_constraints_init(spec.real_range) << " /* constraints */,\n";
    } else {
        os << "    {} /* constraints — unconstrained */,\n";
    }
    std::string cpp_t = native_builtin_type(spec.builtin_type);
    os << (spec.builtin_type == ast::BuiltinType::Any
               ? "    true, asn1::TypeKind::Any,\n"
               : "    false, asn1::TypeKind::Primitive,\n");
    os << std::format("    {} /* per_handler */,\n", per_h);
    os << std::format("    {} /* ber_handler */,\n", ber_h);
    os << std::format("    asn1::TypeLifecycleOps(asn1::TypeTag<{}>{{}}) /* lifecycle */", cpp_t);
    // is_explicit/natural_tag come after xer_encoding in TypeDescriptor, so
    // supplying them means restating xer_encoding's value explicitly too,
    // whether or not a non-default xer_encoding also applies.
    std::string xer_lit = xer_encoding_literal(spec.xer_encoding);
    bool non_default_xer = spec.xer_encoding != ast::XerEncoding::Default;
    if (spec.natural_tag) {
        os << std::format(",\n    {}, {}, {} /* xer_encoding, is_explicit, natural_tag */\n",
                          xer_lit, spec.is_explicit ? "true" : "false", format_tag_literal(*spec.natural_tag));
    } else if (non_default_xer) {
        os << std::format(",\n    {} /* xer_encoding */\n", xer_lit);
    } else {
        os << "\n";
    }
    os << "};\n";
}

void CppBackend::emit_builtin_alias(const BuiltinAliasSpec& spec, TypeOutputSession& session) const {
    emit_builtin_alias_declaration(spec, session.buffer(declaration_extension()));
    emit_builtin_alias_definition(spec, session.buffer(definition_extension()));
}

/// @brief Format a DEFAULT value decision as a C++ initializer expression.
/// @param mtype C++ type name to construct/qualify.
/// @param spec  The decision to format (see Generator::default_value_spec_for).
/// @return e.g. `"MyType{true}"`, `"MyType{\"esc\\\"aped\"}"`, `"MyEnum::Foo"`,
///         or "" for `Kind::None`.
static std::string format_default_value_literal(const std::string& mtype,
                                                  const DefaultValueSpec& spec,
                                                  const Backend& backend) {
    using Kind = DefaultValueSpec::Kind;
    switch (spec.kind) {
    case Kind::Bool:
        return std::format("{}{{{}}}", mtype, spec.bool_val ? "true" : "false");
    case Kind::Int:
        return std::format("{}{{{}}}", mtype, cpp_int64_literal(spec.int_val));
    case Kind::String:
        return std::format("{}{{\"{}\"}}", mtype, escape_string_literal(spec.string_val));
    case Kind::EnumRef:
        return std::format("{}::{}", mtype, backend.escape(backend.type_name(spec.enum_name)));
    case Kind::Real:
        return std::format("{}{{{}}}", mtype, cpp_double_literal(spec.real_val));
    case Kind::None:
    default:
        return "";
    }
}

void CppBackend::emit_default_setter(const DefaultValueSpec& spec, const std::string& type_name,
                                      const std::string& parent_name, const std::string& member_name,
                                      TypeOutputSession& session) const {
    std::ostream& os = session.buffer(definition_extension());
    std::string literal = format_default_value_literal(type_name, spec, *this);
    std::string fname  = std::format("_setdef_{}_{}", parent_name, member_name);
    std::string cname2 = std::format("_isdef_{}_{}", parent_name, member_name);
    os << std::format(
        "static void {0}(asn1::Asn1Object* p) {{\n"
        "    using Ops = _Ops_{1}_{2};\n"
        "    Ops::set(p, true);\n"
        "    *static_cast<{3}*>(Ops::get(p)) = {4};\n"
        "}}\n",
        fname, parent_name, member_name, type_name, literal);
    os << std::format(
        "static bool {0}(const asn1::Asn1Object* p) {{\n"
        "    using Ops = _Ops_{1}_{2};\n"
        "    if (!Ops::check(p)) return false;\n"
        "    return *static_cast<const {3}*>(Ops::get(const_cast<asn1::Asn1Object*>(p))) == ({4});\n"
        "}}\n",
        cname2, parent_name, member_name, type_name, literal);
}

/// @brief Write a member's own `asn_TYP_{parent}_{member}` TypeDescriptor:
///        an inline-constrained INTEGER/REAL/SIZE-able builtin, or a
///        contained OCTET STRING (X.682 §11) with the contained handlers.
///        A contained field reached through a tagged type assignment gets
///        that assignment's tag, mode and natural tag (X.680 §31.2).
/// @param spec     Backend-agnostic descriptor decision from Generator.
/// @param session  Output session the descriptor is written to.
void CppBackend::emit_member_type_descriptor(const MemberTypeDescriptorSpec& spec, TypeOutputSession& session) const {
    std::ostream& os = session.buffer(definition_extension());
    using Kind = MemberTypeDescriptorSpec::Kind;
    std::string pc, per_h, ber_h, cpp_t, xer_tail;

    if (spec.kind == Kind::Integer) {
        // int_kind LUT indexed by IntStorageKind (S64=0, U64=1, I128=2, ARBITRARY=3).
        static const int int_kind_lut[] = {
            asn1::Constraints::INT_S64, asn1::Constraints::INT_U64,
            asn1::Constraints::INT_I128, asn1::Constraints::INT_ARBITRARY,
        };
        int ik = int_kind_lut[static_cast<int>(spec.storage_kind)];
        if (spec.semi_constrained) {
            int flags = asn1::Constraints::SEMI_CONSTRAINED
                      | (spec.extensible ? asn1::Constraints::EXTENSIBLE : 0);
            pc = make_integer_pc(flags, -1, ik, spec.lower_s64, 0,
                                  spec.lower_u64, std::numeric_limits<uint64_t>::max());
        } else {
            int flags = asn1::Constraints::CONSTRAINED
                      | (spec.extensible ? asn1::Constraints::EXTENSIBLE : 0);
            pc = make_integer_pc(flags, spec.range_bits, ik, spec.lower_s64, spec.upper_s64,
                                  spec.lower_u64, spec.upper_u64);
        }
        bool is_u64 = spec.storage_kind == IntStorageKind::U64;
        per_h = is_u64 ? "&asn1::per_uinteger_handler" : "&asn1::per_integer_handler";
        ber_h = is_u64 ? "&asn1::ber_uinteger_handler" : "&asn1::ber_integer_handler";
        cpp_t = is_u64 ? "asn1::UInteger" : "asn1::Integer";
    } else if (spec.kind == Kind::Real) {
        pc = make_real_constraints_init(spec.real_range);
        per_h = per_handler_for_builtin(ast::BuiltinType::Real);
        ber_h = ber_handler_for_builtin(ast::BuiltinType::Real);
        cpp_t = native_builtin_type(ast::BuiltinType::Real);
    } else {
        if (!spec.alpha_prefix.empty())
            emit_from_alphabet_arrays(os, spec.alpha_prefix, spec.alphabet);
        int all_flags = (spec.size_bounded ? asn1::Constraints::SIZE_CONSTRAINED : 0)
                       | (spec.extensible ? asn1::Constraints::EXTENSIBLE : 0)
                       | (spec.named_bits ? asn1::Constraints::NAMED_BITS : 0)
                       | (spec.per_size_invisible ? asn1::Constraints::PER_SIZE_INVISIBLE : 0)
                       | (spec.has_size_constraint && !spec.size_bounded && spec.size_lower > 0
                          ? asn1::Constraints::SIZE_LOWER_BOUND : 0);
        std::optional<ast::BuiltinType> bbt = spec.alphabet.empty()
            ? std::optional{spec.builtin_type} : std::nullopt;
        bool use_default = !spec.has_size_constraint && spec.alphabet.empty() && !spec.named_bits
                          && (!bbt || !builtin_alphabet_stem(*bbt));
        pc = use_default
            ? "{}"
            : make_string_constraints_init(all_flags, spec.size_range_bits, spec.size_lower,
                                            spec.size_upper, spec.alphabet, spec.alpha_prefix, bbt);
        // Same builtin-type -> handler LUTs as emit_builtin_alias_definition; every
        // type reachable here (string family, OctetString, BitString) maps
        // identically whether it's a top-level alias or an inline member.
        per_h = per_handler_for_builtin(spec.builtin_type);
        ber_h = ber_handler_for_builtin(spec.builtin_type);
        cpp_t = native_builtin_type(spec.builtin_type);
        xer_tail = spec.xer_encoding != ast::XerEncoding::Default
                 ? std::format(", {}", xer_encoding_literal(spec.xer_encoding)) : "";
    }

    if (spec.contained) {
        // Contained field (X.682 §11): its own ContainedSpec, the contained
        // handlers (raw bytes; the enclosing type decodes the inner value),
        // and the Containing<T> lifecycle so deep_copy clones the inner value.
        using WS = MemberTypeDescriptorSpec::WhenStorage;
        const auto& f = *spec.contained;
        auto enc = [](sema::ContentsEncoding e) {
            switch (e) {
            case sema::ContentsEncoding::Ber:          return "Ber";
            case sema::ContentsEncoding::Cer:          return "Cer";
            case sema::ContentsEncoding::Der:          return "Der";
            case sema::ContentsEncoding::PerAligned:   return "PerAligned";
            case sema::ContentsEncoding::PerUnaligned: return "PerUnaligned";
            default:                                   return "Outer";
            }
        };
        auto text = [](sema::ContainedText t) {
            switch (t) {
            case sema::ContainedText::Inline:    return "Inline";
            case sema::ContainedText::InlineRaw: return "InlineRaw";
            default:                             return "Hex";
            }
        };
        auto when = [&] {
            switch (spec.contained_when_storage) {
            case WS::Enumerated: return "Enumerated";
            case WS::Integer:    return "Integer";
            case WS::UInteger:   return "UInteger";
            case WS::Boolean:    return "Boolean";
            default:             return "None";
            }
        };
        std::string base = member_descriptor_base_name(spec.parent_cname, spec.mname);
        os << std::format(
            "static const asn1::ContainedSpec {}_contained = {{ &{}::asn_DEF, "
            "&asn1::ContainedOpsFor<{}>::ops, asn1::ContainedEncoding::{}, {}, \"{}\", {}, "
            "asn1::ContainedSpec::WhenKind::{}, {}, {}, asn1::ContainedText::{}, asn1::ContainedText::{}, {} }};\n",
            base, spec.contained_inner, spec.contained_inner, enc(f.encoding),
            f.decode == sema::ContainedDecode::Eager ? "true" : "false", f.decoder,
            spec.contained_when_index, when(), f.when ? f.when->value : 0,
            f.on_error == sema::ContainedOnError::Fail ? "true" : "false", text(f.xer), text(f.jer),
            sema::builtin_decoder_index(f.decoder));
        std::string tag_lit = spec.contained_tag
            ? format_tag_literal(*spec.contained_tag)
            : std::format("asn1::Tag::universal({}, false)", spec.universal_tag);
        std::string natural_lit = spec.contained_natural_tag
            ? format_tag_literal(*spec.contained_natural_tag) : "{}";
        os << std::format(
            "static const asn1::TypeDescriptor {} = "
            "{{ \"{}\", {}, "
            "nullptr, nullptr, nullptr, nullptr, {}, false, asn1::TypeKind::Primitive, "
            "&asn1::per_contained_handler, &asn1::ber_contained_handler, "
            "asn1::TypeLifecycleOps(asn1::TypeTag<{}>{{}}), {}, {}, {}, &{}_contained }};\n",
            base, spec.xer_type_name, tag_lit, pc, spec.contained_storage,
            xer_encoding_literal(spec.xer_encoding), spec.contained_is_explicit ? "true" : "false",
            natural_lit, base);
        return;
    }

    os << std::format(
        "static const asn1::TypeDescriptor {} = "
        "{{ \"{}\", asn1::Tag::universal({}, false), "
        "nullptr, nullptr, nullptr, nullptr, {}, false, asn1::TypeKind::Primitive, {}, {}, "
        "asn1::TypeLifecycleOps(asn1::TypeTag<{}>{{}}){}}};\n",
        member_descriptor_base_name(spec.parent_cname, spec.mname), spec.xer_type_name, spec.universal_tag, pc,
        per_h, ber_h, cpp_t, xer_tail);
}

/// @brief Emit the SeqOfSpec and TypeDescriptor tables of a SEQUENCE OF /
///        SET OF type: element descriptor plus the count's SIZE constraint,
///        flagged SIZE_CONSTRAINED for a bounded range or SIZE_LOWER_BOUND
///        for SIZE(lb..MAX), read by SeqOfSpec::validate, RandomFiller and
///        the PER length determinant.
/// @param spec  backend-agnostic decisions for the type.
/// @param os    the definition (.cpp) stream.
/// @see X.680 §25/§26, §51.5; X.691 §19/§20.
void CppBackend::emit_seq_of_definition(const SeqOfSpec& spec, std::ostream& os) const {
    os << std::format("const asn1::SeqOfSpec asn_SPC_{} = {{\n", spec.type_name);
    os << std::format("    {},\n", format_type_descriptor_ref(spec.elem_tdref));
    // A SEQUENCE OF/SET OF's own SIZE(...,...) extension marker (X.680
    // §51.8.3) must reach this Constraints table, or SeqOfSpec::validate
    // (TypeDescriptor.hpp) enforces the bound as if non-extensible.
    int flags = (spec.size_upper ? asn1::Constraints::SIZE_CONSTRAINED : 0) |
                (spec.extensible ? asn1::Constraints::EXTENSIBLE : 0) |
                (spec.has_size_constraint && !spec.size_upper && spec.size_lower > 0
                     ? asn1::Constraints::SIZE_LOWER_BOUND : 0);
    os << std::format("    {{ .flags={}, .size_range_bits={}, .size_lower={}, .size_upper={} }},\n",
                      flags, spec.range_bits, spec.size_lower, spec.size_upper.value_or(0));
    if (spec.elem_xer_name)
        os << std::format("    \"{}\",\n", *spec.elem_xer_name);
    os << "};\n\n";

    // Honor a top-level [n] IMPLICIT/EXPLICIT tag on this
    // type assignment itself (X.690 §8.14) — see emit_enumerated_definition's
    // matching comment.
    emit_type_descriptor(os, spec.type_name, spec.xer_name,
        spec.tag ? format_tag_literal(*spec.tag) : "asn1::Tag{}",
        false, false, false, true, "asn1::TypeKind::SeqOf",
        "&asn1::per_seqof_handler", "&asn1::ber_seqof_handler",
        /*use_class_scope=*/false, spec.is_explicit,
        spec.natural_tag ? format_tag_literal(*spec.natural_tag) : "");
}

void CppBackend::emit_seq_of(const SeqOfSpec& spec, TypeOutputSession& session) const {
    emit_seq_of_declaration(spec, session.buffer(declaration_extension()));
    emit_seq_of_definition(spec, session.buffer(definition_extension()));
}

// set_<member>() classification — same shape as
// Generator::MemberSetterInfo (a private nested type, not reusable here),
// redeclared locally rather than exposed just for this.
struct SetterInfo {
    std::string param_type;
    bool is_int_alias = false;
    bool is_uint_alias = false;
    bool is_move = false;
};

// Classification for a member whose type is a *direct* builtin
// (`SequenceMemberSpec::mbuiltin` set) — mirrors
// Generator::classify_member_setter's former `if (bt) {...}` branch
// exactly, moved here since it only ever needed `mbuiltin`/`storage_kind`
// (both already on the row), no Generator-private state. A TypeRef-alias
// member (`mbuiltin` unset) still needs `Generator::classify_member_setter`
// itself — resolving a TypeRef requires `Resolver`, Generator-private by
// design.
static SetterInfo classify_builtin_setter(ast::BuiltinType bt, IntStorageKind storage_kind) {
    using BT = ast::BuiltinType;
    switch (bt) {
    case BT::Integer:
        if (storage_kind == IntStorageKind::U64)
            return {"uint64_t", false, false, false};  // asn1::UInteger field, .set(uint64_t)
        return {"int64_t", false, false, false};        // asn1::Integer field, .set(int64_t)
    case BT::OctetString:
    case BT::Any:              return {"asn1::OctetString",     false, false, true};
    case BT::BitString:        return {"asn1::BitString",       false, false, true};
    case BT::Utf8String:       return {"asn1::Utf8String",      false, false, true};
    case BT::NumericString:    return {"asn1::NumericString",   false, false, true};
    case BT::PrintableString:  return {"asn1::PrintableString", false, false, true};
    case BT::T61String:        return {"asn1::T61String",       false, false, true};
    case BT::Ia5String:        return {"asn1::Ia5String",       false, false, true};
    case BT::VisibleString:    return {"asn1::VisibleString",   false, false, true};
    case BT::GeneralString:    return {"asn1::GeneralString",   false, false, true};
    case BT::GraphicString:    return {"asn1::GraphicString",   false, false, true};
    case BT::UniversalString:  return {"asn1::UniversalString", false, false, true};
    case BT::BmpString:        return {"asn1::BmpString",       false, false, true};
    case BT::VideotexString:   return {"asn1::VideotexString",  false, false, true};
    case BT::ObjectDescriptor: return {"asn1::ObjectDescriptor",false, false, true};
    default: return {};
    }
}

// Unifies the direct-builtin (self-computed here) and TypeRef-alias
// (Generator-computed, carried on the row as `setter_param_type`/
// `setter_is_move`/`setter_is_int_alias`/`setter_is_uint_alias`) cases —
// every set_<member>() emission site goes through this, not the row's raw
// fields directly, so there's exactly one place that knows which case
// applies. No set_<member>() for an OPTIONAL member (unique_ptr storage,
// no direct-value setter) — `r.mbuiltin`/`r.storage_kind` are populated
// regardless of optionality, so this check has to happen here, not just
// be inherited for free the way the old Generator-only path got it (that
// path's own `if (!optional) {...}` guard, Generator.cpp, only ever
// populated `setter_param_type` for a non-optional member in the first
// place).
static SetterInfo resolve_setter_info(const SequenceMemberSpec& r) {
    if (r.optional || r.contained) return {};
    if (r.mbuiltin) return classify_builtin_setter(*r.mbuiltin, r.storage_kind);
    if (!r.setter_param_type.empty())
        return {r.setter_param_type, r.setter_is_int_alias, r.setter_is_uint_alias, r.setter_is_move};
    return {};
}

void CppBackend::emit_sequence_declaration(const SequenceSpec& spec, std::ostream& os) const {
    const std::string& cname = spec.type_name;

    // class — optional members use unique_ptr (forward-decl compatible, matches asn1c semantics)
    os << std::format("class {} : public asn1::SequenceBase<{}> {{\npublic:\n", cname, cname);
    if (spec.has_optional_members) {
        // All special members declared (not defaulted) so unique_ptr<T> destructor/assignment
        // has complete T in the .cpp where they are defined = default.
        // Copy ctor delegates to the default ctor (ensuring all members are constructed)
        // then calls deep_copy to reproduce the source's state field-by-field.
        os << std::format("    {0}();\n", cname);
        os << std::format("    ~{0}();\n", cname);
        os << std::format("    {0}(const {0}& o);\n", cname);
        os << std::format("    {0}& operator=(const {0}& o);\n", cname);
        os << std::format("    {0}({0}&&) noexcept;\n", cname);
        os << std::format("    {0}& operator=({0}&&) noexcept;\n", cname);
    }
    for (const auto& r : spec.members) {
        if (r.optional)
            os << std::format("    std::unique_ptr<{}> {};\n", r.mtype, r.mname);
        else
            os << std::format("    {} {}{{}};\n", r.mtype, r.mname);
    }
    // set_<member> declarations for non-optional members only
    for (const auto& r : spec.members) {
        if (r.optional) continue;
        auto si = resolve_setter_info(r);
        if (si.param_type.empty()) continue;
        os << std::format("    void set_{}({} val);\n", r.mname, si.param_type);
    }
    if (spec.mcount > 0) {
        os << std::format("    static const asn1::MemberDescriptor s_members[{}];\n", spec.mcount);
        os << "    static const int s_member_count;\n";
    }
    os << "    static const asn1::SequenceSpec   asn_SPC;\n";
    os << "    static const asn1::TypeDescriptor asn_DEF;\n";
    os << "};\n\n";
}

void CppBackend::emit_sequence_definition(const SequenceSpec& spec, std::ostream& os) const {
    const std::string& cname = spec.type_name;

    // Special member function definitions and Ops type aliases were already
    // emitted by Generator::emit_sequence_definition (before this call) — both must
    // precede the member table below (emit_default_setter's generated
    // static functions reference the Ops aliases by name), and neither
    // needs any per-member decision content.

    // Member descriptor table
    if (spec.mcount > 0) {
        os << std::format("const asn1::MemberDescriptor {}::s_members[] = {{\n", cname);
        for (const auto& r : spec.members) {
            // Emit &_setdef_…/&_isdef_… references only when the
            // default-value helper pair was actually emitted
            // (has_default_setter) — some default-value forms aren't
            // representable yet (INTEGER with named values, arbitrary
            // IntegerLiteral, etc.). Without this gate the member table
            // would reference an undefined symbol. The reference text
            // itself is built here from cname/r.mname, already in scope.
            std::string def_setter = r.has_default_setter
                ? std::format("&_setdef_{}_{}", cname, r.mname) : "nullptr";
            std::string def_cmp = r.has_default_setter
                ? std::format("&_isdef_{}_{}", cname, r.mname) : "nullptr";
            // offset_expr/ops are derivable here from cname/r.mname/r.optional
            // alone, no Generator-private state needed.
            std::string offset_expr = r.optional ? "asn1::kInvalidMemberOffset"
                : std::format("ASN1CPP_OFFSETOF({}, {})", cname, r.mname);
            std::string ops = r.optional
                ? std::format("{{ &_Ops_{0}_{1}::check, &_Ops_{0}_{1}::set, &_Ops_{0}_{1}::get }}", cname, r.mname)
                : "{ nullptr, nullptr, nullptr }";
            os << std::format("    {{ \"{}\", {}, {}, {}, {}, {}, {}, {}, {}, {}, {} }},\n",
                r.asn1_name, (r.resolved_tag ? format_tag_literal(*r.resolved_tag) : format_no_tag_literal()),
                r.optional ? "true" : "false",
                r.has_default ? "true" : "false",
                offset_expr,
                format_type_descriptor_ref(r.tdref), ops,
                r.is_explicit ? "true" : "false",
                (r.resolved_tag && r.resolved_tag->tag_is_override) ? "true" : "false",
                def_setter, def_cmp);
        }
        os << "};\n";
        os << std::format("const int {}::s_member_count = {};\n\n", cname, spec.mcount);
    }

    // PER extension-addition units (X.691 §18.9), only for a type with an
    // extension addition group.
    const bool has_units = !spec.ext_unit_ends.empty();
    if (has_units) {
        auto join = [](const auto& v, auto fmt) {
            std::string out;
            for (std::size_t i = 0; i < v.size(); ++i) out += (i ? ", " : "") + fmt(v[i]);
            return out;
        };
        auto b = [](bool x) { return std::string(x ? "true" : "false"); };
        os << std::format("static const int {}_ext_unit_end[] = {{ {} }};\n", cname,
                          join(spec.ext_unit_ends, [](int x) { return std::to_string(x); }));
        os << std::format("static const bool {}_ext_unit_group[] = {{ {} }};\n", cname,
                          join(spec.ext_unit_is_group, b));
        os << std::format("static const bool {}_group_member_optional[] = {{ {} }};\n", cname,
                          join(spec.member_group_optional, b));
        os << std::format("static const bool {}_group_member_mandatory[] = {{ {} }};\n\n", cname,
                          join(spec.member_group_mandatory, b));
    }

    // Contained fields (X.682 §11), decoded after all members.
    std::vector<int> contained_idx;
    for (std::size_t i = 0; i < spec.members.size(); ++i)
        if (spec.members[i].contained) contained_idx.push_back(static_cast<int>(i));
    if (!contained_idx.empty()) {
        std::string list;
        for (std::size_t i = 0; i < contained_idx.size(); ++i)
            list += (i ? ", " : "") + std::to_string(contained_idx[i]);
        os << std::format("static const int {}_contained_members[] = {{ {} }};\n\n", cname, list);
    }

    // SequenceSpec
    os << std::format("const asn1::SequenceSpec {}::asn_SPC = {{\n", cname);
    if (spec.mcount > 0)
        os << std::format("    {}::s_members,\n", cname);
    else
        os << "    nullptr,\n";
    os << std::format("    {},\n", spec.mcount);
    os << std::format("    {}, /* ext_at */\n", spec.ext_at);
    os << std::format("    {}, 0, nullptr, /* PER: roms_count, aoms_count, oms */\n", spec.roms_count);
    os << std::format("    {}, /* is_set */\n", spec.is_set ? "true" : "false");
    if (has_units)
        os << std::format("    {0}, {1}_ext_unit_end, {1}_ext_unit_group, {1}_group_member_optional /* PER extension units */\n",
                          spec.ext_unit_ends.size(), cname);
    else
        os << "    0, nullptr, nullptr, nullptr /* PER extension units */\n";
    if (!contained_idx.empty())
        os << std::format("    , {}, {}_contained_members /* contained fields */\n", contained_idx.size(), cname);
    else if (has_units)
        os << "    , 0, nullptr /* contained fields */\n";
    if (has_units)
        os << std::format("    , {}_group_member_mandatory /* mandatory extension-group members */\n", cname);
    os << "};\n\n";

    // TypeDescriptor
    // Honor a top-level [n] IMPLICIT/EXPLICIT tag on this
    // type assignment itself (X.690 §8.14) — see emit_enumerated_definition's
    // matching comment.
    emit_type_descriptor(os, cname,
        spec.xer_name,
        spec.tag ? format_tag_literal(*spec.tag) : "asn1::Tag{}",
        false, true, false, false, "asn1::TypeKind::Sequence",
        "&asn1::per_sequence_handler", "&asn1::ber_sequence_handler",
        /*use_class_scope=*/true, spec.is_explicit,
        spec.natural_tag ? format_tag_literal(*spec.natural_tag) : "",
        /*has_contained=*/!contained_idx.empty());

    // set_<member> definitions (ASN1CPP_VALIDATE_ON_SET hook)
    for (const auto& r : spec.members) {
        auto si = resolve_setter_info(r);
        if (si.param_type.empty()) continue;
        // tdref renders as "&asn_DEF_Foo" or "&asn_TYP_Parent_member"; strip leading &
        std::string tdtext = format_type_descriptor_ref(r.tdref);
        std::string tdname = (tdtext.size() > 1 && tdtext[0] == '&')
            ? tdtext.substr(1) : tdtext;
        std::string assign = si.is_move
            ? std::format("{} = std::move(val);", r.mname)
            : (si.is_int_alias || si.is_uint_alias
                ? std::format("{} = val;", r.mname)
                : std::format("{}.set(val);", r.mname));
        std::string validate_expr = si.is_int_alias
            ? std::format("asn1::Integer{{{}}}.validate({}.constraints)", r.mname, tdname)
            : si.is_uint_alias
                ? std::format("asn1::UInteger{{{}}}.validate({}.constraints)", r.mname, tdname)
                : std::format("{}.validate({}.constraints)", r.mname, tdname);
        os << std::format("void {}::set_{}({} val) {{\n", cname, r.mname, si.param_type);
        os << std::format("    {}\n", assign);
        os << "#if defined(ASN1CPP_VALIDATE_ON_SET) && defined(ASN1CPP_VALIDATE)\n";
        os << std::format("    if ({}) asn1::bump_validate_fail();\n", validate_expr);
        os << "#endif\n";
        os << "}\n";
    }
    if (!spec.members.empty()) os << "\n";
}

void CppBackend::emit_sequence(const SequenceSpec& spec, TypeOutputSession& session) const {
    emit_sequence_declaration(spec, session.buffer(declaration_extension()));
    emit_sequence_definition(spec, session.buffer(definition_extension()));
}

/// @brief Emit the class declaration for a CHOICE type.
/// @param spec Resolved, backend-agnostic decision (see ChoiceSpec).
/// @param os   Output stream to write to.
///
/// Storage strategy: raw byte buffer sized/aligned to the largest alternative.
///
/// Why not std::variant<T1, T2, ..., TN>?
///   std::variant is implemented via recursive template specialisations.
///   std::get<K> descends K levels of template recursion.  With N alternatives and
///   N different get<K> calls, GCC instantiates O(N²) templates.  For a CHOICE
///   with 198 alternatives (e.g. XIRIContents in the ETSI LI schema) this
///   consumes ~5 GB RSS and kills the build.
///
/// Why a char buffer instead of a typed union?
///   A union { T1 a; T2 b; ... } still needs per-member access syntax and doesn't
///   help with the destructor/copy dispatch problem.  A raw char[] + placement new
///   lets the ChoiceOps<T> template carry all type knowledge, keeping the header
///   O(N) in both parse and instantiation cost.
///
/// How it works:
///   alignas(max_align) char val_[max_size]   — in-place storage, no heap
///     max_size  = std::max({sizeof(T1), ..., sizeof(TN)})   — constexpr O(N) scan
///     max_align = std::max({alignof(T1), ..., alignof(TN)}) — constexpr O(N) scan
///   active_lifecycle — pointer into TypeDescriptor::lifecycle of the current alternative;
///   set by ChoiceInterface::emplace_alt. destroy/move ops reached via one pointer deref.
///   std::launder is required on every read-back after placement-new (C++17 §6.8.4).
void CppBackend::emit_choice_declaration(const ChoiceSpec& spec, std::ostream& os) const {
    const std::string& cname = spec.type_name;

    os << std::format("class {} : public asn1::ChoiceInterface {{\npublic:\n", cname);
    os << "    enum class PR : int { NOTHING = 0";
    int pr_idx = 1;
    for (const auto& a : spec.alternatives)
        os << std::format(", {} = {}", a.pr_name, pr_idx++);
    os << " };\n";

    // val_storage_: raw byte buffer sized/aligned to the largest alternative.
    // val_ (in ChoiceInterface base) points here — set once in the constructor.
    //
    // A boxed alternative (ChoiceAlternativeSpec::boxed: its type is this
    // CHOICE, or reaches it again, X.680 §3.6.55) can't contribute its own
    // sizeof/alignof here: that type is still incomplete at this point in
    // the class body (declared only). Use sizeof/alignof(std::unique_ptr<T>)
    // instead — fixed, pointer-sized, doesn't need T complete — and box that
    // alternative (see the accessor loop below and emit_choice_definition's
    // matching MemberDescriptor row).
    os << "    alignas(std::max({";
    { bool first = true;
      for (const auto& a : spec.alternatives) {
        if (!first) os << ", ";
        bool boxed = a.boxed;
        os << std::format("alignof({})", boxed ? std::format("std::unique_ptr<{}>", a.mtype) : a.mtype);
        first = false;
      }
      if (spec.count > 0) os << ", ";
      if (spec.ext_at >= 0) os << "alignof(std::string), ";
      os << "size_t(1)})) char val_storage_[std::max({";
    }
    { bool first = true;
      for (const auto& a : spec.alternatives) {
        if (!first) os << ", ";
        bool boxed = a.boxed;
        os << std::format("sizeof({})", boxed ? std::format("std::unique_ptr<{}>", a.mtype) : a.mtype);
        first = false;
      }
      if (spec.count > 0) os << ", ";
      if (spec.ext_at >= 0) os << "sizeof(std::string), ";
      os << "size_t(1)})] {};\n";
    }

    // Special members.
    // Constructor sets val_ to val_storage_ so ChoiceInterface::emplace_alt / accessors work.
    os << std::format("    {0}() {{ val_ = val_storage_; }}\n", cname);
    os << std::format(
        "    ~{0}() {{ active_lifecycle->destroy(val_); }}\n", cname);
    os << std::format("    {0}(const {0}& o);\n", cname);
    os << std::format("    {0}& operator=(const {0}& o);\n", cname);
    os << std::format(
        "    {0}({0}&& o) noexcept {{"
        " val_ = val_storage_;"
        " _present = o._present; o._present = 0;"
        " active_lifecycle = o.active_lifecycle;"
        " o.active_lifecycle = &asn1::ChoiceInterface::k_noop_lifecycle;"
        " active_lifecycle->move(val_, o.val_); }}\n", cname);
    os << std::format(
        "    {0}& operator=({0}&& o) noexcept {{"
        " if (this != &o) {{"
        " active_lifecycle->destroy(val_);"
        " _present = o._present; o._present = 0;"
        " active_lifecycle = o.active_lifecycle;"
        " o.active_lifecycle = &asn1::ChoiceInterface::k_noop_lifecycle;"
        " active_lifecycle->move(val_, o.val_);"
        " }} return *this; }}\n", cname);

    os << "    PR present() const { return static_cast<PR>(_present); }\n";
    // set_present delegates to emplace_alt (ChoiceInterface) — defined in .cpp.
    os << "    void set_present(PR p);\n";

    for (const auto& a : spec.alternatives) {
        if (a.boxed) {
            // Boxed (see the val_storage_ comment above): val_ holds a
            // std::unique_ptr<cname>, not a cname — one extra deref.
            os << std::format(
                "    {0}& {1}() {{ return *std::launder(reinterpret_cast<std::unique_ptr<{0}>*>(val_))->get(); }}\n",
                a.mtype, a.accessor_name);
            os << std::format(
                "    const {0}& {1}() const"
                " {{ return *std::launder(reinterpret_cast<const std::unique_ptr<{0}>*>(val_))->get(); }}\n",
                a.mtype, a.accessor_name);
        } else {
            os << std::format(
                "    {0}& {1}() {{ return *std::launder(reinterpret_cast<{0}*>(val_)); }}\n", a.mtype, a.accessor_name);
            os << std::format(
                "    const {0}& {1}() const"
                " {{ return *std::launder(reinterpret_cast<const {0}*>(val_)); }}\n", a.mtype, a.accessor_name);
        }
    }
    if (spec.count > 0) {
        os << std::format("    static const asn1::MemberDescriptor s_alternatives[{}];\n", spec.count);
        os << "    static const int s_alternative_count;\n";
    }
    os << "    static const asn1::ChoiceSpec     asn_SPC;\n";
    os << "    static const asn1::TypeDescriptor asn_DEF;\n";
    os << "};\n\n";
}

/// @brief Emit the implementation/definition for a CHOICE type.
/// @param spec Resolved, backend-agnostic decision (see ChoiceSpec).
/// @param os   Output stream to write to.
void CppBackend::emit_choice_definition(const ChoiceSpec& spec, std::ostream& os) const {
    const std::string& cname = spec.type_name;

    if (!spec.alternatives.empty()) {
        // Boxed (self-referential) alternatives need their own
        // std::unique_ptr<cname>-flavoured TypeLifecycleOps (see
        // emit_choice_declaration's val_storage_ comment) — emitted once
        // here, referenced from that alternative's MemberDescriptor row below.
        for (const auto& r : spec.alternatives) {
            if (r.boxed) {
                os << std::format(
                    "static const asn1::TypeLifecycleOps asn_BOXLC_{0}_{1} = asn1::TypeLifecycleOps(asn1::BoxedTypeTag<{2}>{{}});\n",
                    cname, r.accessor_name, r.mtype);
            }
        }
        // Emit array (as class static member definition).
        os << std::format("const asn1::MemberDescriptor {}::s_alternatives[] = {{\n", cname);
        for (const auto& r : spec.alternatives) {
            bool boxed = r.boxed;
            os << std::format("    {{ \"{}\", {}, false, false, asn1::kInvalidMemberOffset, {}, {{}}, {}, {}, nullptr, nullptr,\n",
                r.asn1_name, (r.resolved_tag ? format_tag_literal(*r.resolved_tag) : format_no_tag_literal()),
                format_type_descriptor_ref(r.tdref), r.is_explicit ? "true" : "false",
                (r.resolved_tag && r.resolved_tag->tag_is_override) ? "true" : "false");
            if (boxed) {
                os << std::format(
                    "      &asn1::BoxedChoiceOps<{0}>::get_mut, &asn1::BoxedChoiceOps<{0}>::get_const, &asn_BOXLC_{2}_{1} }},\n",
                    r.mtype, r.accessor_name, cname);
            } else {
                os << std::format("      &asn1::ChoiceOps<{0}>::get_mut, &asn1::ChoiceOps<{0}>::get_const }},\n",
                    r.mtype);
            }
        }
        os << "};\n";
        os << std::format("const int {}::s_alternative_count = {};\n\n", cname, spec.count);

        // set_present: resets the active alternative then activates the requested one.
        // emplace_alt (generic in ChoiceInterface) handles construction via TypeDescriptor::lifecycle.
        os << std::format(
            "void {0}::set_present(PR p) {{\n"
            "    active_lifecycle->destroy(val_);\n"
            "    active_lifecycle = &asn1::ChoiceInterface::k_noop_lifecycle;\n"
            "    _present = 0;\n"
            "    if (p == PR::NOTHING) return;\n"
            "    int idx = static_cast<int>(p) - 1;\n"
            "    if (idx >= 0 && idx < s_alternative_count)\n"
            "        emplace_alt(s_alternatives[idx], static_cast<int>(p));\n"
            "}}\n\n", cname);

        // Copy constructor: initialise as NOTHING (val_ = val_storage_), then deep-copy.
        os << std::format(
            "{0}::{0}(const {0}& o) {{ val_ = val_storage_; asn1::deep_copy(asn_DEF, this, &o); }}\n", cname);
        os << std::format(
            "{0}& {0}::operator=(const {0}& o) {{ if (this != &o) asn1::deep_copy(asn_DEF, this, &o); return *this; }}\n\n",
            cname);
    }

    // O(1) context-tag dispatch table.
    if (spec.has_tag_index) {
        os << std::format("static const int16_t asn_TAGIDX_{}[] = {{", cname);
        for (std::size_t i = 0; i < spec.tag_index_table.size(); ++i)
            os << (i ? ", " : "") << spec.tag_index_table[i];
        os << "};\n\n";
    }

    // Flattened BER dispatch table.
    if (spec.has_ber_table) {
        os << std::format("static const asn1::ChoiceTagEntry asn_BER_{}[] = {{\n", cname);
        for (const auto& e : spec.ber_tags)
            os << std::format("    {{ {}, {} }},\n", e.tag_literal, e.alt_index);
        os << "};\n\n";
    }

    // ChoiceSpec
    os << std::format("const asn1::ChoiceSpec {}::asn_SPC = {{\n", cname);
    if (spec.count > 0)
        os << std::format("    {}::s_alternatives,\n", cname);
    else
        os << "    nullptr,\n";
    os << std::format("    {},\n", spec.count);
    os << std::format("    {}, /* ext_at */\n", spec.ext_at);
    // X.691 §22.6 — bit width of the root-alternative index, precomputed
    // once by Generator rather than recomputed by ChoicePerHandler per call.
    os << std::format("    {{ .flags=asn1::Constraints::CONSTRAINED, .range_bits={} }} /* PER: constraints */\n",
                      spec.range_bits);
    if (spec.has_ber_table)
        os << std::format("    , asn_BER_{0}, {1} /* ber_tags */\n", cname, (int)spec.ber_tags.size());
    else if (spec.has_tag_index)
        os << "    , nullptr, 0 /* ber_tags */\n";
    if (spec.has_tag_index)
        os << std::format("    , asn_TAGIDX_{0}, {1}, {2} /* tag_index */\n",
                          cname, spec.tag_index_base, (int)spec.tag_index_table.size());
    os << "};\n\n";

    // TypeDescriptor — CHOICE has no universal tag (X.680 §30.6); absent an
    // own declared [n], the tag is a transparent placeholder never consulted
    // by ChoiceBerHandler (dispatch runs on the alternatives' own tags). A
    // declared own tag is always EXPLICIT — it wraps the chosen alternative's
    // encoding in an outer TLV (see BerCodec::encode/decode's is_explicit
    // branch, which ChoiceBerHandler is compatible with unchanged since it
    // never reads def.tag itself).
    std::string tag_expr = spec.tag ? format_tag_literal(*spec.tag)
                                     : "asn1::Tag{asn1::TagClass::Context, 0, false}";
    emit_type_descriptor(os, cname, spec.xer_name,
        tag_expr,
        false, false, true, false, "asn1::TypeKind::Choice",
        "&asn1::per_choice_handler", "&asn1::ber_choice_handler",
        /*use_class_scope=*/true,
        spec.is_explicit, "",
        /*has_contained=*/std::any_of(spec.alternatives.begin(), spec.alternatives.end(),
                                      [](const ChoiceAlternativeSpec& a) { return a.contained != nullptr; }));
}

void CppBackend::emit_choice(const ChoiceSpec& spec, TypeOutputSession& session) const {
    emit_choice_declaration(spec, session.buffer(declaration_extension()));
    emit_choice_definition(spec, session.buffer(definition_extension()));
}

/// @brief Emit a generated header's preamble: the ASN.1 module comment, the
///        runtime includes, and a static_assert that the runtime is this
///        compiler's version (asn1::runtime_version_is, asn1cpp/Version.hpp),
///        so generated code does not compile against another runtime version.
/// @param module_comment ASN.1 module name, with its OID when it has one.
/// @param session        Per-type output session; writes the `.hpp` buffer.
void CppBackend::emit_declaration_preamble(const std::string& module_comment, TypeOutputSession& session) const {
    std::ostream& os = session.buffer(declaration_extension());
    os << "// Module: " << module_comment << "\n";
    os << "#pragma once\n";
    os << "#include <memory>\n";
    os << "#include <optional>\n";
    os << "#include <vector>\n";
    os << "#include <span>\n";
    // Version.hpp first and by name: a runtime older than the version check
    // then fails on the missing header, not on undeclared names.
    os << "#include <asn1cpp/Version.hpp>\n";
    os << "#include <asn1cpp/asn1cpp_gen.hpp>\n\n";
    os << std::format("static_assert(asn1::runtime_version_is({}),\n"
                      "              \"generated by asn1cpp {} for the runtime of that version; the runtime is \" "
                      "ASN1CPP_RUNTIME_VERSION);\n",
                      runtime_version_args(), ASN1CPP_VERSION);
}

/// @brief Emit a generated source file's preamble: its own header, the codec
///        handler headers, and a reference to the runtime library's
///        version symbol `asn1::runtime_version_X_Y_Z` (runtime/src/Version.cpp)
///        for this compiler's version. The header static_assert checks the
///        runtime headers; this reference makes linking against a
///        libasn1cpp_runtime of another version an undefined-reference
///        error. `[[gnu::used]]` keeps the otherwise unused pointer, and so
///        the reference, in the object file; a macro guard emits it once per
///        translation unit, so unity builds of several sources still compile.
/// @param declaration_filename The type's header file name, without `.hpp`.
/// @param session              Per-type output session; writes the `.cpp` buffer.
void CppBackend::emit_definition_preamble(const std::string& declaration_filename, TypeOutputSession& session) const {
    std::ostream& os = session.buffer(definition_extension());
    os << std::format("#include \"{}.hpp\"\n", declaration_filename);
    os << "#include <asn1cpp/codec/PerHandlers.hpp>\n";
    os << "#include <asn1cpp/codec/BerHandlers.hpp>\n";
    // __builtin_offsetof is well-defined for all types without virtual functions
    // on GCC/Clang, including non-standard-layout types (conditionally supported
    // per C++ standard). Suppress the pedantic diagnostic in generated files.
    os << "#ifdef __GNUC__\n";
    os << "#pragma GCC diagnostic ignored \"-Winvalid-offsetof\"\n";
    os << "#endif\n\n";
    // Once per translation unit: a unity build puts several generated
    // sources in one, where a second definition would be an error.
    os << "#ifndef ASN1CPP_RUNTIME_VERSION_REFERENCED\n"
          "#define ASN1CPP_RUNTIME_VERSION_REFERENCED\n";
    os << std::format("namespace {{ [[gnu::used]] const int* const asn1cpp_runtime_version = &asn1::runtime_version_{}; }}\n",
                      runtime_version_ident());
    os << "#endif\n\n";
}

void CppBackend::emit_namespace_open(const std::string& name, TypeOutputSession& session) const {
    write_to_both(session, std::format("namespace {} {{\n\n", name));
}

void CppBackend::emit_namespace_close(const std::string& name, TypeOutputSession& session) const {
    write_to_both(session, std::format("\n}} // namespace {}\n", name));
}

void CppBackend::emit_builtin_alias_declaration(const BuiltinAliasSpec& spec, std::ostream& os) const {
    os << std::format("using {} = {};\n\n", spec.type_name, native_builtin_type(spec.builtin_type));
    os << std::format("extern const asn1::TypeDescriptor asn_DEF_{};\n", spec.type_name);
}

void CppBackend::emit_seq_of_declaration(const SeqOfSpec& spec, std::ostream& os) const {
    os << std::format("using {} = asn1::VectorSeqOf<{}>;\n\n", spec.type_name, spec.elem_type);
    os << std::format("extern const asn1::SeqOfSpec     asn_SPC_{};\n", spec.type_name);
    os << std::format("extern const asn1::TypeDescriptor asn_DEF_{};\n", spec.type_name);
}

void CppBackend::emit_typeref_alias_declaration(const std::string& type_name, const std::string& target_type,
                                         TypeOutputSession& session) const {
    session.buffer(declaration_extension()) << std::format("using {} = {};\n", type_name, target_type);
}

void CppBackend::emit_type_reference(const std::string&, const std::string& filename,
                                      TypeOutputSession& session) const {
    session.buffer(declaration_extension()) << std::format("#include \"{}.hpp\"\n", filename);
}

void CppBackend::emit_forward_declaration(const std::string& type_name, TypeOutputSession& session) const {
    session.buffer(declaration_extension()) << std::format("class {};\n", type_name);
}

void CppBackend::emit_special_members(const std::string& type_name, TypeOutputSession& session) const {
    std::ostream& os = session.buffer(definition_extension());
    const std::string& cname = type_name;
    os << std::format("{0}::{0}() = default;\n", cname);
    os << std::format("{0}::~{0}() = default;\n", cname);
    os << std::format("{0}::{0}(const {0}& o) : {0}() {{ asn1::deep_copy(asn_DEF, this, &o); }}\n", cname);
    os << std::format("{0}& {0}::operator=(const {0}& o) {{ if (this != &o) asn1::deep_copy(asn_DEF, this, &o); return *this; }}\n", cname);
    os << std::format("{0}::{0}({0}&&) noexcept = default;\n", cname);
    os << std::format("{0}& {0}::operator=({0}&&) noexcept = default;\n\n", cname);
}

void CppBackend::emit_optional_member_ops(const std::string& type_name, const std::string& member_name,
                                           const std::string& member_type, TypeOutputSession& session) const {
    session.buffer(definition_extension()) << std::format(
        "using _Ops_{0}_{1} = asn1::UniquePtrOps<{0}, {2}, &{0}::{1}>;\n",
        type_name, member_name, member_type);
}

} // namespace asn1::codegen
