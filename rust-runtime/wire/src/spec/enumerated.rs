//! ENUMERATED spec — X.680 §20. Read by BER/XER/PER (`enumerated.rs`,
//! `per::enumerated`).

/// One value/name pair — mirrors `EnumSpec::entries` (`TypeDescriptor.hpp`)
/// exactly: codegen emits one static table per ENUMERATED type
/// (`{TYPE}_ENUM_SPEC`), the codec walkers supply the one generic
/// name<->value lookup (`ber::enumerated::xer_encode_enum`/
/// `xer_decode_enum_into`) — same table-driven split every other construct in this crate uses (the
/// table is data, the lookup is the one shared piece of logic, not
/// per-type generated code).
pub struct EnumEntry {
    pub value: i64,
    pub name: &'static str,
}

/// One ENUMERATED's complete, codec-agnostic metadata (X.680 §20): BER
/// and PER read `value`, XER reads `name`. Codegen emits `entries` sorted
/// ascending by `value` (X.691 §22 — the PER ordinal is the position in
/// this order) and precomputes the root layout, so no walker recounts it.
#[derive(Clone, Copy)]
pub struct EnumSpec {
    /// This ENUMERATED type's own ASN.1 name (X.693 §9.3) — lets
    /// `spec::object::natural_xer_name_of` answer "what's this element's
    /// natural XER name" reflectively via `MemberRef::Enumerated`'s own
    /// spec, the same way `SequenceSpec`/`ChoiceSpec::name` already do for
    /// their own kinds.
    pub name: &'static str,
    pub entries: &'static [EnumEntry],
    /// True if the ENUMERATED has an extension marker (`...`).
    pub extensible: bool,
    /// Number of root entries (leading in `entries`); equals
    /// `entries.len()` when the type is not extensible.
    pub root_count: usize,
    /// X.691 §10.5.6 unaligned index width for `root_count` root values.
    pub root_bits: u32,
}

/// X.680 §20/§51 ENUMERATED validation — mirrors
/// `EnumSpec::validate` (`runtime/include/asn1cpp/TypeDescriptor.hpp`)
/// exactly: not a range check like INTEGER/SIZE — `1` when `value` isn't
/// any known root or extension enumeration value, `0` otherwise. No
/// "nearest valid bound" delta concept applies (an unknown ENUMERATED
/// value has no natural distance metric), matching the C++ side's own
/// doc note. `EXTENSIBLE` gets no bypass here either (unlike INTEGER/
/// SIZE) — an extensible ENUMERATED still requires the decoded value to
/// be one of the *known* root/extension values; X.691 §22's own
/// extension-addition mechanism is how a *new* value becomes known, not
/// a blanket "anything goes" escape hatch.
///
/// In practice this can only ever return `0` through the normal decode
/// path: `read_enumerated_tagged`/`decode_enumerated_content` already
/// reject an unrecognized wire value via `T: TryFrom<i64>` before a Rust
/// enum instance can exist at all (`enumerated.rs`'s own module doc) — a
/// stronger, compile-time-enforced guarantee than C++'s runtime-only
/// check. Implemented anyway, reusing the same `{TYPE}_MAP` table BER/XER
/// already emit, for parity with the other constraint kinds and as a
/// defined behavior for the (currently unreachable) case a `T::default()`
/// or other non-decode construction path ever produces an out-of-table
/// discriminant.
pub fn validate_enum(v: i64, spec: &EnumSpec) -> i64 {
    if spec.entries.iter().any(|e| e.value == v) {
        0
    } else {
        1
    }
}

/// @brief Which part of an ENUMERATED item of a newer schema version its
///        codec carried (see `EnumUnknown`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EnumUnknownKind {
    /// BER: the number on the wire (also a JER bare number).
    Value,
    /// PER: the extension ordinal past the known items (X.691 §14).
    Ordinal,
    /// XER/JER: an identifier the type does not define (X.693 §8.6.4);
    /// the name is not kept.
    Identifier,
}

/// @brief An ENUMERATED item of a newer schema version (X.680 §52.1), as
///        far as its codec carried it.
///
/// An unsupported extension, kept for inspection only: only this crate's
/// decoders create one (there is no public
/// constructor), and no encoder writes it — every encode of it fails, the
/// codec it came from included. Passing such an item on needs an
/// application built from the newer schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EnumUnknown {
    kind: EnumUnknownKind,
    raw: i64,
}

impl EnumUnknown {
    /// @brief A number not among the items, read from BER or a JER bare number.
    pub(crate) fn of_value(v: i64) -> Self { EnumUnknown { kind: EnumUnknownKind::Value, raw: v } }
    /// @brief A PER extension ordinal past the known items.
    pub(crate) fn of_ordinal(o: i64) -> Self { EnumUnknown { kind: EnumUnknownKind::Ordinal, raw: o } }
    /// @brief An XER/JER identifier not among the items.
    pub(crate) fn of_identifier() -> Self { EnumUnknown { kind: EnumUnknownKind::Identifier, raw: 0 } }
    /// @brief Which part of the item its codec carried.
    pub fn kind(self) -> EnumUnknownKind { self.kind }
    /// @brief The number it carries: value, ordinal, or 0 for an identifier.
    pub fn raw(self) -> i64 { self.raw }
}

/// @brief Encode error for an unknown item, which no encoder writes, e.g.
///        "ENUMERATED Color: extension item #3 of a newer schema version
///        has no BER encoding".
pub fn unknown_encode_error(spec: &EnumSpec, u: EnumUnknown, codec: &str) -> crate::encode_error::EncodeError {
    let what = match u.kind() {
        EnumUnknownKind::Value => format!("value {}", u.raw()),
        EnumUnknownKind::Ordinal => format!("extension item #{}", u.raw()),
        EnumUnknownKind::Identifier => "an unknown identifier".to_string(),
    };
    crate::encode_error::EncodeError::new(format!(
        "ENUMERATED {}: {what} of a newer schema version has no {codec} encoding", spec.name))
}

/// @brief Decoder step for a number not among the items: an extensible
///        type keeps it as `EnumUnknown::Value`, any other type refuses it.
///        Crate-private: only the BER and JER decoders create an unknown item.
/// @param slot  Destination value.
/// @param spec  The type's table.
/// @param v     The decoded number.
/// @return False when the slot refused the number.
pub(crate) fn set_number(slot: &mut dyn crate::spec::object::EnumSlot, spec: &EnumSpec, v: i64) -> bool {
    slot.enum_set(v) || (spec.extensible && slot.enum_set_unknown(EnumUnknown::of_value(v)))
}
