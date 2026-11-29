//! ENUMERATED encode/decode — X.680 §20, X.690 §8.4.
//!
//! Same minimal two's-complement value-byte encoding as INTEGER
//! (`integer::encode_integer_bytes`/`decode_integer_bytes` — X.690 §8.4
//! defers to §8.3's INTEGER rules directly), only the tag differs
//! (universal 10, not 2). Decode writes through the reflective
//! `EnumSlot::enum_set`, so the walker never needs the concrete generated
//! enum type. A value or identifier that is no item is kept as an unknown
//! item by an extensible type (X.680 §52.1) and a decode error otherwise.

use crate::integer::{decode_integer_bytes, encode_integer_bytes};
use crate::ber::reader::{DecodeError, Reader};
use crate::ber::tag::{universal, Tag};
use crate::ber::writer::write_primitive;
use crate::spec::enumerated::{set_number, EnumSpec, EnumUnknown};
use crate::xer::reader::XerReader;

pub const ENUMERATED_TAG: Tag = Tag::universal(universal::ENUMERATED, false);

pub fn write_enumerated_tagged(out: &mut Vec<u8>, tag: Tag, n: i64) {
    write_primitive(out, tag, &encode_integer_bytes(n));
}

/// @brief Reads one ENUMERATED TLV under `tag` (natural or an X.690 §8.14
///        override) into `slot`. A number that is no item is kept as
///        `EnumUnknown::Value` when `spec` is extensible (X.680 §52.1).
/// @return `Err` on a tag mismatch, a malformed value, or a number a
///         non-extensible type does not define.
pub fn read_enumerated_tagged_into(slot: &mut dyn crate::spec::object::EnumSlot, spec: &EnumSpec, r: &mut Reader, tag: Tag) -> Result<(), DecodeError> {
    let tlv = r.read_tlv()?;
    if tlv.tag != tag {
        return Err(DecodeError::new(format!("expected ENUMERATED tag, got {:?}", tlv.tag), r.pos()));
    }
    let raw = decode_integer_bytes(tlv.value)?;
    if set_number(slot, spec, raw) {
        Ok(())
    } else {
        Err(DecodeError::new(format!("invalid ENUMERATED value: {raw}"), r.pos()))
    }
}

/// @brief BASIC-XER form for ENUMERATED: the item's identifier as an empty
///        element (X.693 §9.3; same nested self-closing tag shape BOOLEAN
///        uses, `xer::boolean`), mirroring `EnumeratedXerHandler`
///        (`runtime/src/XerCodec.cpp`). The tag name is the ASN.1 identifier
///        itself, not a Rust-cased variant name.
/// @return `Err` for a value that is no item: XER names items only, so a
///         number outside them has no XER form (asn1c fails it too).
pub fn xer_encode_enum(out: &mut String, spec: &EnumSpec, value: i64) -> Result<(), crate::encode_error::EncodeError> {
    let Some(e) = spec.entries.iter().find(|e| e.value == value) else {
        return Err(crate::encode_error::EncodeError::new(format!(
            "ENUMERATED {}: value {value} is not one of its items", spec.name)));
    };
    out.push('<');
    out.push_str(e.name);
    out.push_str("/>");
    Ok(())
}

/// @brief Decode counterpart of `xer_encode_enum`: one self-closing
///        enumeration identifier tag, looked up in `spec` and written
///        through `slot`. An identifier `spec` does not define is kept as
///        `EnumUnknown::Identifier` when `spec` is extensible (X.693 §8.6.4).
/// @return `Err` for a missing tag or an identifier a non-extensible type
///         does not define.
pub fn xer_decode_enum_into(slot: &mut dyn crate::spec::object::EnumSlot, r: &mut XerReader, spec: &EnumSpec) -> Result<(), DecodeError> {
    let ti = r.consume_tag();
    if !ti.self_closing {
        return Err(DecodeError::new("XER ENUMERATED: expected self-closing enum value tag".to_string(), 0));
    }
    let Some(raw) = spec.entries.iter().find(|e| e.name == ti.name).map(|e| e.value) else {
        if spec.extensible && slot.enum_set_unknown(EnumUnknown::of_identifier()) {
            return Ok(());
        }
        return Err(DecodeError::new(format!("XER ENUMERATED: unknown enum value: {}", ti.name), 0));
    };
    if slot.enum_set(raw) {
        Ok(())
    } else {
        Err(DecodeError::new(format!("invalid ENUMERATED value: {}", ti.name), 0))
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::spec::enumerated::{validate_enum, EnumEntry};

    /// Raw-ordinal `EnumSlot` fixture — accepts any value, so these tests
    /// isolate the wire/name lookup from a generated enum's own
    /// `TryFrom<i64>` range check.
    #[derive(Default)]
    struct Raw(i64);
    impl crate::spec::object::EnumSlot for Raw {
        fn enum_get(&self) -> i64 { self.0 }
        fn enum_set(&mut self, v: i64) -> bool { self.0 = v; true }
    }

    fn read_tagged(r: &mut Reader, tag: Tag) -> Result<i64, DecodeError> {
        let mut v = Raw::default();
        read_enumerated_tagged_into(&mut v, &ENTRIES, r, tag)?;
        Ok(v.0)
    }

    fn xer_decode(r: &mut XerReader, spec: &EnumSpec) -> Result<i64, DecodeError> {
        let mut v = Raw::default();
        xer_decode_enum_into(&mut v, r, spec)?;
        Ok(v.0)
    }

    #[test]
    fn tag_is_universal_ten_not_integers_two() {
        assert_eq!(ENUMERATED_TAG.number, 10);
        assert_ne!(ENUMERATED_TAG, crate::integer::INTEGER_TAG);
    }

    #[test]
    fn full_tlv_round_trip() {
        let mut buf = Vec::new();
        write_enumerated_tagged(&mut buf, ENUMERATED_TAG, 2);
        assert_eq!(buf, vec![0x0A, 0x01, 0x02]); // universal primitive 10, len 1, value 2
        let mut r = Reader::new(&buf);
        assert_eq!(read_tagged(&mut r, ENUMERATED_TAG).unwrap(), 2);
    }

    #[test]
    fn tagged_uses_the_given_tag_not_the_natural_one() {
        let context_0 = Tag::context(0, false);
        let mut buf = Vec::new();
        write_enumerated_tagged(&mut buf, context_0, 1);
        assert_eq!(buf, vec![0x80, 0x01, 0x01]);
        let mut r = Reader::new(&buf);
        assert_eq!(read_tagged(&mut r, context_0).unwrap(), 1);
    }

    #[test]
    fn wrong_tag_is_error() {
        let data = [0x02, 0x01, 0x02]; // INTEGER tag, not ENUMERATED
        let mut r = Reader::new(&data);
        assert!(read_tagged(&mut r, ENUMERATED_TAG).is_err());
    }

    const ENTRIES: EnumSpec = EnumSpec {
        name: "TestEnum",
        entries: &[
            EnumEntry { value: 1, name: "resultUnknown" },
            EnumEntry { value: 2, name: "aaaFailed" },
        ],
        extensible: false,
        root_count: 2,
        root_bits: 1,
    };

    #[test]
    fn xer_encodes_value_name() {
        let mut out = String::new();
        xer_encode_enum(&mut out, &ENTRIES, 2).unwrap();
        assert_eq!(out, "<aaaFailed/>");
    }

    #[test]
    fn xer_value_that_is_no_item_fails_encode() {
        let mut out = String::new();
        let err = xer_encode_enum(&mut out, &ENTRIES, 9).unwrap_err();
        assert_eq!(err.message, "ENUMERATED TestEnum: value 9 is not one of its items");
    }

    #[test]
    fn xer_round_trips() {
        let mut out = String::new();
        xer_encode_enum(&mut out, &ENTRIES, 1).unwrap();
        let mut r = XerReader::new(&out);
        assert_eq!(xer_decode(&mut r, &ENTRIES).unwrap(), 1);
    }

    #[test]
    fn xer_unknown_name_is_error() {
        let mut r = XerReader::new("<bogus/>");
        assert!(xer_decode(&mut r, &ENTRIES).is_err());
    }

    #[test]
    fn xer_non_self_closing_is_error() {
        let mut r = XerReader::new("<aaaFailed></aaaFailed>");
        assert!(xer_decode(&mut r, &ENTRIES).is_err());
    }

    #[test]
    fn validate_enum_known_value_is_zero() {
        assert_eq!(validate_enum(1, &ENTRIES), 0);
        assert_eq!(validate_enum(2, &ENTRIES), 0);
    }

    #[test]
    fn validate_enum_unknown_value_is_one() {
        assert_eq!(validate_enum(3, &ENTRIES), 1);
        assert_eq!(validate_enum(-1, &ENTRIES), 1);
    }
}
