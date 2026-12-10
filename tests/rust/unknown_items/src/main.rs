// Rust leg of the items of a newer schema version (X.680 §52.1); mirrors
// tests/seq/test_enum_unknown.cpp and tests/seq/test_choice_unknown.cpp.
// A version-2 value decoded with the version-1 type is an unsupported
// extension, kept for inspection only: every encoder fails on it (the codec it came from
// included) with the same message as the C++ runtime. A SEQUENCE member
// holding an unknown CHOICE alternative is left out where it is OPTIONAL or
// an extension addition; elsewhere the encode fails.
#![allow(non_snake_case)]

include!(concat!(env!("OUT_DIR"), "/lib_paths.rs"));

use asn1cpp_wire::spec::choice::UnknownOrigin;
use asn1cpp_wire::spec::enumerated::EnumUnknownKind;
use asn1cpp_wire::spec::object::Asn1Choice;
use asn1cpp_wire::{ber, jer, per, xer};
use ColorV1::ColorV1 as C1;
use ColorV2::ColorV2 as C2;
use MsgV1::MsgV1 as M1;
use MsgV2::MsgV2 as M2;

/// The kind and number of an unknown item, or None for a known one.
fn unknown(c: Option<&C1>) -> Option<(EnumUnknownKind, i64)> {
    match c {
        Some(C1::Unknown(u)) => Some((u.kind(), u.raw())),
        _ => None,
    }
}

fn check(label: &str, cond: bool, failures: &mut i32) {
    if cond {
        println!("  \x1b[32mPASS\x1b[0m  {label}");
    } else {
        println!("  \x1b[31mFAIL\x1b[0m  {label}");
        *failures += 1;
    }
}

/// Message of a failed encode, or "" when it succeeded.
fn err<T, E: std::fmt::Display>(r: Result<T, E>) -> String {
    r.err().map(|e| e.to_string()).unwrap_or_default()
}

// The ENUMERATED values travel as elements of a SEQUENCE OF (a PDU).
type P1 = PaletteV1::PaletteV1;
fn palette(items: Vec<C1>) -> P1 {
    PaletteV1::PaletteV1(items)
}
fn palette_v2(c: C2) -> PaletteV2::PaletteV2 {
    PaletteV2::PaletteV2(vec![c])
}

fn test_enum(f: &mut i32) {
    println!("\n── ENUMERATED: PER unknown extension ordinal ─────────────────────");
    let wire = per::object::encode_pdu(&palette_v2(C2::yellow)).unwrap();
    let p = per::object::decode_pdu::<P1>(&wire);
    check("v1 decodes v2 yellow", p.is_ok(), f);
    let p = p.unwrap_or_else(|_| palette(vec![]));
    let item = p.0.first().copied();
    check("  ...as unknown ordinal 2", unknown(item.as_ref()) == Some((EnumUnknownKind::Ordinal, 2)), f);
    check("  ...PER encode fails (unsupported extension)",
          err(per::object::encode_pdu(&p)) == "ENUMERATED ColorV1: extension item #2 of a newer schema version has no PER encoding", f);
    check("  ...BER encode fails",
          err(ber::object::encode_pdu(&p)) == "ENUMERATED ColorV1: extension item #2 of a newer schema version has no BER encoding", f);
    check("  ...XER encode fails", xer::object::encode_pdu(&p).is_err(), f);
    check("  ...JER encode fails", jer::object::encode_pdu(&p).is_err(), f);

    println!("\n── ENUMERATED: BER unknown value ─────────────────────────────────");
    let wire = ber::object::encode_pdu(&palette_v2(C2::magenta)).unwrap();
    let p = ber::object::decode_pdu::<P1>(&wire).unwrap_or_else(|_| palette(vec![]));
    check("v1 decodes v2 magenta as unknown value 10", unknown(p.0.first()) == Some((EnumUnknownKind::Value, 10)), f);
    check("  ...BER encode fails (unsupported extension)",
          err(ber::object::encode_pdu(&p)) == "ENUMERATED ColorV1: value 10 of a newer schema version has no BER encoding", f);
    check("  ...JER encode fails",
          err(jer::object::encode_pdu(&p)) == "ENUMERATED ColorV1: value 10 of a newer schema version has no JER encoding", f);
    check("  ...XER encode fails", xer::object::encode_pdu(&p).is_err(), f);
    check("  ...PER encode fails",
          err(per::object::encode_pdu(&p)) == "ENUMERATED ColorV1: value 10 of a newer schema version has no PER encoding", f);
    check("non-extensible BER still rejects 10",
          ber::object::decode_pdu::<FixedPalette::FixedPalette>(&fixed_wire(10)).is_err(), f);

    println!("\n── ENUMERATED: XER / JER unknown identifier ──────────────────────");
    let p = xer::object::decode_pdu::<P1>("<PaletteV1><red/><yellow/></PaletteV1>");
    check("XER list with an unknown identifier accepted",
          p.as_ref().is_ok_and(|p| p.0.len() == 2 && unknown(p.0.get(1)).is_some_and(|u| u.0 == EnumUnknownKind::Identifier)), f);
    if let Ok(p) = &p {
        check("  ...XER re-encode fails",
              err(xer::object::encode_pdu(p)) == "ENUMERATED ColorV1: an unknown identifier of a newer schema version has no XER encoding", f);
    }
    check("JER unknown identifier accepted",
          jer::object::decode_pdu::<P1>("[\"yellow\"]")
              .is_ok_and(|p| p.0.len() == 1 && unknown(p.0.first()).is_some_and(|u| u.0 == EnumUnknownKind::Identifier)), f);
}

/// BER of a FixedPalette with one element of value `n`.
fn fixed_wire(n: u8) -> Vec<u8> {
    vec![0x30, 0x03, 0x0A, 0x01, n]
}

fn v2_d() -> M2 {
    M2::d(MsgV2D::MsgV2D { x: asn1cpp_wire::integer::Integer(300), y: asn1cpp_wire::boolean::Boolean(true) })
}

fn test_choice(f: &mut i32) {
    println!("\n── CHOICE: BER unknown extension alternative ─────────────────────");
    let wire = ber::object::encode_pdu(&v2_d()).unwrap();
    let m = ber::object::decode_pdu::<M1>(&wire);
    check("v1 decodes v2 alternative d",
          m.as_ref().is_ok_and(|m| m.extract_unknown_extension().is_some_and(|e| e.origin() == UnknownOrigin::Ber)), f);
    if let Ok(m) = &m {
        check("  ...BER encode fails (unsupported extension)",
              err(ber::object::encode_pdu(m)) == "CHOICE MsgV1: extension alternative of a newer schema version, read from BER, has no BER encoding", f);
        check("  ...PER encode fails",
              err(per::object::encode_pdu(m)) == "CHOICE MsgV1: extension alternative of a newer schema version, read from BER, has no PER encoding", f);
    }

    println!("\n── CHOICE: PER unknown extension alternative ─────────────────────");
    let wire = per::object::encode_pdu(&v2_d()).unwrap();
    let m = per::object::decode_pdu::<M1>(&wire);
    check("v1 decodes v2 alternative d as extension index 1",
          m.as_ref().is_ok_and(|m| m.extract_unknown_extension().is_some_and(|e| e.origin() == UnknownOrigin::Per && e.index() == Some(1) && e.tag().is_none())), f);
    if let Ok(m) = &m {
        check("  ...PER encode fails (unsupported extension)",
              err(per::object::encode_pdu(m)) == "CHOICE MsgV1: extension alternative of a newer schema version, read from PER, has no PER encoding", f);
        check("  ...BER encode fails",
              err(ber::object::encode_pdu(m)) == "CHOICE MsgV1: extension alternative of a newer schema version, read from PER, has no BER encoding", f);
    }
}

fn test_positions(f: &mut i32) {
    println!("\n── Where an unknown alternative may be left out ──────────────────");
    let holds_unknown = |m: &Option<Box<M1>>| m.as_ref().is_some_and(|m| m.extract_unknown_extension().is_some());

    let h2 = HolderV2::HolderV2 { m: Some(Box::new(v2_d())), n: asn1cpp_wire::integer::Integer(7) };
    let wire = ber::object::encode_pdu(&h2).unwrap();
    let h1 = ber::object::decode_pdu::<HolderV1::HolderV1>(&wire);
    check("OPTIONAL member: v1 decodes, m holds the unknown alternative", h1.as_ref().is_ok_and(|h| holds_unknown(&h.m)), f);
    if let Ok(h1) = &h1 {
        let back = ber::object::encode_pdu(h1).map(|b| ber::object::decode_pdu::<HolderV2::HolderV2>(&b));
        check("  ...BER leaves m out", back.is_ok_and(|b| b.is_ok_and(|b| b.m.is_none() && b.n.0 == 7)), f);
        let back = per::object::encode_pdu(h1).map(|b| per::object::decode_pdu::<HolderV2::HolderV2>(&b));
        check("  ...PER leaves m out", back.is_ok_and(|b| b.is_ok_and(|b| b.m.is_none() && b.n.0 == 7)), f);
        check("  ...XER leaves m out", xer::object::encode_pdu(h1).is_ok_and(|x| !x.contains("<m>") && x.contains("<n>7</n>")), f);
        check("  ...JER leaves m out", jer::object::encode_pdu(h1).is_ok_and(|j| !j.contains("\"m\"") && j.contains("\"n\":7")), f);
    }

    let md2 = MandatoryV2::MandatoryV2 { m: v2_d(), n: asn1cpp_wire::integer::Integer(7) };
    let md1 = ber::object::decode_pdu::<MandatoryV1::MandatoryV1>(&ber::object::encode_pdu(&md2).unwrap());
    check("mandatory member: v1 decodes", md1.as_ref().is_ok_and(|m| m.m.extract_unknown_extension().is_some()), f);
    if let Ok(md1) = &md1 {
        check("  ...BER encode fails", ber::object::encode_pdu(md1).is_err(), f);
        check("  ...PER encode fails", per::object::encode_pdu(md1).is_err(), f);
    }

    let l2 = ListV2::ListV2(vec![M2::a(asn1cpp_wire::integer::Integer(1)), v2_d()]);
    let l1 = ber::object::decode_pdu::<ListV1::ListV1>(&ber::object::encode_pdu(&l2).unwrap());
    check("SEQUENCE OF element: v1 decodes", l1.as_ref().is_ok_and(|l| l.0.len() == 2 && l.0[1].extract_unknown_extension().is_some()), f);
    if let Ok(l1) = &l1 {
        check("  ...BER encode fails", ber::object::encode_pdu(l1).is_err(), f);
    }

    let e2 = ExtHolderV2::ExtHolderV2 { n: asn1cpp_wire::integer::Integer(7), m: Some(Box::new(v2_d())) };
    for per_codec in [false, true] {
        let wire = if per_codec { per::object::encode_pdu(&e2) } else { ber::object::encode_pdu(&e2) }.unwrap();
        let e1 = if per_codec {
            per::object::decode_pdu::<ExtHolderV1::ExtHolderV1>(&wire).ok()
        } else {
            ber::object::decode_pdu::<ExtHolderV1::ExtHolderV1>(&wire).ok()
        };
        let c = if per_codec { "PER" } else { "BER" };
        check(&format!("extension addition [{c}]: v1 decodes, m holds the unknown alternative"),
              e1.as_ref().is_some_and(|e| holds_unknown(&e.m)), f);
        if let Some(e1) = &e1 {
            let ok = if per_codec {
                per::object::encode_pdu(e1).ok().and_then(|b| per::object::decode_pdu::<ExtHolderV2::ExtHolderV2>(&b).ok())
            } else {
                ber::object::encode_pdu(e1).ok().and_then(|b| ber::object::decode_pdu::<ExtHolderV2::ExtHolderV2>(&b).ok())
            };
            check(&format!("  ...{c} encode leaves m out"), ok.is_some_and(|b| b.m.is_none() && b.n.0 == 7), f);
        }
    }

    // X.680 §24.12: a present group carries its mandatory members, and the
    // unknown alternative has no encoding, so every encoder fails; none
    // writes a partial group or drops the group.
    for with_k in [false, true] {
        let g2 = GroupHolderV2::GroupHolderV2 {
            n: asn1cpp_wire::integer::Integer(7),
            m: Some(Box::new(v2_d())),
            k: with_k.then_some(asn1cpp_wire::integer::Integer(5)),
        };
        for per_codec in [false, true] {
            let wire = if per_codec { per::object::encode_pdu(&g2) } else { ber::object::encode_pdu(&g2) }.unwrap();
            let g1 = if per_codec {
                per::object::decode_pdu::<GroupHolderV1::GroupHolderV1>(&wire).ok()
            } else {
                ber::object::decode_pdu::<GroupHolderV1::GroupHolderV1>(&wire).ok()
            };
            let c = if per_codec { "PER" } else { "BER" };
            let k = if with_k { "present" } else { "absent" };
            check(&format!("group [{c}, k {k}]: v1 decodes, m holds the unknown alternative"),
                  g1.as_ref().is_some_and(|g| holds_unknown(&g.m) && g.k.is_some() == with_k), f);
            if let Some(g1) = &g1 {
                check("  ...BER, PER, XER and JER encode all fail",
                      ber::object::encode_pdu(g1).is_err() && per::object::encode_pdu(g1).is_err()
                          && xer::object::encode_pdu(g1).is_err() && jer::object::encode_pdu(g1).is_err(), f);
            }
        }
    }
}

fn main() {
    let mut failures = 0;
    test_enum(&mut failures);
    test_choice(&mut failures);
    test_positions(&mut failures);
    println!("\n{} ({failures} failure{})", if failures > 0 { "FAILED" } else { "PASSED" }, if failures == 1 { "" } else { "s" });
    std::process::exit(if failures > 0 { 1 } else { 0 });
}
