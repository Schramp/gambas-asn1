//! Reflective, non-generic member access for every construct kind.
//! "Codec uses the type," not "type has a codec": none of the traits
//! here — `Asn1Seq`, `Asn1Choice`,
//! `Asn1SeqOf`, `EnumSlot` — carry a single codec-specific method, not
//! `ber_encode`, not `xer_encode`, nothing. Each one only answers
//! structural questions ("how many members", "give me member `i`", "which
//! alternative is active") by index, never by type. Every per-codec
//! walker (`ber::object::encode_seq`, `ber::object::encode_choice`, ...)
//! is a single **non-generic** function, shared by every type of that
//! kind in the program, driving any `&dyn Asn1Seq`/`&dyn Asn1Choice`/
//! `&dyn Asn1SeqOf` the same way — calling it never needs a fresh
//! monomorphization per concrete type, and building a type's vtable for
//! one of these traits never requires any other codec's logic to exist
//! for that type, since the vtable itself holds nothing codec-specific.
//!
//! Member access is deliberately plain-data reflection, not stored
//! per-member codec closures: storing a closure as data — even one
//! nobody calls at runtime — is enough to keep it, and everything it
//! calls, linked into the binary. A purely reflective vtable has no
//! such closures to store. Every generated type implements exactly
//! one of `Asn1Seq`
//! (SEQUENCE/SET), `Asn1Choice` (CHOICE), or is a leaf (a builtin
//! primitive via `PrimitiveRef`/`PrimitiveRefMut`, or ENUMERATED via
//! `EnumSlot`); `Asn1SeqOf` is implemented generically once, by `SeqOf<V>`/
//! `SetOf<V>`, for any element kind via `AsMemberRef`.

use crate::ber::tag::Tag;
use crate::spec::choice::{BerDispatch, BerTagging};
use crate::spec::enumerated::EnumSpec;
use crate::spec::primitive::{PrimitiveRef, PrimitiveRefMut};

/// X.693 §21 ENCODING-CONTROL XER override for an OCTET STRING member —
/// table data, read directly by `xer::object`'s walker rather than a
/// separate `MemberRef` shape. Applies equally whether the
/// instruction landed on the member's own inline type or on a named
/// alias it merely references (`AsMemberRef` for either unwraps to the
/// same plain `OctetString`, so the instruction has to come from the
/// row, not from the unwrapped value — see `MemberMeta::xer_instruction`'s
/// own doc).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum XerInstruction {
    #[default]
    Default,
    Base64,
    Utf8,
}

/// One member's wire-framing + validation facts — plain data, no
/// closures, so it can be a single non-generic type shared by every
/// SEQUENCE/SET.
pub struct MemberMeta {
    pub name: &'static str,
    pub tag: Tag,
    pub optional: bool,
    pub ber: BerTagging,
    pub constraints: &'static crate::constraints::Constraints,
    /// `XerInstruction::Default` for every kind but a BASE64/UTF8-marked
    /// OCTET STRING member (`RustBackend`'s `xer_instruction` lambda) —
    /// `xer::object::encode_seq_content`/`decode_seq_content_into` read
    /// this directly instead of matching a `MemberRef::Base64`/`Utf8`
    /// variant (there isn't one; `MemberRef::Primitive(PrimitiveRef::
    /// OctetString(..))` covers this member the same as any other OCTET
    /// STRING).
    pub xer_instruction: XerInstruction,
    /// The member has a DEFAULT (X.680 §25.6) that `Asn1Seq::set_default`
    /// fills in; BER/PER decode call `set_default` for an absent member
    /// only when this is set.
    pub has_default: bool,
    /// Set for an OCTET STRING holding the encoding of another type
    /// (X.682 §11 / --container-config), stored as `Containing<T>`.
    pub contained: Option<&'static crate::containing::ContainedSpec>,
}

/// One PER extension addition (X.691 §18.9): the extension members from
/// the previous unit's `end` (or the first extension member) up to `end`.
/// `group` marks an extension addition group, encoded as a sequence of its
/// members inside one open type.
#[derive(Debug, Clone, Copy)]
pub struct ExtUnit {
    pub end: usize,
    pub group: bool,
}

pub struct SequenceSpec {
    pub name: &'static str,
    pub tag: Tag,
    pub members: &'static [MemberMeta],
    pub ext_at: i32,
    pub roms_count: usize,
    /// True for a SET: `members` is in canonical tag order (X.680 §8.6),
    /// and BER decode accepts the components in any order (X.690 §8.11.2).
    pub is_set: bool,
    /// PER extension additions as units (X.691 §18.9), only for a type
    /// with an extension addition group; empty means every extension
    /// member is its own unit.
    pub ext_units: &'static [ExtUnit],
    /// Per member (table order): declared OPTIONAL/DEFAULT inside its
    /// extension addition group; true for a single extension addition, so
    /// false past `ext_at` marks a mandatory group member. Empty when there
    /// are no groups.
    pub group_member_optional: &'static [bool],
    /// Indices into `members` of the contained fields, decoded after all
    /// members (`containing::decode_contained_members`).
    pub contained_members: &'static [usize],
}

/// One alternative's wire-framing + validation facts (X.690 §8.13/§8.14)
/// — the `Asn1Choice` counterpart of `MemberMeta`.
pub struct AltMeta {
    pub name: &'static str,
    pub ber: BerTagging,
    pub constraints: &'static crate::constraints::Constraints,
    /// X.693 §21 BASE64/UTF8 override of an OCTET STRING alternative,
    /// read off the row as for `MemberMeta::xer_instruction`.
    pub xer_instruction: XerInstruction,
    /// Set for a contained alternative (see `MemberMeta::contained`).
    pub contained: Option<&'static crate::containing::ContainedSpec>,
}

pub struct ChoiceSpec {
    pub name: &'static str,
    pub alternatives: &'static [AltMeta],
    pub ber_tags: &'static [BerDispatch],
    pub own_tag: Option<Tag>,
    pub ext_at: i32,
    pub range_bits: u32,
    /// True when an alternative is a contained field (`AltMeta::contained`):
    /// gates the contained step that ends every CHOICE decode.
    pub has_contained: bool,
}

/// A borrowed member/alternative/element value, tagged by shape.
/// `Absent` covers a genuinely-missing OPTIONAL member (a `PrimitiveRef`
/// can't represent that itself). `Unsupported` is a member or alternative
/// codegen has no runtime representation for; it carries the full
/// diagnostic, and every codec walker turns it into an encode/decode error.
pub enum MemberRef<'a> {
    Absent,
    Unsupported(&'static str),
    Primitive(PrimitiveRef<'a>),
    Composite(&'a dyn Asn1Seq),
    Choice(&'a dyn Asn1Choice),
    SeqOf(&'a dyn Asn1SeqOf),
    Enumerated(&'a dyn EnumSlot, &'static EnumSpec),
    /// An OCTET STRING holding the encoding of another type
    /// (`containing::Containing<T>`); codecs treat it as an OCTET STRING
    /// over `Contained::wire_octets`.
    Contained(&'a dyn crate::containing::Contained, &'static crate::containing::ContainedSpec),
}

pub enum MemberRefMut<'a> {
    Absent,
    Unsupported(&'static str),
    Primitive(PrimitiveRefMut<'a>),
    Composite(&'a mut dyn Asn1Seq),
    Choice(&'a mut dyn Asn1Choice),
    SeqOf(&'a mut dyn Asn1SeqOf),
    Enumerated(&'a mut dyn EnumSlot, &'static EnumSpec),
    Contained(&'a mut dyn crate::containing::Contained, &'static crate::containing::ContainedSpec),
}

/// This member/element's own natural X.693 §12 XER name, straight from
/// the reflective shape — `Primitive` via `spec::primitive::
/// xer_element_name_of`, `Composite`/`Choice` via their own
/// `SequenceSpec`/`ChoiceSpec::name`, `Enumerated` via `EnumSpec::name`,
/// `SeqOf` via its own universal SEQUENCE/SET tag.
pub fn natural_xer_name_of(m: MemberRef) -> &'static str {
    match m {
        MemberRef::Absent => unreachable!("an absent member has no natural XER name to ask for"),
        MemberRef::Unsupported(_) => "Unsupported",
        MemberRef::Primitive(p) => crate::spec::primitive::xer_element_name_of(p),
        MemberRef::Composite(inner) => inner.spec().name,
        MemberRef::Choice(inner) => inner.spec().name,
        MemberRef::Enumerated(_, spec) => spec.name,
        MemberRef::SeqOf(inner) => inner.own_xer_name(),
        MemberRef::Contained(..) => "OCTET_STRING",
    }
}

/// Purely reflective SEQUENCE/SET interface — see module doc. Every
/// method answers a structural question by index; none of them encode or
/// decode anything.
pub trait Asn1Seq {
    fn spec(&self) -> &'static SequenceSpec;
    fn get_member(&self, index: usize) -> MemberRef<'_>;
    fn get_member_mut(&mut self, index: usize) -> MemberRefMut<'_>;
    /// Fills in member `index`'s schema DEFAULT (X.680 §25.1) when the
    /// wire omitted it; an OPTIONAL member with no DEFAULT becomes absent
    /// (what JER decode needs for a `null` member, X.697 §27.3.4); a no-op
    /// for a mandatory member.
    fn set_default(&mut self, index: usize);
    /// `true` when member `index`'s current value equals its schema
    /// DEFAULT (X.690 §11.5 — suppress encoding it); `false` for a
    /// member with no default.
    fn is_default_equal(&self, index: usize) -> bool;
    /// X.680 §51 constraint check delta (`0` valid); `0` for a member
    /// with no inline constraint.
    fn validate(&self, index: usize) -> i64;
}

/// Purely reflective CHOICE interface (X.680 §29). `select_mut` emplaces
/// alternative `index` (constructing it with its `Default` value if some
/// other alternative is currently active) before handing back a mutable
/// reference — fuses what used to be "emplace" + "decode into" into one
/// call, same reasoning `Alternative<T>`'s old fused closures had.
pub trait Asn1Choice {
    fn spec(&self) -> &'static ChoiceSpec;
    fn active_index(&self) -> Option<usize>;
    fn get_active(&self) -> MemberRef<'_>;
    fn select_mut(&mut self, index: usize) -> MemberRefMut<'_>;
    /// Keeps an alternative of a newer schema version, selecting nothing
    /// (X.680 §52.1; read from BER or PER, see
    /// `spec::choice::UnknownExtension`). A no-op for a non-extensible
    /// CHOICE. Called by the decoders only: an `UnknownExtension` has no
    /// public constructor, so applications cannot set one.
    fn construct_unknown_extension(&mut self, ext: crate::spec::choice::UnknownExtension);
    /// The unknown alternative held, if any.
    fn extract_unknown_extension(&self) -> Option<&crate::spec::choice::UnknownExtension>;
}

/// Purely reflective SEQUENCE OF/SET OF interface (X.680 §25/§26 applied
/// to a homogeneous element list) — implemented generically, once, by
/// `SeqOf<V>`/`SetOf<V>` for any element kind via `AsMemberRef`, never
/// per generated collection type. Elements carry no name/tag/optional
/// metadata of their own (unlike `Asn1Seq` members) — X.690 §8.9.2: a
/// SEQUENCE OF/SET OF element is always its own natural tag, repeated.
pub trait Asn1SeqOf {
    /// SEQUENCE's universal tag 16 for `SeqOf<T>`, SET's 17 for
    /// `SetOf<T>` (X.680 §25/§26) — a static fact about the wrapper
    /// type, not the element, so each wrapper answers it directly rather
    /// than needing a `MemberMeta`-style per-instance field.
    fn natural_tag(&self) -> Tag;
    /// This collection's own X.693 §9.3 wrapper name, used when *this
    /// value itself* appears nested as another collection's element
    /// (`natural_xer_name_of`'s `MemberRef::SeqOf` arm) — not to be
    /// confused with `elem_natural_xer_name`/`elem_xer_name`, which name
    /// this collection's own *elements*. An inline member's `SeqOf<T>`/
    /// `SetOf<T>` (never independently named) answers the generic X.680
    /// `xmlasn1typename` `"SEQUENCE_OF"`/`"SET_OF"` (X.680 Table 4); a named or
    /// synthetically-promoted top-level type (`RustBackend::
    /// emit_seq_of_definition`) answers its own real `SeqOfSpec::
    /// xer_name` instead — `"SEQUENCE_OF"`/`"SET_OF"` for an anonymous promoted
    /// type (`Generator::synthetic->xer_name`), its declared ASN.1 name
    /// otherwise.
    fn own_xer_name(&self) -> &'static str;
    fn len(&self) -> usize;
    fn get(&self, index: usize) -> MemberRef<'_>;
    /// Appends one new default-valued element (for decode) and returns a
    /// mutable reference to it.
    fn push_default_mut(&mut self) -> MemberRefMut<'_>;
    /// Upfront backing-store reservation hint for a decode that already
    /// knows the element count (`ber::object::decode_seqof_content`'s own
    /// zero-copy top-level-TLV pre-count, `ber::sequence::
    /// count_top_level_tlvs`) — avoids `push_default_mut`'s otherwise-geometric `Vec`
    /// regrowth. Every real implementor backs onto a `Vec`, so this has
    /// one obvious correct override (`self.0.reserve(additional)`); the
    /// default no-op only matters if a future implementor can't honor it.
    fn reserve(&mut self, additional: usize) {
        let _ = additional;
    }
    /// Element `index`'s own natural X.693 §12 XER element name — e.g.
    /// `"Digit"` for a named INTEGER-alias element (X.680 §19), not the
    /// generic `"INTEGER"` `natural_xer_name_of(self.get(index))` would
    /// give: `get(index)` already unwraps to the element's bare
    /// `PrimitiveRef` (`AsMemberRef`'s own unwrap, same loss
    /// `MemberRef::Base64`/`Utf8` has for a SEQUENCE *member*) — this
    /// needs the *un*-unwrapped element's own identity instead, straight
    /// from `AsMemberRef::own_element_xer_name()`. No default: every
    /// implementor has direct access to its own un-unwrapped elements
    /// (`self.0[index]: T` where `T: AsMemberRef`) to call that on;
    /// nothing generic over just `&dyn Asn1SeqOf` can derive it.
    fn elem_natural_xer_name(&self, index: usize) -> &'static str;
    /// This collection's own X.693 §21 BASE64/UTF8 ENCODING-CONTROL
    /// override, straight from `AsMemberRef::XER_INSTRUCTION` — a
    /// compile-time fact about the one element type `T`, not about any
    /// particular decoded value (every element shares it, X.690 §8.9.2:
    /// SEQUENCE OF/SET OF has no per-element row to vary it), so it needs
    /// no index and no live element to read, unlike
    /// `elem_natural_xer_name` just above. No default: every implementor
    /// has direct access to `T` (`self.0: Vec<T>` where
    /// `T: AsMemberRef`) to read the const off.
    fn elem_xer_instruction(&self) -> XerInstruction;
    /// How each element's TLV is framed, straight from
    /// `AsMemberRef::BER_FRAMING` of the element type — like
    /// `elem_xer_instruction`, a compile-time fact shared by every element
    /// (a SEQUENCE OF / SET OF has no per-element member row to carry a
    /// tag, X.690 §8.10.2). Defaults to `BerTagging::Delegate`.
    fn elem_ber_framing(&self) -> BerTagging {
        BerTagging::Delegate
    }
    /// X.693 §12 element identifier (e.g. `xxx SEQUENCE OF id INTEGER`) —
    /// `Some` only for a named top-level SEQUENCE OF/SET OF type that
    /// declared one (`SeqOfSpec::elem_xer_name`, `emit_seq_of_definition`);
    /// an inline member's `SeqOf<T>`/`SetOf<T>` (this trait's one
    /// blanket impl, `ber::sequence`) never has one to carry, so it keeps
    /// the default. Used only by a Primitive/Composite/Base64 element's
    /// own XER wrapper tag — ENUMERATED/CHOICE always use their own
    /// self-delimiting form regardless (X.693; `xer::object`'s own doc).
    fn elem_xer_name(&self) -> Option<&'static str> {
        None
    }
}

/// Lets a builtin leaf type or a generated composite type (SEQUENCE/SET
/// or CHOICE) appear as a SEQUENCE OF/SET OF element uniformly —
/// `SeqOf<V>`'s own `Asn1SeqOf` impl needs this to turn `&V`/`&mut V`
/// into a `MemberRef`/`MemberRefMut` without knowing which kind `V` is.
pub trait AsMemberRef {
    fn as_member_ref(&self) -> MemberRef<'_>;
    fn as_member_ref_mut(&mut self) -> MemberRefMut<'_>;
    /// This value's own natural X.693 §12 XER element name, from *before*
    /// `as_member_ref` unwraps it — a bare primitive answers the same
    /// generic name `xer_element_name_of` would give its unwrapped
    /// `PrimitiveRef`; a named alias (builtin alias, named INTEGER,
    /// ENUMERATED) answers its own real declared name instead (its
    /// `as_member_ref` unwraps to the same bare `PrimitiveRef`/
    /// `MemberRef::Enumerated` a plain instance of that kind would, with
    /// no memory of the alias — this is the one place that memory
    /// survives). `Asn1SeqOf::elem_natural_xer_name` is the sole caller,
    /// via `self.0[index].own_element_xer_name()` on the un-unwrapped
    /// element.
    fn own_element_xer_name(&self) -> &'static str;
    /// This type's own X.693 §21 BASE64/UTF8 ENCODING-CONTROL override —
    /// a compile-time fact of the type, not of any instance, so it's an
    /// associated const rather than a method: `Asn1SeqOf::
    /// elem_xer_instruction`'s sole use (`T::XER_INSTRUCTION`) needs no
    /// element value to read it, and codegen can read the schema's own
    /// `xer_encoding` once at definition time to supply it. A bare
    /// primitive, ENUMERATED, named INTEGER, SEQUENCE/CHOICE, or SeqOf/
    /// SetOf element never carries one (`XerInstruction::Default`); only
    /// a builtin-alias OCTET STRING declared `BASE64`/`UTF8`
    /// (`RustBackend::emit_builtin_alias_definition`'s own
    /// `spec.xer_encoding`) overrides it.
    const XER_INSTRUCTION: XerInstruction = XerInstruction::Default;
    /// This type's own BER framing when it stands where no member row
    /// supplies one (a SEQUENCE OF / SET OF element): `Implicit`/`Explicit`
    /// for a primitive or ENUMERATED type assignment carrying its own
    /// non-universal tag (X.680 §31.2, X.690 §8.14), `Delegate` (the
    /// builtin's universal tag, or a composite's own spec tag) otherwise.
    /// Codegen supplies it alongside `XER_INSTRUCTION`.
    const BER_FRAMING: BerTagging = BerTagging::Delegate;
}

/// A generated type usable as a whole-document root — SEQUENCE/SET,
/// CHOICE, or a named SEQUENCE OF/SET OF type assignment (X.680 §16).
/// Bound of every codec's top-level entry points (`ber::object::
/// encode_pdu`, `xer::object::encode_pdu`, `jer::object::encode_pdu`,
/// `per::object::encode_pdu`, and their decode counterparts), which
/// dispatch on `as_member_ref()` — the trait itself carries no codec
/// logic, so adding a codec never touches a type that implements it.
/// `RustBackend` implements it only for those three kinds, so
/// `as_member_ref()` on an `Asn1Pdu` always yields `Composite`,
/// `Choice`, or `SeqOf`.
pub trait Asn1Pdu: AsMemberRef + Default {
    /// The type assignment's own constraint table: a named SEQUENCE
    /// OF/SET OF's SIZE bounds drive its count encoding (X.691 §19/§20)
    /// and top-level SIZE validation; SEQUENCE/SET/CHOICE have none of
    /// their own (their members carry theirs in `MemberMeta`).
    const PDU_CONSTRAINTS: &'static crate::constraints::Constraints = &crate::constraints::UNCONSTRAINED;
}

/// @brief Member `i` of `obj` as every encoder sees it: `MemberRef::Absent`
///        also for an OPTIONAL, DEFAULT or extension-addition member holding
///        a CHOICE alternative of a newer schema version. Such an
///        alternative is an unsupported extension (X.680 §52.1), so encoders leave the
///        member out; where the CHOICE is mandatory its own encoder fails.
///        A mandatory member of an extension addition group counts as
///        mandatory: a present group carries all of them (X.680 §24.12), so
///        the encode fails rather than writing a partial group.
/// @param obj  The SEQUENCE/SET.
/// @param i    Member index.
/// @return The member, or `MemberRef::Absent` where the encoder leaves it out.
pub(crate) fn encoded_member(obj: &dyn Asn1Seq, i: usize) -> MemberRef<'_> {
    let member = obj.get_member(i);
    let spec = obj.spec();
    let m = &spec.members[i];
    let omittable = m.optional || m.has_default || (spec.ext_at >= 0 && i >= spec.ext_at as usize);
    if omittable {
        if let MemberRef::Choice(c) = &member {
            if c.extract_unknown_extension().is_some() && !mandatory_group_member(spec, i) {
                return MemberRef::Absent;
            }
        }
    }
    member
}

/// @brief Whether member `i` is declared without OPTIONAL/DEFAULT inside an
///        extension addition group (X.680 §24.12). A schema fact the
///        compiler puts in the table: `group_member_optional` is false for
///        an extension member only when it is such a member (a single
///        extension addition counts as optional).
/// @param spec  The SEQUENCE/SET table.
/// @param i     Member index.
/// @return True for a mandatory group member.
fn mandatory_group_member(spec: &SequenceSpec, i: usize) -> bool {
    !spec.ext_units.is_empty()
        && spec.ext_at >= 0
        && i >= spec.ext_at as usize
        && !spec.group_member_optional.get(i).copied().unwrap_or(true)
}

/// @brief Encode error for a CHOICE with no known alternative to write:
///        nothing selected, or an alternative of a newer schema version
///        (`Asn1Choice::extract_unknown_extension`), an unsupported extension.
///        Shared by every codec's CHOICE walker.
/// @param obj    The CHOICE.
/// @param codec  The encoding codec's name ("BER", "PER", "XER", "JER").
pub(crate) fn no_alternative_selected(obj: &dyn Asn1Choice, codec: &str) -> crate::encode_error::EncodeError {
    let name = obj.spec().name;
    crate::encode_error::EncodeError::new(match obj.extract_unknown_extension() {
        Some(ext) => format!(
            "CHOICE {name}: extension alternative of a newer schema version, read from {}, has no {codec} encoding",
            ext.origin_name()),
        None => format!("CHOICE {name}: no alternative selected"),
    })
}

/// Panic message for an `Asn1Pdu` whose `as_member_ref()` breaks the
/// trait's own SEQUENCE/SET/CHOICE/SEQUENCE OF contract — shared by
/// every codec's top-level entry points.
pub(crate) const NOT_A_PDU: &str = "Asn1Pdu::as_member_ref() must yield Composite, Choice, or SeqOf";

/// Purely reflective ENUMERATED interface (X.680 §20) — `enum_get`/
/// `enum_set` convert to/from the X.690 §8.4/X.691 ordinal `i64`
/// representation; `enum_set` returns `false` for a value with no
/// matching named entry (mirrors the C++ `EnumSpec::validate` contract,
/// `spec::enumerated`'s own doc) rather than panicking, so the walker can
/// report a decode error instead.
///
/// An extensible ENUMERATED also holds an item of a newer schema version
/// (X.680 §52.1) as `enum_unknown()`; `enum_get` then returns its number,
/// ordinal or 0 (`EnumUnknown::raw`). The defaults refuse, for a type that
/// cannot hold one.
pub trait EnumSlot {
    fn enum_get(&self) -> i64;
    fn enum_set(&mut self, v: i64) -> bool;
    /// The unknown item held, if any.
    fn enum_unknown(&self) -> Option<crate::spec::enumerated::EnumUnknown> {
        None
    }
    /// Stores an unknown item; false when the type is not extensible.
    fn enum_set_unknown(&mut self, _u: crate::spec::enumerated::EnumUnknown) -> bool {
        false
    }
}

/// Lets codegen write `&v.field`/`&mut v.field` uniformly whether a
/// composite member's field type is `T` or `Box<T>` (boxed for a
/// self-referential cycle or to avoid `Option<T>` size inflation) — both
/// coerce to `&dyn Asn1Seq`/`&dyn Asn1Choice` the same way once `Box<T>`
/// itself implements the trait.
impl<T: Asn1Seq + ?Sized> Asn1Seq for Box<T> {
    fn spec(&self) -> &'static SequenceSpec {
        (**self).spec()
    }
    fn get_member(&self, index: usize) -> MemberRef<'_> {
        (**self).get_member(index)
    }
    fn get_member_mut(&mut self, index: usize) -> MemberRefMut<'_> {
        (**self).get_member_mut(index)
    }
    fn set_default(&mut self, index: usize) {
        (**self).set_default(index)
    }
    fn is_default_equal(&self, index: usize) -> bool {
        (**self).is_default_equal(index)
    }
    fn validate(&self, index: usize) -> i64 {
        (**self).validate(index)
    }
}

impl<T: Asn1Choice + ?Sized> Asn1Choice for Box<T> {
    fn spec(&self) -> &'static ChoiceSpec {
        (**self).spec()
    }
    fn active_index(&self) -> Option<usize> {
        (**self).active_index()
    }
    fn get_active(&self) -> MemberRef<'_> {
        (**self).get_active()
    }
    fn select_mut(&mut self, index: usize) -> MemberRefMut<'_> {
        (**self).select_mut(index)
    }
    fn construct_unknown_extension(&mut self, ext: crate::spec::choice::UnknownExtension) {
        (**self).construct_unknown_extension(ext)
    }
    fn extract_unknown_extension(&self) -> Option<&crate::spec::choice::UnknownExtension> {
        (**self).extract_unknown_extension()
    }
}
