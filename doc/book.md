# gambas-asn1

### A Modern ASN.1 Compiler, with Runtimes for C++20, Rust and Java

---

*Ruud Schramp*
*2025–2026*

---

## Table of Contents

1. [Introduction](#1-introduction)
2. [Credits](#2-credits)
3. [A Short History of ASN.1 and Its Uses Today](#3-a-short-history-of-asn1-and-its-uses-today)
4. [Building a Minimal ASN.1 Program](#4-building-a-minimal-asn1-program)
5. [Types and Sequences in ASN.1](#5-types-and-sequences-in-asn1)
6. [BER, PER, XER and Other Encoding Flavours](#6-ber-per-xer-and-other-encoding-flavours)
7. [Your First ASN.1 Schema](#7-your-first-asn1-schema)
8. [Your First Encoder and Decoder](#8-your-first-encoder-and-decoder)
9. [gambas-asn1 CLI Reference](#9-gambas-asn1-cli-reference)
10. [Design Philosophy](#10-design-philosophy)
11. [How asn1cpp Was Built](#11-how-asn1cpp-was-built)
12. [Challenges in Building a Fast ASN.1 Implementation](#12-challenges-in-building-a-fast-asn1-implementation)
13. [The Honest Parts: Where Complexity Lives](#13-the-honest-parts-where-complexity-lives)
14. [Status and Conformance](#14-status-and-conformance)
15. [Known Limitations](#15-known-limitations)
16. [Performance Figures](#16-performance-figures)
17. [Contributing](#17-contributing)
18. [References](#18-references)

---

## 1. Introduction

ASN.1 — Abstract Syntax Notation One — is one of the quiet foundations of the modern
world. It underpins X.509 certificates that secure every TLS connection. It carries the
signalling messages that set up phone calls across continents. It encodes the lawful
interception records that telecom operators are legally required to produce. It defines the
air-interface messages exchanged between handsets and base stations in 3G, 4G, and 5G
networks.

Despite this reach, ASN.1 tooling has remained largely frozen in the C era. The dominant
open-source compiler, asn1c, generates C code using callback tables and `void *` pointers
in a style that reflects its origin in the early 2000s. It works. It is fast. But it is
not the compiler you would write today.

gambas-asn1 is that compiler written today.

It reads ASN.1 module files and generates clean, type-safe C++20, Rust or Java code. The
generated files contain only static descriptor tables — no codec logic. All encoding and
decoding is handled by a compact runtime library, one per language. Changing the runtime does not require regenerating
any schema. Adding a new encoding rule (say, JSON Encoding Rules) means writing one new
codec class, not touching generated files at all.

The project targets two demanding real-world schemas:

- **ETSI TS 102 232** — the European standard for lawful interception of IP traffic,
  using Basic Encoding Rules (BER).
- **3GPP TS 25.331** — the Radio Resource Control protocol for UMTS (3G), using
  Packed Encoding Rules (UPER).

Both schemas are large, deeply nested, and full of the advanced ASN.1 constructs that
simpler compilers quietly ignore. Passing them is not a checkbox — it is proof that the
compiler handles the language as standardised.

This book describes the compiler, the runtime, the design choices behind them, and the
hard lessons learned building something that is both correct and fast.

---

## 2. Credits

gambas-asn1 stands on the shoulders of two decades of prior work.

**Lev Walkin** created the original asn1c compiler, released under the BSD 2-Clause
licence. asn1c is a complete, standards-conformant ASN.1 compiler that has been used in
production systems worldwide since the early 2000s. Its grammar, its test suite, and its
approach to generating table-driven C code provided both the starting point and the
reference ground truth for this project.

**Mouse** (mouse07410 on GitHub) maintains the active fork of asn1c, fixing bugs and
extending support for modern platforms and newer ASN.1 constructs. The fork's test suite
— 188 parser tests, BER vector sets for five schemas, and skeleton codec tests — is
mirrored verbatim into this project and must pass in full.

The ASN.1 grammar files in gambas-asn1 (`compiler/grammar/asn1.l` and `asn1.y`) are
direct ports of the asn1c grammar, adapted for RE/flex and Bison C++ mode with the
smallest possible changes. The intellectual work in those grammars belongs to Lev Walkin
and Mouse. It is retained here under the BSD 2-Clause licence.

---

## 3. A Short History of ASN.1 and Its Uses Today

### Origins

ASN.1 was standardised by the CCITT (now ITU-T) in 1984, alongside the Basic Encoding
Rules that give it a binary wire format. The driving need was interoperability: as
telecommunications networks became digital and connected, different vendors' equipment
needed to exchange structured data without agreeing on internal representations in
advance. ASN.1 provides the schema language; the encoding rules provide the wire format.

The 1988 revision added Distinguished Encoding Rules (DER), a canonical subset of BER
used wherever byte-for-byte reproducibility matters — most importantly in digital
signatures, where the signed bytes must be identical on every platform.

The 1994 and 2002 revisions added Packed Encoding Rules (PER), which discard all
self-describing tag and length fields and pack values into the minimum number of bits
dictated by the schema's constraints. A constrained INTEGER (0..7) encodes in three bits.
A SEQUENCE OF five elements with a SIZE (1..8) constraint needs no length field at all.
PER is the encoding of choice wherever bandwidth is precious — radio interfaces, satellite
links, embedded devices.

XML Encoding Rules (XER) arrived in 1998 and became important for logging and
diagnostics: a BER-encoded ASN.1 message can be transcoded to XER and read by a human
or a standard XML parser without any schema-specific tool.

### ASN.1 Today

ASN.1 is invisible infrastructure. You encounter it constantly without seeing it:

**Public Key Infrastructure.** Every X.509 certificate is ASN.1 encoded in DER. Every
time your browser validates a TLS certificate, it decodes ASN.1. The PKIX standards
(RFC 5280 and family) are written in ASN.1 module notation.

**Telecommunications.** 3GPP radio protocols — RRC for 3G/4G, NR RRC for 5G — are
defined in ASN.1 and encoded in UPER or APER. A base station and a handset exchange
hundreds of ASN.1 messages during a call setup.

**Lawful interception.** ETSI TS 102 232 defines the Handover Interface (HI2/HI3)
between network operators and law enforcement agencies. The PS-PDU structure that
encapsulates intercepted IP traffic, together with its identity and sequence records, is
ASN.1 encoded in BER. Every telecommunications operator in Europe is legally required to
implement this interface.

**Network management.** SNMP MIBs are defined using a subset of ASN.1. LDAP directory
entries are BER-encoded ASN.1 structures.

**Legacy finance and infrastructure.** EMV payment cards carry ASN.1 BER-encoded data.
Many air-traffic control and defence systems use ASN.1 for ground-to-ground messaging.

The language is 40 years old. It is not going away.

---

## 4. Building a Minimal ASN.1 Program

### Prerequisites

| Tool | Version | Notes |
|------|---------|-------|
| GCC or Clang | C++20 | GCC 13+ (native `<format>`), or GCC 11 + libfmt (Ubuntu 22.04 LTS) |
| libfmt | ≥ 8.0 | Only needed on GCC < 13: `sudo apt install libfmt-dev` |
| CMake | ≥ 3.20 | |
| Bison | ≥ 3.8 | `sudo apt-get install bison` |
| RE/flex | 6.1.0 | Must be built from source (see below) |

### Install RE/flex

RE/flex is a modern C++ replacement for flex. It must be built from source:

```bash
git clone --branch v6.1.0 --depth 1 https://github.com/Genivia/RE-flex
cd RE-flex
./build.sh
sudo cp bin/reflex /usr/local/bin/
sudo cp -r include/reflex /usr/local/include/
sudo cp lib/libreflex.a /usr/local/lib/
```

### Clone and Build

```bash
git clone https://github.com/Schramp/gambas-asn1.git
cd gambas-asn1
cmake -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build --parallel $(nproc)
```

The compiler binary is at `build/compiler/asn1cpp`.

### Run the Tests

```bash
ctest --test-dir build/tests --output-on-failure
```

All 24 tests must pass. They cover BER, XER, PER round-trips, constraint validation,
explicit and implicit tagging, CHOICE extension skipping, and the full asn1c BER vector
suite for schema 62.

### Generate Code from a Schema

```bash
./build/compiler/asn1cpp my_schema.asn1 -o generated/
```

This produces one `.hpp` + `.cpp` pair per ASN.1 type defined in the schema. Link the
generated `.cpp` files against `libasn1cpp_runtime.a` from `build/runtime/`.

Generated names keep the ASN.1 spelling, with each hyphen turned into an underscore,
and are never recased: recasing could fold two distinct ASN.1 names into one. A
name that is a keyword of the target language is escaped. C++ appends `_`. Rust
uses a raw identifier (`r#type`), except for `self`, `Self`, `super` and `crate`,
which cannot be raw identifiers and get `_` appended instead (`self_`). No
ASN.1 name ends in a hyphen (X.680 §11.2, §11.3), so an escaped name never
clashes with another one. The codecs always use the ASN.1 name itself: an
ENUMERATED item `self` is `<self/>` in XER, whatever the Rust variant is called.

Every generated file, in every target language, starts with the line
`// Generated by asn1cpp X.Y.Z (https://github.com/Schramp/gambas-asn1). Do not edit.`,
naming the compiler version that produced it and where to get it. Generated
code needs the runtime of that same version, so for generated code that is
checked in, this line says which runtime it belongs to. The line holds no date
or local path: regenerating with the same compiler gives the same bytes.

Generated C++ checks this in the compiler. Every generated header has

```cpp
static_assert(asn1::runtime_version_is(0, 1, 0),
              "generated by asn1cpp 0.1.0 for the runtime of that version; the runtime is " ASN1CPP_RUNTIME_VERSION);
```

after its runtime includes, against the version macros of
`asn1cpp/Version.hpp`. With a runtime of another version (here 0.1.1), the
build stops with

```
error: static assertion failed: generated by asn1cpp 0.1.0 for the runtime of that version; the runtime is 0.1.1
```

The headers include `asn1cpp/Version.hpp` by name, so against a runtime that predates the check the build stops at
the first generated header with

```
fatal error: asn1cpp/Version.hpp: No such file or directory
```

The headers check the runtime *headers*. To check the runtime *library* as
well, every generated `.cpp` refers to the symbol `asn1::runtime_version_0_1_0`,
which only `libasn1cpp_runtime` of that version defines. Headers of one
version linked with a library of another fail with (GNU ld)

```
undefined reference to `asn1::runtime_version_0_1_0'
```

Both checks cost nothing at run time.

Generated Rust checks it in every generated `.rs` file and in `lib.rs`, so a
crate that lists the generated modules in its own root is checked too:

```rust
const _: () = assert!(asn1cpp_wire::version::runtime_version_is(0, 1, 0),
    "generated by asn1cpp 0.1.0 for the asn1cpp-wire runtime of that version");
```

Against an `asn1cpp-wire` of another version it fails to compile with

```
error[E0080]: evaluation panicked: generated by asn1cpp 0.1.0 for the asn1cpp-wire runtime of that version
```

`asn1cpp_wire::version::VERSION` is the crate's version as text.

Against an `asn1cpp-wire` that predates the check, which has no `version`
module, every generated file instead fails with

```
error[E0433]: cannot find `version` in `asn1cpp_wire`
```

Rust has no way to turn a missing module into a custom message, so that
error, pointing at the assertion line, is the sign of a runtime older than
the generated code.

Generated Java also checks this in the compiler. Every generated class has a
private field `asn1cpp$runtimeVersion` holding the class literal
`io.github.schramp.gambasasn1.wire.RuntimeVersion_X_Y_Z` for the compiler's
version, and only the runtime of that version contains that empty class.
Compiled against a runtime of another version, the generated code fails in
`javac`:

```
error: cannot find symbol
  symbol:   class RuntimeVersion_0_1_0
  location: package io.github.schramp.gambasasn1.wire
```

A runtime jar swapped in after compiling fails when the JVM first initializes
a generated class (JLS §12.4.1), with

```
Exception in thread "main" java.lang.NoClassDefFoundError: io/github/schramp/gambasasn1/wire/RuntimeVersion_0_1_0
	at p.SimpleSeqTest.Point.<clinit>(Point.java:10)
	...
Caused by: java.lang.ClassNotFoundException: io.github.schramp.gambasasn1.wire.RuntimeVersion_0_1_0
```

The check costs nothing after that one class load.

---

## 5. Types and Sequences in ASN.1

ASN.1 defines a rich type system. Understanding the core types is prerequisite to
reading any schema.

### Primitive Types

| ASN.1 Type | Description | C++ mapping |
|------------|-------------|-------------|
| `INTEGER` | Arbitrary-precision signed integer; constrained variants fit in `int64_t` or `uint64_t` | `asn1::Integer` / `asn1::UInteger` |
| `BOOLEAN` | True or false | `asn1::Boolean` |
| `NULL` | Carries no value; used as a marker | `asn1::Null` |
| `REAL` | IEEE 754 double or special values ±∞, NaN | `asn1::Real` |
| `ENUMERATED` | Named integer values | generated `asn1::EnumValue` subclass |
| `BIT STRING` | Sequence of bits with an optional named-bits table | `asn1::BitString` |
| `OCTET STRING` | Raw byte sequence | `asn1::OctetString` |
| `OBJECT IDENTIFIER` | Globally unique dotted-arc identifier; arcs 0..2³²−1 (as asn1c) | `asn1::Oid` |
| `RELATIVE-OID` | OID relative to a known base arc; arcs 0..2³²−1 | `asn1::RelativeOid` |
| `UTCTime` | Date/time in YYMMDDHHmmssZ format | `asn1::UtcTime` |
| `GeneralizedTime` | Date/time in YYYYMMDDHHMMSS.fff format | `asn1::GeneralizedTime` |

String types — `UTF8String`, `PrintableString`, `IA5String`, `VisibleString`,
`NumericString`, `BMPString`, `UniversalString`, and others — all map to
`asn1::AsnString<tag>` and share a single string-handling runtime path.

### ENUMERATED values

A generated ENUMERATED type `E` derives from `asn1::EnumValue` and holds its items
as a plain inner `enum E::Enm`, so `E::item` names a value. `present()` returns the
`Enm` value and `value()` the number. `set(long n)` stores item `n` and
returns `true`; a number that is no item is refused (`false`, value
unchanged), as in Rust (`enum_set`) and Java (`enumSet`). Two values compare with `==` and `!=`, and a
value compares with an item in either operand order (`v == E::item`,
`E::item != v`). These are plain C++20 comparisons: there is one `operator==`
per shape and `!=` and the reversed order are rewritten from it, so clang's
`-Wambiguous-reversed-operator` stays silent.

#### Items of a newer schema version

An extensible ENUMERATED (`{ a, b, ... }`) may receive an item that a sender
with a newer schema version added. X.680 §52.1 says such additions "shall not
be treated as an error during the decoding process", and X.693 §8.6.1/§8.6.4
require a BASIC-XER decoder to accept them. Each codec carries a different
part of the item, and the C++ value records which (`unknown_kind()`):

| Codec | Carries | Kept as | `value()` |
|---|---|---|---|
| BER | the number | `Unknown::Value` | the number |
| JER | a bare number (`10`) | `Unknown::Value` | the number |
| PER | the extension ordinal (X.691 §14) | `Unknown::Ordinal` | the ordinal |
| XER, JER | the item's name (`<magenta/>`, `"magenta"`) | `Unknown::Identifier` | 0 (the name is not kept) |

`is_unknown()` is true for all of them, and `v == E::item` is false for every
item. `present()` returns the extra enumerator `E::UnknownItem` (only an
extensible type has it), so a `switch (v.present())` never takes an item's
branch for an unknown item; `v == E::UnknownItem` tests for one. Test
`is_unknown()` before treating `value()` as an item. Assigning an item
(`v = E::item`, `set()`) clears the state. Validation does not count an
unknown item as a violation.

Such an item is an **unsupported extension**: the decoders keep it as the
bits they read and flag it, for inspection only. No encoder
writes it, not even the codec it came from, and the application has no API
to set one: `set(long)` takes items only, and the setters the decoders use
are in a runtime-private header that is not installed. A number of an
extensible type that is no item, stored by casting it to `E::Enm`, fails
every encode too, since it would be read back as an unknown item. Passing newer-schema content on through an application built
from an older schema is not supported: rebuild the application from the
newer schema. Every encode of it fails (`encode_failed()`), with a reason
traced under `ASN1CPP_DEBUG` (`0x08` PER, `0x10` BER, `0x04` XER/JER):

```
ENUMERATED ColorV1: value 10 of a newer schema version has no BER encoding
ENUMERATED ColorV1: extension item #2 of a newer schema version has no PER encoding
ENUMERATED ColorV1: an unknown identifier of a newer schema version has no XER encoding
```

For example, a sender built from `ColorV2 ::= ENUMERATED { red, green, ...,
cyan, magenta(10), yellow }` sends the BER list `{red, cyan, magenta,
yellow}`. A receiver built from the same schema converts it to JER as
`["red","cyan","magenta","yellow"]`. A receiver built from `ColorV1 ::=
ENUMERATED { red, green, ..., cyan }` decodes it, with the last two items
held as `Unknown::Value` 10 and 11, and fails the JER (or BER) encode.

A non-extensible ENUMERATED keeps no unknown items: BER and JER decode store
a number outside the items as it is (validation counts it), and XER and JER
reject an unknown identifier. No encoder writes such a number: BER, PER, XER
and JER all fail with the same message, standalone and inside a SEQUENCE OF
(an ENUMERATED value is one of its items, X.680 §20; asn1c fails all four
too):

```
ENUMERATED FixedColor: value 10 is not one of its items
```

**Rust.** A generated extensible enum has one more variant,
`Unknown(asn1cpp_wire::spec::enumerated::EnumUnknown)`. `EnumUnknown` is
opaque: `kind()` is `EnumUnknownKind::Value`, `Ordinal` or `Identifier` and
`raw()` the number, ordinal or 0. It has no public constructor and the
decoder step that stores a number as one is crate-private, so only the
decoders create one; every encode of it fails with the same messages as C++
(`Err(EncodeError)`), and XER also fails a number that is no item. No item
can be named `Unknown`: ASN.1 identifiers begin with a lowercase letter
(X.680 §12.3). Because of that tuple variant, an
extensible enum has no `#[repr(i64)]` and cannot be cast with `as i64`; read
its number with `EnumSlot::enum_get()`. A `match` on it needs an `Unknown(_)`
arm. A non-extensible enum is unchanged and rejects a number or identifier it
does not define in every codec.

**Java.** A generated extensible ENUMERATED class holds such an item as an
`io.github.schramp.gambasasn1.wire.spec.EnumUnknown` (`kind()` is `VALUE`,
`ORDINAL` or `IDENTIFIER`; `value()` the number, ordinal or 0), read with
`unknown()`. While it holds one, `get()` returns null; `set(item)` clears
it. An extensible CHOICE keeps an unknown alternative as
`Asn1Choice.UnknownExtension` (`origin()`, `bytes()`, and `tag()` /
`index()` returning `Optional<Tag>` / `OptionalLong`, present for a BER /
PER alternative only),
read with `unknownExtension()`. Both are unsupported extensions as in C++,
kept for inspection only: every encode
of them throws `EncodeException` with the same messages (a member holding
the CHOICE is left out where it is OPTIONAL, DEFAULT or an extension
addition). A non-extensible Java ENUMERATED holds items only (`enumSet`
refuses any other number), so its XER form always exists. Their factories, and `EnumUnknown.setNumber` (the decoders' step that
stores a number, an unknown one included), are
public only because the decoders live in other packages. They take a
`RuntimeKey`, which each decoder class obtains once when it initializes;
`RuntimeKey.get()` refuses any caller outside the runtime
(`UnsupportedOperationException: RuntimeKey: content of a newer schema version is created by the decoders only`),
and a factory given no key throws
`UnsupportedOperationException: EnumUnknown.ofValue: content of a newer schema version is created by the decoders only`.
`setNumber` needs the key only to store an unknown item; an item is stored
without it.

### REAL values

REAL values in a schema may use `PLUS-INFINITY` and `MINUS-INFINITY` (X.680 §20.6) and
`realnumber` notation with a fraction, an exponent, or both: `2.5`, `1e-5`, `1.5E3`
(§11.9). Both may appear as value-range endpoints, as in
`REAL (MINUS-INFINITY <..< PLUS-INFINITY)`. A bare `1.` is not accepted, so that `1..2`
stays a range.

A REAL value is mantissa × base^exponent with base 2 or 10 (X.680 §20.5). Base-2 and
base-10 values are distinct values, even when they are numerically equal.
`asn1::Real` (Rust: `asn1cpp_wire::real::Real`) holds a value in one of three storage
classes:

| Storage | Holds | Produced by |
|---|---|---|
| `Double` | IEEE 754 double, base 2 (default, no allocation) | `Real{d}` / `Real::new(d)`, `set(d)`, BER binary values a double holds exactly, every XER value, JER numbers |
| `Binary` | base 2, arbitrary mantissa | BER binary values a double cannot hold: mantissas over 53 significant bits, exponents beyond the double range |
| `Decimal` | base 10, arbitrary digit string | BER decimal form, JER `{"base10Value": n}`, `Real::decimal(neg, digits, exp)` |

`value()` returns the double exactly for `Double` and the nearest double otherwise (±∞ or ±0
beyond the double range). `storage()`, `base()` and `exact()` (sign, mantissa, exponent)
expose the rest. `==` compares abstract values, so a `Decimal` never equals a `Double`;
`numerically_equal()` compares `value()`. Encoding follows the storage class:

- **BER/PER:** `Binary` uses the binary form normalized per X.690 §11.3.1. `Decimal` uses
  NR3 per §11.3.2 (`1456.E-2`, with exponent `+0` when zero). Both are valid CER/DER.
  `Double` keeps its usual binary form.
- **JER:** `Decimal` is written as `{"base10Value": 1456E-2}` (X.697 §23.4). Other values
  are a JSON number. When the type's JER-visible base constraint admits only 10, as in
  `REAL (WITH COMPONENTS { ..., base (10) })`, a `Decimal` is a bare JSON number and a
  JSON number decodes as `Decimal` (X.697 §23.1.4). The effective constraint follows
  X.697 §23.1.3: intersections intersect, unions unite, `EXCEPT` and extensible
  constraints are ignored. So `REAL (0 | WITH COMPONENTS { ..., base (10) })` counts as
  base 10 only.
- **XER:** `Decimal` is written as its exact digits (`1456E-2`). Other values are written as
  fixed-point text. An XER value always decodes as `Double`, as in asn1c, so a `Decimal` is
  exact through BER and JER but not back through XER.

The Rust `Real` is a struct with private fields: build one with `Real::new(f64)` or
`Real::from(f64)`, and read it with `value()` (it also derefs to `f64`).

BER decode (X.690 §8.5) accepts every encoding the standard defines:

- **Binary form (§8.5.7):**
  - bases 2, 8 and 16 (§8.5.7.2) and the scaling factor F;
  - all four exponent formats of §8.5.7.4, including format d (a length octet, then
    that many exponent octets);
  - unnormalized mantissas of any length (§8.5.7.5 NOTE 1).

  A value a double holds exactly is a `Double`, and any other is a `Binary`, kept exactly.
  `value()` rounds to the nearest double, ties to even, subnormals included. Exponents
  wider than 56 bits are a decode error.
- **Decimal form (§8.5.8):** ISO 6093 NR1, NR2 and NR3. Accepted: leading spaces, an
  optional sign, `.` or `,` as the decimal mark, and `E`/`e` before an optional signed
  exponent. NR2 requires a decimal mark, NR3 requires an exponent, and the mark is
  optional in NR3. The digits are kept exactly as a `Decimal`, and `value()` is the
  nearest double. Reserved NR codes, malformed text and exponents wider than 64 bits
  are decode errors.

A value-range constraint on a REAL type or member (X.680 §47.4) is checked by
`asn1::validate()` (C++) and `asn1cpp_wire::constraints::validate_real` (Rust), the same
fail-soft way as INTEGER ranges. Endpoints may be closed or open (`<`). `MIN`, `MAX` and
the infinities count as unbounded ends, and serial constraints such as `(-10..10)(0..5)`
intersect. NOT-A-NUMBER lies outside every range, so `(MINUS-INFINITY <..< PLUS-INFINITY)`
admits finite values only. An extensible range (`(0..1, ...)`) is never a violation.
`RandomFiller` draws only values inside the range. The range does not change any
encoding. A range written with a value reference that is not an integer leaves the
type unconstrained.

A REAL member may have a DEFAULT: a realnumber, an integer literal, `PLUS-INFINITY` or
`MINUS-INFINITY`. An absent member decodes as its default, and a member equal to its
default is not encoded. REAL equality is value identity: minus zero and plus zero
differ, and NOT-A-NUMBER equals itself, since X.690 §8.5.9 encodes each separately.
So `-0` in a member that defaults to `0` is still encoded. This applies to
`asn1::Real::operator==` and to Rust's `PartialEq` for `Real`.

A value beyond the double range decodes losslessly as `Binary` or `Decimal`, with
`value()` returning ±∞ or ±0. asn1c rejects such values instead (ERANGE). For every
encoding, both runtimes give the same storage class, the same double bit for bit, and the
same re-encoding. `tests/ber/test_real_ber.cpp` and the Rust `real.rs` tests share the
vector tables.

Malformed encodings are also decode errors:
- format d with a length of 0, or a truncated exponent;
- a special value (§8.5.9) with extra contents octets;
- a reserved special-value octet.

### Structured Types

**SEQUENCE** is a fixed-order list of named members, each with its own type. Members
may be OPTIONAL or carry a DEFAULT value. This is the workhorse of ASN.1 — most
real-world structures are SEQUENCES of SEQUENCES.

```asn1
Point ::= SEQUENCE {
    x  INTEGER,
    y  INTEGER,
    label  UTF8String  OPTIONAL
}
```

**SET** is like SEQUENCE but the wire order of members is not specified. The decoder
must accept them in any order (X.690 §8.11.2), and gambas-asn1 does, in the C++, Rust
and Java runtimes; encode writes canonical tag order (X.680 §8.6). Each component occurs
at most once (X.690 §8.11.1), also in an extensible SET, so a second TLV for a component
already read is a decode error, as in asn1c:

```
duplicate component 'a' in SET S1
```

**SEQUENCE OF** is a variable-length homogeneous list. **SET OF** is the same without
order guarantee. Both map to `asn1::VectorSeqOf<T>` in generated code.

**CHOICE** is a discriminated union: exactly one alternative is present. The tag of the
encoded value identifies which alternative was chosen.

```asn1
Shape ::= CHOICE {
    circle   Circle,
    square   Square,
    polygon  Polygon
}
```

A member whose type is written inline (`items SEQUENCE OF Item`,
`pos SEQUENCE { ... }`, an inline ENUMERATED) gets a generated type of its own,
named after its parent and the member: `items` of `Rec` becomes `RecItems`, the
element of an unnamed inline collection `RecItemsAnon`, a promoted INTEGER
element `RecItemsElem`. When the schema already assigns a type of that name,
the generated one takes the next free numeric suffix (`RecItems_2`), so a
generated type never replaces one of the schema's own.

**ANY** holds a raw BER encoding whose type is not known at compile time. Used in
extensibility points and algorithm identifier parameters. Decoded as a verbatim byte
buffer (`asn1::AnyBer`). Decoding checks that the bytes are complete BER encodings
(X.690 §8.1): every TLV complete, a constructed one's contents again complete TLVs, an
indefinite length closed by its end-of-contents octets, at most 256 levels deep. The
values themselves are not decoded, as their type is not known. As in asn1c, an exact
`00 00` inside a definite-length frame is kept as part of the value. The C++, Rust and
Java runtimes report a failed check as

```
malformed ANY contents: <reason>
```

for example `malformed ANY contents: unterminated indefinite-length encoding`.

### Tags and Tagging Modes

*(X.680 §30 — Tagging; X.690 §8.14 — BER tagging)*

Every ASN.1 type has a tag — a class and number that identify it on the wire. Universal
tags are standardised (INTEGER is `[UNIVERSAL 2]`, SEQUENCE is `[UNIVERSAL 16]`). Tag
classes are: UNIVERSAL (built-in types), APPLICATION (per-standard types),
CONTEXT-SPECIFIC (disambiguates members within a structure), and PRIVATE.

When a SEQUENCE has two OPTIONAL members of the same type, the decoder cannot tell them
apart by tag alone. ASN.1 resolves this with explicit or implicit tagging:

```asn1
Wrapper ::= SEQUENCE {
    first   [0] IMPLICIT UTF8String  OPTIONAL,
    second  [1] IMPLICIT UTF8String  OPTIONAL
}
```

**IMPLICIT tagging** replaces the original universal tag with the context tag. On the
wire, `first` encodes with tag `[0]` (0x80) instead of `UTF8String`'s `[UNIVERSAL 12]`
(0x0C). The decoder uses its knowledge of the schema to know that context tag 0 means a
UTF8String at this position. No additional bytes are spent.

**EXPLICIT tagging** wraps the original encoding in an outer TLV. The inner encoding is
preserved intact. `[0] EXPLICIT UTF8String` encodes as tag `[0]` (0xA0, constructed)
containing the full `UTF8String` TLV. This costs 2–4 extra bytes but is required when
the inner type is CHOICE, OPEN, or ANY — types whose own tag determines which
alternative is present and must be preserved.

A tag can also sit on a type assignment rather than on a member:
`TBool ::= [APPLICATION 1] BOOLEAN`. Every reference to `TBool`, whether it is a
SEQUENCE member, a CHOICE alternative or a SEQUENCE OF element, then encodes as
`[APPLICATION 1]` (`41 01 FF`), not `[UNIVERSAL 1]` (`01 01 FF`). On decode, both
runtimes accept only that tag (X.680 §31.2, X.690 §8.14). XER and JER are not affected:
`TBool` is still written as a BOOLEAN. The same holds for a CONTAINING type assignment
such as `TCont ::= [APPLICATION 5] OCTET STRING (CONTAINING Inner)`.

BER decode checks the identifier octets of every TLV against the expected tag
(X.690 §8.1.2): the PDU's own tag, each member's tag, and each SEQUENCE OF element's
tag. A TLV with any other tag is a decode error, also for SEQUENCE, SEQUENCE OF and
OCTET STRING values; it is never read as a value of the wrong type.

Tagging affects the schema as a design decision: once a type is deployed with a specific
tag, changing the tagging mode is a wire-format break. The extension marker (`...`) and
version brackets (`[[...]]`) in ASN.1 provide managed extensibility without breaking
existing decoders — unknown extension members are skipped by tag, not by position.

### Constraints

ASN.1 constraints restrict the set of valid values:

```asn1
SmallInt  ::= INTEGER (0..255)
ShortStr  ::= UTF8String (SIZE (1..64))
PortNum   ::= INTEGER (0..65535)
Digit     ::= IA5String (FROM ("0123456789"))
PrintOnly ::= UTF8String (FROM (UNIVERSAL 32 .. UNIVERSAL 126))
```

Constraints are compiled into `Constraints` structs in the descriptor tables. They are
used by the constraint validator and, for PER, determine the minimum number of bits
needed to encode a value. A `FROM` alphabet constraint restricts the character set of a
string type; the validator checks every character against the allowed set.

#### Contents constraints (`CONTAINING` / `ENCODED BY`)

*(X.682 §11)*

```asn1
Wrapper ::= SEQUENCE {
    cc   OCTET STRING (CONTAINING TS33128Payloads.CCPayload),
    blob OCTET STRING (CONTAINING Inner ENCODED BY { joint-iso-itu-t asn1(1) basic-encoding(1) })
}
```

All three X.682 §11.1 productions are parsed: `CONTAINING Type`, `ENCODED BY Value` and
`CONTAINING Type ENCODED BY Value`. The compiler checks that the contained type is
defined (module-qualified references included). It also checks that the constraint sits
on an OCTET STRING, or a BIT STRING without named bits (§11.3); anything else is an
error. Without `ENCODED BY`, the contents use the encoding rules of the enclosing octet
string (§11.4).

An `ENCODED BY` OID other than BER, CER, DER or unaligned/aligned PER gives a warning:
those contents stay raw bytes. An OID given as a value reference is not resolved for
this and also counts as unsupported.

#### Contained values

A *contained field* is an OCTET STRING whose bytes are the encoding of another type. It
comes from a contents constraint in the schema, or from a `--container-config` sidecar
for fields the schema leaves unconstrained. ETSI LI's
`EncryptionContainer.encryptedPayload`, for example, carries a BER `EncryptedPayload` but
says so only in a comment.

```json
{
  "container_fields": [
    {
      "module": "LI-PS-PDU",
      "type": "EncryptionContainer",
      "field": "encryptedPayload",
      "inner_type": "EncryptedPayload",
      "decoder": "zero_padding",
      "when": { "member": "encryptionType", "equals": "none" }
    }
  ]
}
```

Each entry names a direct member of a type assignment (`type` + `field`), in a module
given by `module` (name) or `module_oid` (dotted numbers; it wins over the name). Fields
inside anonymous nested types are reachable only through a contents constraint.

| Key | Values | Default |
|-----|--------|---------|
| `inner_type`, `inner_module` | the contained type | required without a contents constraint; must match it when there is one |
| `encoding` | `ber`, `der`, `cer`, `per`, `aper` | `ber` for sidecar fields; for a contents constraint, its `ENCODED BY` or else the outer encoding (X.682 §11.4) |
| `decode` | `eager`, `off` | `eager` |
| `decoder` | `plain`, `zero_padding`, `pkcs7`, `none`, or a name the application registers | `plain` |
| `when` | `{ "member": <sibling>, "equals": <value> }`; the sibling is ENUMERATED (identifier), INTEGER or BOOLEAN | always |
| `on_error` | `keep_raw`, `fail` | `keep_raw` |
| `xer`, `jer` | `hex`, `inline`, `inline_raw` | `hex` |

An entry for a field with a contents constraint changes only the options it sets. An
unknown module or field is a warning, and the entry is skipped. Malformed JSON, unknown
keys, bad values, a non-OCTET STRING field, a conflicting inner type and duplicate
entries are errors.

The ETSI LI example (`examples/sample.source.ETSI-LI-PS-PDU/container_fields.json`,
passed by its Makefile) declares the entry above. With it, one `PS_PDU` decode yields the
encryption container's raw bytes, which IntegrityCheck hashes are computed over, and the
decoded `EncryptedPayload`. The two TS 33.128 fields that carry a contents constraint
(`threeGPP33128DefinedCC`/`IRI`) need no entry.

The example's `nested-decoder` prints each PS-PDU as XER from that one decode. It reads
the file one record at a time through `asn1::BerFrameReader` (see "Reading Records from
Files and Streams"), so a file of any size takes the memory of one record. A record that
does not decode is reported on stderr and skipped, for example:

```
Outer BER decode failed at offset 0 (record #1): wrong tag for PS-PDU.pSHeader
```

A framing error ends the run, with the reason and the absolute offset:

```
Cannot read record #2 at offset 7: truncated: input ends inside a record
```

`--xer-form hex|inline|inline_raw` sets `ContainedOptions::xer` for the output:

| `--xer-form` | Output |
|--------------|--------|
| `hex` (default) | `encryptedPayload` as hex, then the decoded `EncryptedPayload` as a separate document after `--- EncryptedPayload (N bytes, M zero-padded) ---`. Matches the asn1c nested decoder line for line. |
| `inline` | The `EncryptedPayload` inside `<encryptedPayload>`, no separate document. |
| `inline_raw` | As `inline`, plus `<!-- raw: HEX -->` with the original bytes, padding included. |

A payload that is not decoded (`encryptionType` other than `none`, or a decode failure)
stays hex in every form; its status and reason go to stderr.

`--list-contained` prints the merged result:

```
contained: LI-PS-PDU.EncryptionContainer.encryptedPayload -> LI-PS-PDU.EncryptedPayload source=config encoding=ber decode=eager decoder=zero_padding when=encryptionType==none(1) on_error=keep_raw xer=hex jer=hex
```

All three backends generate contained fields as a contained-value type:
`asn1::Containing<T>` in C++, `asn1cpp_wire::containing::Containing<T>` in Rust,
`spec.Containing<T>` in Java. The
inner type joins the `-pdu` reachable set. C++ generates no setters for these fields.

**Runtime (C++).** A contained field is stored as `asn1::Containing<T>`
(`<asn1cpp/types/Containing.hpp>`). It is an `OctetString` holding the raw bytes, plus the
decoded inner value:

| Member | Meaning |
|--------|---------|
| `bytes()`, `set(...)` | The raw bytes. `set` drops the inner value. |
| `status()` | `NotDecoded`, `Decoded`, `Skipped` (`decode: off`, a `when` mismatch, decoder `none`) or `Failed` |
| `error()` | Reason for `Skipped`/`Failed`; for `Decoded`, a warning (e.g. non-zero padding) |
| `value()`, `has_value()` | The inner value, or nullptr |
| `value_mut()`, `set_value(T)` | Change the inner value; it is then *dirty* |

The inner value is decoded during the outer BER or PER decode, after the enclosing
SEQUENCE/SET (or CHOICE) has decoded all its members, so a decoder can look at siblings.
A failed inner decode keeps the raw bytes and does not fail the outer decode, unless the
field is `on_error: fail`. On encode, the raw bytes are written unchanged, so a hash or
signature over them stays valid. Once the inner value is dirty, encode writes its
encoding instead, through the decoder's encode side (`pkcs7` pads). If that is not
possible, the encode fails: C++ reports `encode_failed()` on the writer or stream, Rust
returns an `EncodeError`. This happens when the decoder has no encode side (a decode-only
application decoder), the field uses `aper`, or the inner value itself does not encode. A
modified value is never written as its old bytes.

A field without `ENCODED BY` (`encoding` defaults to the outer encoding) holds
contents encoded under the same rules as the message around it (X.682 §11.4). The value
remembers which rules its raw bytes are in. If it is written under other rules, encode
re-derives the bytes from the inner value: for example, a BER-decoded record written as
PER, or a value read from inline XER/JER or made by the random filler (bytes derived as
BER) and then written as PER. Bytes stay as they are when the rules match, when the value
was not decoded, or when the bytes were set directly with `set(...)`. XER and JER carry such
a field's contents as BER.

Decoders are looked up by name in an `asn1::ContainedDecoders` registry
(`<asn1cpp/codec/ContainedDecoders.hpp>`). Built-ins:

| Name | Decode | Encode |
|------|--------|--------|
| `plain` | the bytes are exactly one value | the value's encoding |
| `zero_padding` | one value, then only 0x00 octets; a non-zero tail keeps the value with a warning | no padding |
| `pkcs7` | strip RFC 5652 §6.3 padding, then `plain` | pad to `pkcs7_block_size` (16) |
| `none` | never decodes | — |

An application adds its own decoder (for example one that decrypts first) or replaces a
built-in, and passes the registry with `asn1::ContainedOptions` on the reader or stream:

```cpp
asn1::ContainedDecoders reg;
reg.add("li_decrypt", [&](const asn1::ContainedDecodeArgs& a) {
    auto plain = decrypt(a.raw, a.outer);                 // a.outer: the enclosing value
    return asn1::ContainedDecoders::decode_value(a, plain);
});
asn1::ContainedOptions opts{&reg};
asn1::BerReader r{bytes};
r.set_contained(&opts);                                    // PerDecodeStream: same call
asn1::BerDecodeStream s{r};
asn1::BerCodec::instance().decode(s, PS_PDU::asn_DEF, &pdu);
```

`ContainedOptions::off = true` decodes no contained value at all.

Cost: contained fields are rare, so the codecs gate all of this on one flag of the
enclosing SEQUENCE/SET/CHOICE descriptor (`TypeDescriptor::has_contained`; Rust:
`SequenceSpec::contained_members`, `ChoiceSpec::has_contained`). A type without
contained fields pays one test at the end of decode and nothing per member. A type with
them walks its sorted `contained_members` list with a cursor, one compare per member.

**XER and JER.** A contained field has three output forms. The standards make hex and
inline *alternatives*, so in a conformant encoding the inline form replaces the hex:

| Form | XER | JER | Conformant |
|------|-----|-----|-----------|
| `hex` (default) | `<f>HEX</f>` | `"HEX"` | yes |
| `inline` | `<f><Inner>…</Inner></f>` (X.680 §22.4 XMLTypedValue) | `{"containing": …}` (X.697 §25.4) | yes for a contents constraint; an extension for a sidecar field |
| `inline_raw` | inline plus `<!-- raw: HEX -->` | `{"containing": …, "raw": "HEX"}` | no (extension) |

The form comes from the field's `xer`/`jer` setting. The C++ runtime can also override
it per stream with `ContainedOptions::xer`/`jer` on the XER/JER encode stream. If the
inner value is not decoded, the output falls back to hex.

Decoding accepts all three forms for every contained field. A hex value is decoded like
BER, after the enclosing SEQUENCE/CHOICE. An inline value becomes the inner value
directly, and its raw bytes are the inner value's encoding (the field's `encoding`; BER
by default). With `inline` the original bytes are therefore not available: padding, a
non-canonical encoding, or a hash over the bytes cannot be reproduced. `inline_raw` keeps
them, and its `raw` part is taken as the raw bytes.

**Runtime (Rust).** `asn1cpp_wire::containing::Containing<T>` has the same model.
It derefs to the raw `OctetString` and offers `bytes()`, `set_raw()`, `status()`,
`error()`, `value()`, `value_mut()` and `set_value()`. The built-in decoders are the
same. An application registry goes in `ContainedOptions { decoders: Some(reg), .. }`.
Every codec takes it on decode as `decode_pdu_with` (BER, PER, XER, JER) or through the
reader's `set_contained`, and on encode as `encode_pdu_with`, plus `encode_pdu_into_with`
for BER and PER. On encode, the registry's encode side re-derives a modified inner value,
for example with an application encoder that encrypts. `ContainedOptions::xer`/`jer`
override every field's XER/JER form. A decoder gets the enclosing value as
`ContainedDecodeArgs::outer` and calls `containing::decode_value` / `decode_value_from`
after its own transform.

---

## 6. BER, PER, XER and Other Encoding Flavours

### Basic Encoding Rules (BER)

*(X.690 §8 — BER encoding rules)*

BER encodes every value as a Tag-Length-Value triple. The tag identifies the type, the
length gives the number of value bytes, and the value bytes encode the content according
to type-specific rules. Nested structures encode as constructed TLVs whose value bytes
are themselves TLVs.

**Wire example.** `INTEGER 42` encodes as three bytes:

```
02  01  2A
│   │   └─ value: 42 (0x2A)
│   └───── length: 1 byte
└───────── tag: UNIVERSAL 2, primitive (INTEGER)
```

A `SEQUENCE { a INTEGER, b UTF8String }` with `a=1`, `b="Hi"` encodes as:

```
30 09          -- tag 0x30: UNIVERSAL 16, constructed (SEQUENCE); length 9
  02 01 01     -- tag 0x02: UNIVERSAL  2, primitive (INTEGER);   length 1; value 1
  0C 02 48 69  -- tag 0x0C: UNIVERSAL 12, primitive (UTF8String); length 2; "Hi"
```

BER is self-describing: a decoder that does not know the schema can still traverse the
structure, read tag numbers and lengths, and skip unknown fields. This makes it robust
to schema evolution.

The price is space: every field carries a tag (1–4 bytes) and a length (1–5 bytes)
regardless of how small the value is. A BOOLEAN takes 3 bytes. A single-byte INTEGER
takes 3 bytes.

Distinguished Encoding Rules (DER) are a canonical subset of BER: lengths always use
the shortest encoding, constructed strings are forbidden, SET members are sorted by tag.
DER is used wherever byte-for-byte reproducibility matters — chiefly in digital
signatures (X.690 §11).

### Packed Encoding Rules (PER / UPER / APER)

*(X.691 — PER encoding rules)*

PER dispenses with self-description entirely. The encoder and decoder must both know the
schema; the encoded bits carry only the minimum information needed to reconstruct the
value.

A constrained `INTEGER (0..7)` needs 3 bits. A BOOLEAN needs 1 bit. A SEQUENCE with
three OPTIONAL members has a 3-bit preamble bitmap before any values. CHOICE alternatives
are identified by an index into the alternative list, encoded in ⌈log₂(n)⌉ bits.

**PER imposes requirements on the schema itself.** For a type to have an efficient PER
encoding, it should carry constraints: an `INTEGER` without bounds must use an
unconstrained encoding (length-prefixed, variable width). A `SEQUENCE OF` without a
`SIZE` constraint requires a length prefix before each element count. Well-constrained
schemas — where every variable-length type has explicit bounds — produce the most compact
PER output. The 3GPP RRC schema is an example: almost every field carries constraints,
and the resulting UPER encodings are extremely dense.

The extension marker (`...`) also has a PER effect. A SEQUENCE with `...` writes a 1-bit
extension flag before the root member preamble. If any extension members are present, a
presence bitmap follows; its length is encoded as a normally small number (X.691 §12.2.6),
and each present extension is wrapped as an open-type (length-prefixed octet string).
An extension-free encoding sets the flag to 0 and encodes only root members.

When a decoder encounters an extension member whose index exceeds the number of known
alternatives in its schema (schema version skew), it skips the open-type payload by
reading and discarding its length-prefixed bytes. This preserves forward compatibility:
an older receiver can always decode a newer sender's message as long as the root members
are unchanged. An unknown CHOICE alternative is kept instead, for inspection only
(see "A CHOICE with no alternative to encode"). After decoding,
`PerDecodeStream::skipped_extensions()` returns the number of open-type fields that were
skipped or kept; a nonzero value indicates the stream contained a
newer schema version than the decoder's descriptor tables.

A `BIT STRING` defined with named bits (`BIT STRING { a(0), b(1), c(2) }`) gives its
trailing 0 bits no meaning (X.680 §22.7), so PER sends such a value with its trailing 0
bits removed, then padded with 0 bits up to the `SIZE` lower bound when there is one
(X.691 §15.2, §15.3). `'01000000'B` goes out as the 2 bits `01` in an unconstrained or
`SIZE (2..8)` type, and as all 8 bits in `SIZE (8)`; decoding returns that transmitted
form. This applies to inline members, named types and aliases of them, in all three runtimes.
For the same reason the `SIZE` check on such a type only looks at the bits up to the last
1 bit. A `BIT STRING` without named bits is sent at its own length. BER keeps the value
as given (X.690 §8.6.2.4 allows either).

**Length determinants and the 64K edge.** A length or element count with a `SIZE`
whose upper bound is below 64K (65536) is written as the constrained whole number
n − lb in just enough bits for the range (X.691 §11.9.4.1): `OCTET STRING (SIZE (0..65535))`
sends 10 as the 16 bits `000a`. With an upper bound of 64K or more, or with no upper bound
at all (`SIZE (lb..MAX)`), the length is n itself in the general form (X.691 §11.9.4.2,
§11.9.3.5–§11.9.3.8): one octet up to 127, two octets below 16K, and from 16K on the value
is sent in fragments of 16K, 32K, 48K or 64K octets, each preceded by its own length octet.
So `SIZE (10..MAX)` sends 10 as `0a`, not as 0, and `SIZE (0..65536)` sends 65535 octets as
a 48K fragment (`c3`) followed by a 16383-octet tail (`bfff`). The lower bound of
`SIZE (lb..MAX)` does not shape the encoding, but it is still a constraint: validation
rejects a shorter value (X.680 §51.5) and `RandomFiller` never generates one.

#### SIZE on non-known-multiplier strings (`--per-nkm-size`)

**Summary.** By default, gambas-asn1 ignores a `SIZE` constraint on `UTF8String` and the
other non-known-multiplier string types when encoding PER, as X.691 requires. asn1c does
not ignore it. If you exchange PER with asn1c-generated code (NGAP stacks, for example), you
may need `--per-nkm-size=visible`, either for the whole build or per type through the
sidecar. Read this section before deploying PER against an existing peer.

**Which types.** X.691 §30.1 lists the *known-multiplier* character string types:
NumericString, PrintableString, VisibleString (ISO646String), IA5String, BMPString and
UniversalString. Each character takes a fixed number of octets. The others are
UTF8String, TeletexString (T61String), VideotexString, GraphicString, GeneralString and
ObjectDescriptor. For those:

- X.691 §10.3.18: constraints are PER-visible only on integer types and
  known-multiplier character string types.
- X.691 §30.6: "constraints are never PER-visible, and the type can never be extensible
  for PER encoding". PER sends the octets of the value (its BER contents) after an
  unconstrained length determinant (X.691 §11.9.4.2), with no extension bit.

So, under X.691, `UTF8String (SIZE(1..150, ...))` and `UTF8String` have the same PER
encoding.

**The two readings.**

| `--per-nkm-size=` | PER encoding of a SIZE on these types | Who does this |
|---|---|---|
| `strict` (**default**) | Not PER-visible: unconstrained length, no extension bit, octets as they are. A `FROM` does not shape the encoding either. | X.691 §30.6. Erlang/OTP `asn1` (no option to change it), Python asn1tools, Wireshark's PER dissector (`dissect_per_UTF8String`). |
| `visible` | Encoded as if PER-visible: constrained length (X.691 §11.9.4.1), extension bit when the SIZE has `...`. A `FROM` is handled as before this option existed (alphabet-indexed characters, except on UTF8String). | asn1c since it made the SIZE PER-visible (mouse07410/asn1c#491, #494). Peers built on it, such as Open5GS NGAP. gambas-asn1 before this option existed. **Not X.691-conformant.** |

Example, `T ::= SEQUENCE { s UTF8String (SIZE(0..32)) }` with `s = "ab"`, UPER:

```
strict   02 61 62     length octet 2, then "ab"            (Erlang/OTP, X.691)
visible  09 85 88     6-bit length 2, then "ab" unaligned  (asn1c)
```

The two forms cannot be read by each other. A strict decoder reading `09 85 88` sees a
length of 9 octets and fails or misreads the rest of the message.

**Where it matters.** 3GPP TS 38.413 (NGAP) defines `RANNodeNameUTF8String` and
`AMFNameUTF8String` as `UTF8String (SIZE(1..150, ...))`. Equipment that follows the
asn1c reading puts an extension bit and an 8-bit length in front of these IEs, for
example in NGSetupRequest's `RANNodeName` / `Extended-RANNodeName`. Wireshark and strict
decoders then fail on them. In ETSI LI (TS 102 232-3/-4), several `UTF8String (SIZE ...)`
members exist, but ETSI LI is BER, where SIZE never changes the encoding.

**What the option changes.** Only PER: the length and extension-bit encoding of those
six types, when they carry a SIZE. Not affected:

- BER, DER, XER and JER: identical in both modes.
- Which values are valid (SIZE and FROM alike). "Not PER-visible" means only that the constraint does not shape
  the encoding (X.691 §3.7.22). The SIZE still restricts the values of the type, and X.691
  §10.3 (note) is explicit that this "does not ... imply that values violating such
  constraints are allowed to be transmitted by a conforming sender". So in both modes
  `validate()` checks the SIZE, and PER encode rejects a value outside a non-extensible
  SIZE: a 40-character value in a `UTF8String (SIZE(0..32))` fails encoding either way. A
  value outside the root of an extensible SIZE such as `SIZE(1..150, ...)` is a value of
  the type and encodes in both modes. Decode is lenient: it accepts whatever length
  arrives, and checking the decoded value is `validate()`'s job.
- Known-multiplier strings, OCTET STRING, BIT STRING and SEQUENCE OF: their SIZE is always
  PER-visible.

**Choosing per type or member.** The mode is decided at code generation: the generated
`Constraints` table of each affected type carries the flag `PER_SIZE_INVISIBLE` (512)
under `strict`. The C++, Rust and Java runtimes read it. The command-line mode is the default;
a `per_nkm_size` array in the `--container-config` sidecar overrides it per type
assignment or per member:

```json
{
  "per_nkm_size": [
    { "module": "NGAP-IEs", "type": "RANNodeNameUTF8String", "mode": "visible" },
    { "module": "NGAP-IEs", "type": "AMFNameUTF8String",     "mode": "visible" },
    { "module": "My-Module", "type": "Rec", "field": "label", "mode": "strict" }
  ]
}
```

| Key | Meaning |
|-----|---------|
| `module` | Module name (required) |
| `type` | Type assignment name (required). Without `field`, the entry covers the type itself (a string alias such as `RANNodeNameUTF8String`, which every member referring to it uses) and every inline member below it. |
| `field` | A member or alternative of `type`, or a dotted path to a nested one (`outer.inner`). `*` names a SEQUENCE OF element (`items.*`). |
| `mode` | `strict` or `visible` (required) |

Precedence: a `field` entry, then a `type` entry, then `--per-nkm-size`. A file can
hold only `per_nkm_size`, only `container_fields`, or both. An entry naming a type or
member that is not in the compilation is a warning, and a duplicate entry is an error.

`--list-per-nkm-size` prints every SIZE-constrained string of these types with the mode
that applies and where the mode came from, then exits:

```
per-nkm-size: PerNkmSize.Name UTF8String mode=visible source=config
per-nkm-size: PerNkmSize.Rec.s UTF8String mode=strict source=default
per-nkm-size: PerNkmSize.Rec.g GeneralString mode=visible source=config
```

A member that refers to a string type by name (`named Name`) uses that type's mode and
is not listed separately.

**Upgrading.** Code generated before this option behaved like `visible`. To keep the
PER bytes of an existing deployment, regenerate with `--per-nkm-size=visible`, or mark
only the types your peer sends that way. Tests: `per_nkm_size_{strict,visible,mixed}`
(C++) and `rust_per_nkm_size_*` (Rust) check all three setups against Erlang/OTP
(strict) and asn1c (visible, mixed) bytes; the Java leg (`PerNkmSizeTest`) checks the
strict setup. xval_sweep runs each affected schema in both
modes, and its asn1c PER rows on strict builds are marked `ASN1CNKMVISIBLE`
(informational).

Unaligned PER (UPER) packs values at bit boundaries with no byte alignment. Aligned PER
(APER) byte-aligns certain constructs. 3GPP uses UPER for radio interface protocols.
The C++, Rust and Java runtimes implement UPER only; APER is not implemented (Known
Limitations).

The payoff is density: a typical 3GPP RRC message that takes 50 bytes in BER takes 5–10
bytes in UPER.

**PER encode-time constraint validation.** `PerEncodeStream` rejects values that PER
cannot encode: a `FROM` alphabet constraint means every character of a string must come
from the declared set; a non-extensible `SIZE(lower..upper)` constraint with an upper bound
below 64K means the length of a string, OCTET STRING or BIT STRING, or the element count of
a SEQUENCE OF / SET OF, must fall within the declared range (including fixed-size `SIZE(n)`
where lower equals upper), since the constrained length of X.691 §10.9.4.1 cannot represent
any other count. An extensible SIZE takes the extension form instead; with a larger upper
bound the length is written in the general form and the violation is only reported by
validation. Violations set an internal flag rather than throwing
(Rust returns an `EncodeError`):

```cpp
std::vector<uint8_t> buf;
asn1::PerEncodeStream s{buf};
asn1::PerCodec::instance().encode(s, MyType::asn_DEF, &val);
if (s.encode_failed()) {
    // value violates a PER constraint (FROM alphabet or SIZE)
}
```

`encode_failed()` returns true if any member violated its constraint during encoding.
BER and XER encoders do not enforce PER constraints; they accept any structurally valid
value.

### XML Encoding Rules (XER)

*(X.693 — XER encoding rules)*

XER transcodes ASN.1 values to XML. Each type has a canonical XML representation:
SEQUENCE becomes a parent element whose child elements are the member values; CHOICE
becomes a single child element named after the chosen alternative; OCTET STRING becomes
uppercase hex pairs; BIT STRING becomes a binary string of `0` and `1` characters
(xmlbstring per X.680 §21); BOOLEAN becomes an empty element (`<true/>` or `<false/>`).
T61String, VideotexString, GraphicString and GeneralString, whose character sets
are not plain text, and ANY / open-type values (their whole TLV) are written as
unspaced uppercase hex, as asn1c writes them (`<Teletex>74656C65</Teletex>`);
decode also accepts whitespace between the pairs.

**Non-standard extensions — lenient decode mode**

Some encoders (notably asn1c) produce XER that deviates from BASIC-XER (X.693 §8):

| Field | Standard BASIC-XER | Non-standard (lenient mode) |
|-------|--------------------|-----------------------------|
| BOOLEAN | `<true/>` / `<false/>` empty elements | Text content `true` / `false` (valid in EXTENDED-XER §10, not BASIC-XER) |
| BIT STRING | Binary `0`/`1` characters (xmlbstring, X.680 §21) | Hex pairs `AABBCC…` (no grammar production in the standard — asn1c extension) |

To decode XER produced by such encoders, pass `XerDecodeMode::Lenient` to
`XerDecodeStream`:

```cpp
std::string xml = read_file("cert.xer");
Certificate cert{};
// lenient: accepts text BOOLEAN and hex BIT STRING
asn1::XerDecodeStream xs{xml, asn1::XerDecodeMode::Lenient};
asn1::XerCodec::instance().decode(xs, Certificate::asn_DEF, &cert);
```

The default is `XerDecodeMode::Strict`, which rejects both non-standard forms.

**OCTET STRING / Base64** is a separate mechanism: Base64 encoding is a compile-time
annotation (`XerEncoding::Base64` on the `TypeDescriptor`, set via the `BASE64`
encoding instruction in the schema). It is always active for annotated types and is
independent of `XerDecodeMode`. The instruction applies wherever the annotated type
is used: as a SEQUENCE/SET member, a CHOICE alternative or a SEQUENCE OF element, and
whether it is declared on the member's own `OCTET STRING` or on a named type the member
references. The same holds for the `utf8` instruction. The C++ and Rust runtimes write
the same text.

XER can be used wherever XML interoperability is required. Some ETSI standards mandate
XER for management interfaces; NETCONF (RFC 6241) uses YANG but many legacy network
management protocols carry ASN.1 XER payloads. It is also well-suited for diagnostics
and logging — an existing XML toolchain (SAX parser, XSLT, XPath) can process XER
output without any ASN.1-specific tool.

XER is not compact — the XER encoding of a typical ETSI record is 10–20× larger than
its BER encoding — but it is human-readable and toolchain-compatible.

### JSON Encoding Rules (JER)

JER (X.697) maps ASN.1 to JSON. All three runtimes implement it (C++ `JerCodec`,
Rust `asn1cpp_wire::jer::object`, Java `jer.JerObject`), and they write identical text.

A REAL is a JSON number that converts back to exactly the same double. It is
the shortest such digit string, in plain decimal notation when the decimal
exponent is in [-4, 15) (`-338203.95104146993`, `0.0001`, `100`) and as
`d.dddE<exp>` otherwise (`1E-5`, `1.7976931348623157E308`). The special
values are the strings `"NaN"`, `"INF"`, `"-INF"` and `"-0"` (X.697 §23).
The decoder accepts any JSON number notation. It also accepts the base-10 object form
`{"base10Value": 14}` (X.697 §23.4), which it decodes exactly as a `Decimal`. Any other
member, or a value that is not a JSON number, is a decode error.

A BIT STRING whose SIZE is fixed (a single value, not extensible) is a bare
hex string, `"2EFE20"` for `BIT STRING (SIZE (20))`; the length comes from
the type. Every other BIT STRING is an object, `{"value":"2EFE20","length":20}`.
A value whose length breaks its fixed SIZE keeps the object form, so the
length is not lost.

In the object form `"value"` holds the bits padded to whole octets (X.697
§24.3), so `"length"` fixes how many hex octets it carries. The decoder
rejects an object whose hex octets do not match `"length"`, whose `"length"`
is not a non-negative integer, or that has no `"length"`; the buffer is never
sized from `"length"` alone. Inputs `{"value":"","length":800000000000}`,
`{"value":"2EFE20","length":"x"}` and `{"value":"2EFE20","x":1}`:

```
C++:  JER: BIT STRING BIT_STRING: expected 100000000000 hex octets
      JER: BIT STRING BIT_STRING: invalid "length" "x"
      JER: BIT STRING BIT_STRING: missing "length"
Rust: JER: BIT STRING length 800000000000 needs 100000000000 hex octets (at byte 34)
      JER: invalid BIT STRING length: "x" (at byte 30)
      JER: BIT STRING object without "length" (at byte 24)
Java: JER: BIT STRING length 800000000000 needs 100000000000 hex octets at byte 0
      JER: invalid BIT STRING length: "x" at byte 0
      JER: BIT STRING object without "length" at byte 0
```

The decoder accepts every JSON string escape (RFC 8259 §7) in every JER string,
member and alternative names included (X.697 §23.4 NOTE): `\"`, `\\`, `\/`,
`\b`, `\f`, `\n`, `\r`, `\t` and `\uXXXX`. A `\u` escape is a UTF-16 code unit;
a surrogate pair (`😀`) combines into one code point, stored as
UTF-8. A lone surrogate, a `\u` with fewer than four hex digits, or any other
character after a backslash is a decode error. The encoder escapes `"`, `\`
and control characters below U+0020 (as `\u00XX`). A BMPString or
UniversalString is the JSON string of its characters (X.697 §38.1), escaped the
same way, so `a<b&c>` stays `"a<b&c>"`; asn1c's own JER leaves `"`, `\` and
control characters in these strings unescaped.

An OPTIONAL or DEFAULT SEQUENCE/SET member whose value is `null` decodes as
absent (X.697 §27.3.4), as if its key were left out: `{"a":1,"b":null}`
leaves `b` absent, and a DEFAULT member takes its default. A member whose own
type is NULL or an open type keeps `null` as its value, so it is present. A
`null` for a mandatory member is a decode error. The encoder leaves absent
members out and never writes `null` for them.

### Encoding Rule Comparison

| Property | BER/DER | UPER | XER | JER |
|----------|---------|------|-----|-----|
| Self-describing | Yes | No | Yes | Yes |
| Requires schema to decode | No | Yes | No | No |
| Size | Medium | Minimum | Large | Large |
| Human readable | No | No | Yes | Yes |
| Used for | General, PKI, telecom | Radio interfaces, 3GPP | Logging, diagnostics | Web APIs, logging |
| Status (C++, Rust, Java) | Complete | Complete | Complete | Complete |

---

## 7. Your First ASN.1 Schema

Let us write a simple schema from scratch. We will model a contact book entry.

A working copy of this schema is kept in `examples/contact-book/contact.asn1`.
**Note to authors:** if you modify the schema in this section, update that file too.

Create `examples/contact-book/contact.asn1`:

```asn1
ContactBook DEFINITIONS IMPLICIT TAGS ::= BEGIN

    PhoneNumber ::= SEQUENCE {
        countryCode  INTEGER (1..999),
        number       NumericString (SIZE (4..15))
    }

    Address ::= SEQUENCE {
        street   UTF8String (SIZE (1..100)),
        city     UTF8String (SIZE (1..50)),
        country  PrintableString (SIZE (2))
    }

    Contact ::= SEQUENCE {
        name     UTF8String (SIZE (1..100)),
        email    IA5String (SIZE (0..254))  OPTIONAL,
        phone    [0] PhoneNumber            OPTIONAL,
        address  [1] Address                OPTIONAL
    }

    ContactList ::= SEQUENCE OF Contact

END
```

This schema defines four types. `Contact` has one mandatory field (`name`) and three
optional fields. `ContactList` is an unbounded list of contacts. `phone` and `address`
need the explicit `[0]`/`[1]` tags: both are OPTIONAL SEQUENCE-typed fields, so without a
tag of their own they'd both carry the same UNIVERSAL SEQUENCE tag — the decoder would
have no way to tell, from the wire tag alone, which optional field (if either) is present.

Generate C++ code:

```bash
./build/compiler/asn1cpp examples/contact-book/contact.asn1 -o generated/
```

The compiler emits one `.hpp` + `.cpp` pair per type:

```
generated/
  PhoneNumber.hpp   PhoneNumber.cpp   -- struct PhoneNumber + asn_DEF_PhoneNumber
  Address.hpp       Address.cpp       -- struct Address + asn_DEF_Address
  Contact.hpp       Contact.cpp       -- struct Contact + asn_DEF_Contact
  ContactList.hpp   ContactList.cpp   -- struct ContactList + asn_DEF_ContactList
```

Each `.hpp` declares the type and its descriptor. Each `.cpp` defines the static
descriptor tables that the runtime uses to drive encoding and decoding.

---

## 8. Your First Encoder and Decoder

Link your application against the generated `.cpp` files and the runtime library:

```cmake
add_executable(myapp main.cpp
    generated/PhoneNumber.cpp
    generated/Address.cpp
    generated/Contact.cpp
    generated/ContactList.cpp
)
target_include_directories(myapp PRIVATE generated/)
target_link_libraries(myapp PRIVATE asn1cpp_runtime)
```

### Encoding

```cpp
#include "Contact.hpp"
#include "PhoneNumber.hpp"
#include <asn1cpp/codec/BerCodec.hpp>
#include <fstream>

int main() {
    Contact c{};
    c.set_name(asn1::Utf8String("Alice"));

    // OPTIONAL members are std::unique_ptr — construct in place
    c.email = std::make_unique<asn1::Ia5String>("alice@example.com");

    // Encode to BER
    std::vector<uint8_t> buf;
    asn1::BerWriter w{buf};
    asn1::BerEncodeStream s{w};
    asn1::BerCodec::instance().encode(s, Contact::asn_DEF, &c);

    // Write to file
    std::ofstream f("alice.ber", std::ios::binary);
    f.write(reinterpret_cast<const char*>(buf.data()), buf.size());
}
```

### Decoding

```cpp
#include "Contact.hpp"
#include <asn1cpp/codec/BerCodec.hpp>
#include <fstream>
#include <vector>

int main() {
    // Read from file
    std::ifstream f("alice.ber", std::ios::binary);
    std::vector<uint8_t> buf(std::istreambuf_iterator<char>(f), {});

    Contact c{};
    asn1::BerReader reader{buf};
    asn1::BerDecodeStream s{reader};
    auto result = asn1::BerCodec::instance().decode(s, Contact::asn_DEF, &c);
    if (!result) {
        std::cerr << "Decode error: " << result.error().message << "\n";
        return 1;
    }

    std::cout << "Name: " << std::string(c.name) << "\n";
    if (c.email)
        std::cout << "Email: " << std::string(*c.email) << "\n";
}
```

### XER (Human-readable) Output

```cpp
#include <asn1cpp/codec/XerCodec.hpp>

asn1::XerEncodeStream xs{std::cout};
asn1::XerCodec::instance().encode(xs, Contact::asn_DEF, &c);
```

Output:

```xml
<Contact>
  <name>Alice</name>
  <email>alice@example.com</email>
</Contact>
```

### Constraint Validation

In Debug builds, constraint validation runs automatically on encode and decode.
Every `SIZE` form is checked, including one with only a lower bound (`SIZE (4..MAX)`
rejects a 3-octet value). On a character string, `SIZE` and `FROM` count characters
(X.680 §51.5, §51.7), not stored bytes: `UTF8String (SIZE(1..4))` accepts "ÄÖÜß" (8 bytes
of UTF-8), `BMPString (SIZE(1..2))` accepts "AB" (4 bytes), and `BMPString (FROM("A".."Z"))`
checks each 2-byte character. A `FROM` alphabet covers code points 0..255 only (see
Known Limitations). The C++, Rust and Java runtimes and both PER size modes count the same way.
Without a `FROM`, a NumericString, PrintableString, IA5String or VisibleString value is
checked against its type's own character set (X.680 §41), with or without other
constraints: a NumericString "12X" or a PrintableString "a@" is a violation, as is an
IA5String with a character above 0x7F. The C++, Rust and Java runtimes check the same sets.
A member typed by a named type (`v Code` with `Code ::= NumericString (SIZE(3..6))`) is
checked against that type's constraints, as an inline constraint would be, and each element
of a SEQUENCE OF/SET OF against its element type's constraints (`SEQUENCE (SIZE(1..3)) OF
PercentInt` with an element 200 is one violation, besides any SIZE violation), and the
active alternative of a CHOICE against that alternative's constraints. ENUMERATED
needs no check in Rust: a generated Rust enum only holds its declared values.
Violations increment a counter and (optionally) record a path:

```cpp
#include <asn1cpp/Validate.hpp>

asn1::ValidationReportScope report;
Contact bad{};
bad.set_name("");  // violates SIZE (1..100)
asn1::BerCodec::instance().encode(buf, asn_DEF_Contact, &bad);

for (auto& fail : report.failures())
    std::cerr << fail.path << ": " << fail.type_name << "\n";
```

### Error Handling

No runtime aborts the process on anything a caller can trigger. A
record the codec cannot handle fails that one encode or decode; the
process keeps running and the next record is unaffected. In C++ and Rust
the failure is a return value. Java throws an exception for it, which the
caller catches around each record: like any Java exception, one that
nothing catches ends its thread, and on the main thread the program. A
decode failure is a checked exception, so javac makes the caller handle it.

**Decode** reports an error in every runtime: C++ `ICodec::decode` returns
`Expected<void, DecodeError>`, Rust `<codec>::object::decode_pdu` returns
`Result<T, DecodeError>` (PER: `per::reader::DecodeError`), and Java's
`BerObject`/`XerObject`/`JerObject`/`PerObject.decode` throw
`io.DecodeException`. It is a checked exception (it extends `Exception`):
malformed input comes from outside the program and is expected, so every
caller either catches it or declares `throws DecodeException`, and javac
rejects code that does neither. A decode loop that should survive a bad
record catches it around each call:

```java
for (byte[] record : records) {
    PS_PDU pdu = new PS_PDU();
    try {
        BerObject.decode(pdu, record);
    } catch (DecodeException e) {
        System.err.println("skipped record: " + e.getMessage());
        continue;
    }
    handle(pdu);
}
```

After a failed decode into a caller-owned object (C++, Java) the object holds a partial value, still safe to
encode, copy, destroy or decode into again. A CHOICE whose alternative
failed keeps that alternative selected (`present()` names it) with the
part decoded so far. Decoding the next record into the same object, as a
record loop or a bound `BerProjectionResult` target does, is safe; reset it
first (assign a fresh value) if the partial content must not show through.

**Encode** reports a failure the caller must check:

| Runtime | How encode failure is reported |
|---------|-------------------------------|
| C++ | `encode_failed()` on the stream after `encode`: `BerEncodeStream` (via `BerWriter`), `XerEncodeStream`, `JerEncodeStream`, `PerEncodeStream`; nested values share the flag of the stream the caller passed |
| Rust | `ber`/`xer`/`jer`/`per::object::encode_pdu` return `Result<_, EncodeError>`; `encode_pdu_into` returns `Result<(), EncodeError>` and leaves a partial record in the buffer, to be discarded |
| Java | `BerObject`/`XerObject`/`JerObject`/`PerObject.encode` throw `io.EncodeException`, an unchecked `RuntimeException`: a value that has no encoding (a CHOICE with no alternative selected, an INTEGER outside its PER range) is the caller's own, so it is treated as a programming error, like `IllegalArgumentException` |

To handle both in one place, catch them together:
`catch (DecodeException | EncodeException e)`. The Javadoc of every public
`encode` and `decode` method names the exception it throws and when
(`@throws`).

A decode method passed as a `java.util.function` lambda or method reference
(`Function`, `BiConsumer`, a stream's `map`) does not compile, since those
interfaces declare no checked exception. Declare a functional interface of
your own whose method `throws DecodeException`, or catch it inside the
lambda.

Causes of a per-record error:

- **Malformed input** — truncated or inconsistent TLVs, wrong tags, bad XML/JSON (decode).
- **Input nested deeper than 256 constructed levels** — a self-referential
  type (X.680 §29) lets an input nest without bound; every decoder in all
  three runtimes stops at 256 SEQUENCE/SET/CHOICE/SEQUENCE OF levels with
  `nesting deeper than 256 levels` instead of exhausting the stack
  (C++ `kMaxDecodeDepth`, `codec/DecodeDepth.hpp`; Rust
  `nesting::MAX_DECODE_DEPTH`; Java `io.Nesting.MAX_DECODE_DEPTH`). Levels are counted, not recursion
  cycles. The count lives in the decoder's own reader, so concurrent
  decodes never share it. The C++ raw-frame walkers apply the same cap:
  `ber_walk` visits depths 0 to 255 and returns `false` when the input nests
  deeper; `ber_dump_paths` writes one marker line for a TLV whose children
  sit past the cap and returns `false`:

  ```
  U[16]/U[16]/…/U[16]/... (nested deeper than 256 levels, not shown)
  ```

  `ber_find_paths` does not search below the cap.
- **A PER list of more than 200 items encoded in zero bits** — NULL or
  single-value elements cost no input, so the PER decoders refuse such a
  list with `more than 200 items encoded in zero bits` rather than
  allocate what a few octets of length can claim (C++
  `kMaxZeroWidthItems`, Rust `nesting::MAX_ZERO_WIDTH_ITEMS`; see
  [Known Limitations](#15-known-limitations)).
- **A schema construct the Rust runtime does not support** — e.g. an
  untagged `ANY` between other members, which has no tag to detect it by.
  Code generation still emits the type; any encode or decode that reaches
  the member fails with `member '<name>' not supported: <reason>`
  (`alternative '<name>' not supported` for a CHOICE alternative).
- **A primitive kind a Rust codec leg has no form for** — XER for
  `ArbitraryInteger` and `ANY`, JER for `ArbitraryInteger`, PER for
  `BigInteger`/`ArbitraryInteger` (`XER encoding not supported for ANY`, ...).
  Code generation does not select these storage kinds today; the errors
  guard direct use of the runtime types.
- **A type with no codec** — a descriptor whose kind lands on a codec's
  fallback dispatch slot (or has no direct handler): C++ encode sets
  `encode_failed()`, decode returns `<Codec>: unsupported: <type>`.
- **A CHOICE with no alternative to encode** — in C++ a default-constructed
  CHOICE (`_present` is 0) fails BER/XER/JER/PER encode with `CHOICE <name>:
  no alternative selected`. An extensible C++ CHOICE that decoded an
  alternative of a newer schema version selects nothing and keeps it
  (`unknown_extension()`, X.680 §52.1): BER keeps the TLV (tag and contents
  octets), PER the extension index and open-type octets (X.691 §23), for
  the application to inspect or log. The getters `origin()` (the codec) and
  `bytes()` (the octets) are read-only; `tag()` is set for a BER alternative
  only and `index()` for a PER one only (both `std::optional`), so neither
  returns a placeholder. An unknown PER alternative is kept only once its
  open-type octets are read completely: a truncated one fails the decode
  without replacing the CHOICE's previous value. (A truncated *known*
  alternative still leaves that alternative selected with a partial value.) Copies and moves carry it, and
  selecting an alternative drops it. It is held in the CHOICE's own
  alternative storage as a `std::string`, so an extensible CHOICE's storage
  is at least `sizeof(std::string)`. The string holds a small header before
  the octets (6 bytes for BER: tag class, constructed flag, tag number;
  `sizeof(long)`, 8 on 64-bit Linux, for PER: the extension index), so with
  libstdc++'s 15-character
  small-string buffer a BER alternative of up to 9 contents octets, or a PER
  one of up to 7 open-type octets, needs no allocation. Like an unknown ENUMERATED item it is an unsupported
  extension, kept as read for inspection only (see "Items
  of a newer schema version"): no encoder writes it and there is no API to
  set one. Where the CHOICE is an OPTIONAL or DEFAULT member or a SEQUENCE
  extension addition, every encoder leaves that member out without an error.
  Anywhere else (a mandatory member, a member declared without OPTIONAL
  inside a present extension addition group `[[ ... ]]`, a SEQUENCE OF
  element, the top-level value) the encode fails, as in asn1c: a present
  group carries all its mandatory members (X.680 §24.12), so no encoder
  writes a partial group or drops the group. E.g.
  `CHOICE MsgV1: extension alternative of a newer schema version, read from BER, has no BER encoding`.
  A Rust extensible CHOICE keeps such an alternative the same way, in its
  `UnknownExtension(asn1cpp_wire::spec::choice::UnknownExtension)` variant
  (read with `extract_unknown_extension()`; getters `origin()`, `bytes()`,
  and `tag()` / `index()` returning `Option`, set for a BER / PER
  alternative only; no public constructor). Its encoders follow the same
  rule: the member is left out where it is OPTIONAL, DEFAULT or an extension
  addition, and any other encode fails with the same message.
- **A PER constraint violation** — a character string outside its SIZE or
  permitted alphabet cannot be represented in PER, so PER encode fails
  (`string length violates SIZE constraint`, `character not in FROM alphabet`, ...).
  BER/XER/JER still encode such a value and only count the violation (see
  Constraint Validation above).

Each C++ encode failure is traced (with the reason) under `ASN1CPP_DEBUG`
bit `0x10` (BER), `0x04` (XER and JER) or `0x08` (PER).

All three runtimes' decoders are fuzzed by `validation-tools/xval_sweep/xval_sweep.py
--fuzz`: for every curated target it feeds BER corrupted by randgen's
BerCorruptor and mutated PER/XER/JER records to every C++, Rust and Java decoder,
and fails only on a crash (signal, abort, Rust panic, hang); the xval Rust
tools keep overflow checks on for this. ctest runs `fuzz_ber` (C++) and
`rust_fuzz_smoke` (Rust) as fixed-seed smoke tests.

BerCorruptor's `--corrupt-mode` names (`randgen --corrupt-mode SPEC`, joined
with `+` or `,`): `flip-pc`, `rotate-class`, `tag-bump`, `tag-jump`,
`len-bit-flip`, `len-indef`, `len-overstate`, `len-understate` mutate TLV
headers in place; `all` is these eight together. `segment` is different: it
keeps the value and rewrites universally tagged BIT STRING, OCTET STRING and
character strings into BER's constructed form (random segment sizes, definite
or indefinite length, sometimes nested segments), re-encoding the enclosing
lengths, so a conforming decoder must give the same value; inside an ANY or
open type, whose octets a decoder keeps as they are, the octets change.
IMPLICIT-tagged strings are left alone (without the schema their type is
unknown). `segment-implicit` also rewrites every primitive TLV of application,
context or private class: an IMPLICIT-tagged string keeps its value, any other
type gets a form X.690 forbids, which a decoder must reject. It is for crash
fuzzing of the IMPLICIT-tag segment paths, not value-preserving. Neither is
part of `all`, so header-mutation runs reproduce with the same seeds;
`segment+all` combines them. A numeric mask (`0x21`) selects header modes
only; the segment modes go by name. `fuzz_ber` checks that every `segment`
record decodes to its original value.

The cross-validation tools (`ber-to-xer`, `xer-to-ber`, ...) print one line
per failed record (`BER decode failed record #N ...`, `XER encode failed
record #N ...`) and exit 1; a panic, abort or signal is always a bug.

### Reading Records from Files and Streams

A BER file is often many records back to back with nothing between them,
like an ETSI LI file of PS-PDUs. Such files can be far larger than memory.
Every runtime has a *framer* for them: it reads one record at a time from a
file, a stream or a buffer, so memory holds one record, never the whole file.
The C++, Rust and Java framers follow one contract, and all three are
tested against the same vectors (`tests/framing/`).

Only BER and DER can be split this way: a BER record states its own length.
PER, XER and JER records carry no length of their own, so a file of them
needs a convention of its own (a length prefix, one JSON value per line)
that is up to the application.

**A frame** is one complete top-level TLV: its tag, length and contents, and
for an indefinite-length record also the closing end-of-contents octets.
The framer returns it as raw bytes, together with its offset in the input
as a 64-bit number, ready to decode. The framer does not decode the record
or interpret its tag: a record of the wrong type, or with broken contents,
is still one frame, and its decode fails on its own. The next frame is then
read as usual.

- **Tag:** a tag number of at most 5 octets that fits in 31 bits (X.690 §8.1.2).
- **Length:** the short form, or the long form with 1 to 8 length octets
  (X.690 §8.1.3.4, §8.1.3.5; a non-minimal long form is accepted, as BER
  allows). The indefinite form (`0x80`, X.690 §8.1.3.6) is accepted on a
  constructed encoding. The framer finds its end by walking the nested
  headers down to the matching end-of-contents octets. It copies definite
  contents inside it without looking at them. At most 256 indefinite-length
  levels are nested, the record itself included, the same limit the decoders
  have.
- **Size limit:** a record longer than the limit is refused before anything
  is allocated, since a corrupt length field can claim gigabytes. The limit
  is 64 MiB unless the caller sets another (`max_frame`). It counts the
  whole frame, header included. An indefinite-length record is refused as
  soon as the octets read so far exceed the limit. Java cannot go above
  2 GiB (the size of an array).
- **End of input:** at the start of a record, the end of the input is the
  normal end, and the framer reports that there is no next frame. Inside a
  record it is an error (`truncated`).
- **Exact reads:** the framer never reads past the end of the record it
  returns. The input is left exactly at the next record, so a caller can mix
  the framer with reads of its own. The framer does no buffering of its own.
  Wrap a file in a buffered stream: C++ `std::istream` and `FILE*` buffer
  already; in Rust use `std::io::BufReader`, in Java `BufferedInputStream`.

**Errors.** A malformed header stops the framer: there is no next frame
after one, since the framer cannot know where the next record starts. It
does not guess. A frame error is the runtime's ordinary decode error
(C++ `DecodeError`, Rust `DecodeError`, Java `DecodeException`). Its message
starts with one of these reason keys, and its offset is absolute in the
input:

| Message | Offset |
|---|---|
| `truncated: input ends inside a record` | the end of the input |
| `tag-too-long: tag number longer than 5 octets or above 2^31-1` | the first tag octet |
| `length-field-too-long: length field of N octets (at most 8)` | the first length octet |
| `indefinite-primitive: indefinite length on a primitive encoding` | the length octet `0x80` |
| `frame-too-large: record longer than M octets` | the first octet of the record |
| `too-deep: more than 256 nested indefinite-length levels` | the tag of the level that is one too deep |

A failure to read the input itself is not a frame error: C++ reports
`read error: <reason>`, Rust returns the `std::io::Error`, Java throws the
`IOException`.

**C++** (`<asn1cpp/codec/BerFrames.hpp>`). `BerFrameReader` reads from an
`IByteInput`: `IstreamInput` wraps a `std::istream` opened in binary mode,
`FileInput` a `FILE*`. Implement `IByteInput` yourself for any other source.
`next()` returns the frame, `std::nullopt` at the end of the input, or the
error. The frame's bytes live in a buffer the reader reuses, so they are
valid until the next call. `decode_frame` decodes one frame and makes the
offset of a decode error absolute:

```cpp
#include <asn1cpp/codec/BerFrames.hpp>
#include <fstream>

std::ifstream f("capture.etsi", std::ios::binary);
asn1::IstreamInput in{f};
asn1::BerFrameReader frames{in};          // or BerFrameReader{in, {.max_frame = 256 << 20}}
for (;;) {
    auto frame = frames.next();
    if (!frame) {                          // framing or read error: no next record
        std::cerr << frame.error().message << " at byte " << frame.error().offset << "\n";
        break;
    }
    if (!*frame) break;                    // end of input
    PS_PDU pdu{};
    if (auto ok = asn1::decode_frame(**frame, PS_PDU::asn_DEF, &pdu); !ok) {
        std::cerr << "record at byte " << (*frame)->offset << ": " << ok.error().message << "\n";
        continue;                          // the next record is read as usual
    }
    handle(pdu);
}
```

For input already in memory, or a memory-mapped file, `BerSpanFrames` takes
a `std::span<const uint8_t>` and returns views into it, without copying.
Its optional third argument is the span's offset in a larger input; it is
added to every offset it reports.

**Rust** (`asn1cpp_wire::ber::frames`). `ReadFrames` reads from any
`std::io::Read`. `next_frame()` returns `Ok(Some(frame))`, `Ok(None)` at the
end of the input, or a `FrameError`: `Io(std::io::Error)` when reading
failed, `Decode(DecodeError)` for a malformed record. The frame borrows the
reader's buffer until the next call; `into_owned()` turns the reader into an
iterator of `OwnedFrame`s, at one allocation per record. `decode_frame`
decodes a frame and makes the offset of a decode error absolute:

```rust
use asn1cpp_wire::ber::frames::{decode_frame, ReadFrames};

let file = std::io::BufReader::new(std::fs::File::open("capture.etsi")?);
let mut frames = ReadFrames::new(file);   // or ReadFrames::with_limits(file, FrameLimits { max_frame: 256 << 20 })
while let Some(frame) = frames.next_frame()? {
    match decode_frame::<PS_PDU>(&frame) {
        Ok(pdu) => handle(pdu),
        Err(e) => eprintln!("record at byte {}: {e}", frame.offset),   // the next record is read as usual
    }
}
```

`SliceFrames::new(&data)` frames a slice (or a memory-mapped file, e.g.
through the `memmap2` crate) without copying. It is an iterator of
`Result<Frame, DecodeError>` that ends after the first error; `with_base`
sets the slice's offset in a larger input.

**Java** (`io.github.schramp.gambasasn1.wire.ber.BerFrames`). `new
BerFrames(InputStream)` frames a stream; `next()` returns a
`Frame(long offset, byte[] bytes)`, or `null` at the end of the input. It
throws `DecodeException` for a malformed record and `IOException` when
reading fails. `BerFrames.decode` and `BerFrames.decodeWithPositions`
decode a frame: the offset of a decode error, and the positions, count from
the start of the input. `DecodeException.position()` is a `long`, since a
stream can be longer than 2 GiB:

```java
try (InputStream in = new BufferedInputStream(Files.newInputStream(path))) {
    BerFrames frames = new BerFrames(in);          // or new BerFrames(in, new FrameLimits(256 << 20))
    for (Frame f; (f = frames.next()) != null; ) {
        PS_PDU pdu = new PS_PDU();
        try {
            BerFrames.decode(pdu, f, opts);
        } catch (DecodeException e) {
            System.err.println("record at byte " + f.offset() + ": " + e.getMessage());
            continue;                              // the next record is read as usual
        }
        handle(pdu);
    }
}
```

`BerFrames.readOne(InputStream)` reads a single record and leaves the stream
at the start of the next one. Its result is the record's octets, or `null`
at the end of the stream.

**Large files.** The framers only read forward and never seek, so the
32-bit `long` of `fseek`/`ftell` (on Windows, for example) does not limit
them. Frame offsets are 64-bit in every runtime (`BerFrame::offset`
`std::uint64_t`, `Frame::offset` `u64`, `Frame.offset()` `long`).

**Known limitations on 32-bit targets** (not supported, will not change):

- The error offset is pointer-sized: the C++ `asn1::DecodeError::offset` is
  a `std::size_t` and the Rust `DecodeError::pos` a `usize`. On a 32-bit
  target, the offset of an error past 4 GiB wraps. Frame offsets stay
  correct. Java is not affected.
- On 32-bit Linux, `fopen` and `std::ifstream` open a file over 2 GiB only
  when the program is built with `-D_FILE_OFFSET_BITS=64`; otherwise the
  open fails with `EOVERFLOW`. That flag belongs to the program's own build.

### Traversing a Decoded Object by Type

`TypedVisitor` walks a fully-decoded object tree once and fires a callback for
each node of a registered type — no matter where in the tree it sits, and
without a second decode or a manual cast. Register one or more types; each match
delivers a typed `const T&`.

Each callback is a lambda that **captures the surrounding (outer) scope**, so it
collects results straight into your own container — no global state, no return
plumbing through the walk. Capture by reference (`[&]`) to accumulate:

```cpp
#include <asn1cpp/codec/TypedVisitor.hpp>

PS_PDU pdu = /* ...decoded... */;

std::vector<const CCPayload*> cc_units;   // collector in the outer scope
int location_count = 0;

asn1::TypedVisitor v;
v.on<CCPayload>([&](const CCPayload& cc) {         // [&] captures cc_units
    cc_units.push_back(&cc);                       // cc.payloadDirection,
    return asn1::VisitControl::Continue;           // cc.timeStamp, cc.cCContents
});                                                //   are directly usable
v.on<Location>([&](const Location& loc) {          // [&] captures location_count
    ++location_count;
    return asn1::VisitControl::Continue;           // or SkipChildren / Stop
});
v.visit(pdu);   // single pass, both callbacks fire in document order
// cc_units and location_count are now populated.
```

The collected pointers stay valid as long as `pdu` lives (the walk hands out
references into the object, it never copies). Matching is by descriptor identity
(`&T::asn_DEF`). The walk descends SEQUENCE, SET, CHOICE (active alternative
only), and SEQUENCE OF / SET OF elements — including through recursively-typed
schemas. A matched node is still descended into unless the callback returns
`SkipChildren`; `Stop` aborts the whole walk.

A `TypedVisitor` holds no per-walk state, so once all callbacks are registered
it may be reused across many objects — and shared read-only across threads to
walk different objects concurrently.

`TypedMutator` is the mutable sibling: callbacks receive `T&` and may modify
fields in place, so you can find-and-edit (e.g. redact every matching field)
then re-encode the object.

```cpp
asn1::TypedMutator m;
m.on<Location>([](Location& loc) {
    loc = Location{};                // redact in place
    return asn1::VisitControl::Continue;
});
m.visit(pdu);
```

---

## 9. gambas-asn1 CLI Reference

### Compiler

```
asn1cpp [options] file.asn1 [file2.asn1 ...]
```

Reads one or more ASN.1 module files, resolves cross-module references, and generates
one `.hpp` + `.cpp` pair per type in the output directory.

**Options:**

| Flag | Effect |
|------|--------|
| `-h`, `--help` | Print option summary and exit. |
| `-E` | Parse only — skip semantic analysis and code generation. Exit 0 on parse success. Useful for validating syntax without resolving imports. |
| `-o <dir>` | Output directory (default: `generated`; ignored with `-E`), which the compiler owns: generate into an empty directory, or one only `asn1cpp` writes to, and keep your own sources outside it. Each run lists the files it wrote in `<dir>/.asn1cpp-generated`, plus the files earlier runs listed that are still there. A file this run no longer writes (a type renamed, a module dropped) stays unless `--remove-stale` is given; see [The output directory](#the-output-directory). |
| `--remove-stale` | Delete the files earlier runs listed in `<dir>/.asn1cpp-generated` that this run no longer writes, then the directories that left empty, in sub-directories too (a module dropped from the input, a switch to `--flat-package`). Only listed files with the target's extensions are deleted; a file no run listed is never touched. Off by default: cleaning is the build's job. |
| `-fallow-newer-modules` | Accept module version mismatches silently |
| `-fbless-SIZE` | **(Non-standard)** Accept `SIZE()` constraints on `INTEGER` and `ENUMERATED`. X.680 §47.5.2 forbids this; the constraint is silently ignored during code generation. Matches asn1c's `-fbless-SIZE` extension for byte-width hints in legacy schemas. |
| `--integer-type=<kind>` | Override default integer storage kind. `int64` (default) — signed 64-bit; `uint64` — unsigned 64-bit; `int128` and `arbitrary` are reserved (emit a warning and fall back to `int64`). Storage is otherwise auto-selected from constraint range. |
| `-pdu=<TypeName>` | Limit generation to `<TypeName>` and all types reachable from it (transitive BFS through TypeRef edges). May be specified multiple times. `-pdu=all` generates all types (same as omitting the flag). Note: types embedded as `OCTET STRING` bytes (two-level nested BER, e.g. `EncryptedPayload` inside `PS-PDU`) are not TypeRef dependencies and must be listed as separate `-pdu=` roots, unless the field is a [contained field](#contained-values): its inner type is reachable (C++ backend). |
| `--target=<lang>` | Output language: `cpp` (default; the reference backend, one `.hpp` + `.cpp` pair per type), `rust` (one `.rs` file per type plus `lib.rs`) or `java` (one `.java` file per type). All three generate the same descriptor tables and support BER, XER, JER and UPER; see [Backends](#backends). A construct a backend cannot generate stops generation with an `error: emit_<construct>: ...` message ending in `not implemented for this backend`. |
| `--package=<name>` | `--target=java` only: the root Java package (e.g. `com.example.asn1`); required unless `--flat-package` is given, where it defaults to the unnamed package. Each ASN.1 module's types go in a sub-package named after the module, transliterated like a type name (`-` becomes `_`) and never recased: `MicroSecondTimeStamp` of module `LI-PS-PDU` is `com.example.asn1.LI_PS_PDU.MicroSecondTimeStamp`, in `-o <dir>/LI_PS_PDU/`. Point `-o` at the source directory of `<name>`. This layout needs `--package`, and its first segment may not be `value`, `index`, `unknown`, `code`, `ext`, `i`, `item`, `o`, `other` or `v`, names generated classes declare themselves. A type name defined in several modules keeps its ASN.1 name in each module's package, and a reference to another module's type uses its fully qualified name, so no imports are needed. `-fprefix` is rejected with `--target=java`. |
| `--flat-package` | `--target=java` only: put every class directly in `--package`, files flat in `-o <dir>`. A type name defined in more than one module then gets its module's name in front (`EpsHI2OperationsIRI_Parameters`), as in C++ and Rust. |
| `--container-config=<file>` | JSON sidecar naming OCTET STRING fields that hold the encoding of another type, and how to decode them. See [Contained values](#contained-values). |
| `--list-contained` | Print every contained field (contents constraints and sidecar entries, merged) with its settings, then exit without generating code. |
| `--per-nkm-size=strict\|visible` | PER handling of `SIZE` on UTF8String, TeletexString/T61String, VideotexString, GraphicString, GeneralString and ObjectDescriptor. `strict` (default): not PER-visible (X.691 §10.3.18, §30.6), matching Erlang/OTP, asn1tools and Wireshark. `visible`: encoded as if PER-visible, matching asn1c (not X.691-conformant). Only PER changes. Can be overridden per type or member with the sidecar's `per_nkm_size` entries. See [SIZE on non-known-multiplier strings](#size-on-non-known-multiplier-strings---per-nkm-size). |
| `--list-per-nkm-size` | Print every SIZE-constrained string of those types with its effective mode and its source (`default` or `config`), then exit without generating code. |
| `--version` | Print `asn1cpp X.Y.Z` and exit. |
| `--require-version=<v>` | Stop with an error unless `<v>` is this compiler's version (the top-level `VERSION` file, which the runtimes share). Generated code uses the runtime API of the compiler that produced it, so a build passes its runtime version here (`0.1.0-SNAPSHOT`; the part after a `-` is ignored) and cannot pair code from one compiler with another version's runtime. `examples/contact-book/maven/pom.xml` does this for Maven. |
| `--stdlib-dir=<dir>` | Directory holding `ASN1C-UsefulInformationObjectClasses.asn1` (X.681 TYPE-IDENTIFIER and ABSTRACT-SYNTAX, X.208 EXTERNAL), which is read before every input. By default an installed compiler (`cmake --install`, see [INSTALL.md](../INSTALL.md)) reads `<prefix>/share/asn1cpp/predefined`, found relative to its own path, so an install tree can be moved. A compiler run from its build tree reads `compiler/predefined` in the source tree. `--help` prints the directory in use. |

### The output directory

`-o <dir>` belongs to the compiler. Generate into an empty directory, or
into one only `asn1cpp` writes to, and keep hand-written sources, build
files and anything else outside it. A run writes only files whose content
changed, so an unchanged type keeps its file's modification time and a
build does not recompile it.

When a type is renamed or removed, or a module dropped from the input, its
old file stays in `<dir>` after the next run, and a build that compiles
every file there (`gen/*.cpp`, a Java source root, a crate) still sees it.
Three ways to keep the directory clean:

- Remove it in the build's clean step (`make clean`, `mvn clean`, which
  removes `target/generated-sources`) and generate from scratch.
- Generate into an empty scratch directory and synchronise it into the real
  one, which keeps unchanged files' modification times:

  ```bash
  rm -rf gen.new && mkdir gen.new
  asn1cpp schema.asn1 -o gen.new
  rsync -rc --delete gen.new/ gen/ && rm -rf gen.new
  ```

- Pass `--remove-stale`: the run deletes the files earlier runs wrote and
  this one does not, as listed in `<dir>/.asn1cpp-generated`. The example
  libraries under `examples/` do this. Files nobody listed are never
  deleted, but a list a run keeps for a directory you share with your own
  files is no reason to share it.

`--target=rust` also writes `<dir>/lib.rs`, declaring one module per
`.rs` file the run wrote; other `.rs` files in `<dir>` are not modules of
it.

### Comparison with asn1c CLI

The following table maps asn1c flags to gambas-asn1 equivalents or notes the gap.
Open issues are linked for gaps that have been prioritised for implementation.

| asn1c flag | gambas-asn1 equivalent | Status |
|------------|----------------------|--------|
| `-o <dir>` | `-o <dir>` | Supported |
| `-fallow-newer-modules` | `-fallow-newer-modules` | Supported |
| `-fbless-SIZE` | `-fbless-SIZE` | Supported (non-standard; SIZE on INTEGER/ENUMERATED silently ignored) |
| `-pdu={all\|auto\|Type}` | `-pdu=<TypeName>` (may be repeated; `-pdu=all` = generate all) | Supported (auto not implemented — treated as all) |
| `-flong-size=32\|64` | — | [Issue #15](https://github.com/Schramp/gambas-asn1/issues/15) |
| `-fprefix=<prefix>` | `-fprefix=<ns>` (wraps generated types in C++ namespace `ns`) | Supported (asn1c compat alias; asn1c uses name-mangling, gambas-asn1 uses `namespace`) |
| `-fno-constraints` | `ASN1CPP_VALIDATE=0` at runtime | Runtime flag only |
| `-fno-include-deps` | — | Not applicable (C++ `#include` is explicit) |
| `-fwide-types` | — | UInteger auto-selected by constraint range |
| `-finteger-native-type=<mode>` | `--integer-type=int64\|uint64` | Override via CLI flag; auto-selected from range by default |
| `-E` (print parse tree) | `-E` | Supported (parse-only, skip sema + codegen) |
| `-no-gen-BER/XER/UPER` | — | Not applicable; all codecs are in the runtime |
| `-gen-autotools` | — | Not applicable; CMake is the build system |
| `-Werror` | — | Not implemented |
| (no flag; SIZE on UTF8String etc. is always PER-visible) | `--per-nkm-size=visible` | asn1c's PER encoding; the gambas-asn1 default is `strict` (X.691 §30.6). See [SIZE on non-known-multiplier strings](#size-on-non-known-multiplier-strings---per-nkm-size). |

### Runtime Environment Variables

Set before running any binary linked against `libasn1cpp_runtime`:

| Variable | Effect |
|----------|--------|
| `ASN1CPP_DEBUG=<hex>` | Enable runtime trace flags (see table below) |
| `ASN1CPP_VALIDATE=0` | Disable constraint validation globally |

**Debug trace flags** (bitmask):

| Bit | Flag | What it traces |
|-----|------|---------------|
| `0x01` | `DBG_BER_CHOICE` | CHOICE tag misses — type name, peek tag, all alternative tags |
| `0x02` | `DBG_BER_SEQ` | SEQUENCE EXPLICIT wrap/unwrap — outer tag + first byte |
| `0x08` | `DBG_PER` | PER bit-level ops — every `put_bits`/`get_bits` with offset and value |
| `0x10` | `DBG_BER_WRITE` | BER encode — member name, tag, EXPLICIT/IMPLICIT, byte count |
| `0x40` | `DBG_VALIDATE_TRACE` | Constraint violations — type name, delta, codec (all encodings) |
| `0x80` | `DBG_BER_SEGMENTS` | BER decode of a constructed-form string — universal tag of the segments, octets read, octets joined (C++, Rust) |
| `0x100` | `DBG_UNKNOWN_EXT` | Decode, every codec of the C++ runtime (the Rust and Java runtimes print nothing): an ENUMERATED item or CHOICE alternative of a newer schema version kept for inspection — codec, type, what was kept |

```bash
# Trace BER encoding:
ASN1CPP_DEBUG=0x10 ./my-encoder input.ber

# Trace CHOICE dispatch during decode:
ASN1CPP_DEBUG=0x01 ./my-decoder input.ber

# Show where a value of a newer schema version was kept on decode
# (its encoders refuse to write it back):
ASN1CPP_DEBUG=0x100 ./my-decoder input.ber

# Enable all:
ASN1CPP_DEBUG=0x1ff ./my-tool input.ber
```

`0x100` prints one line per kept item, e.g.:

```
[UNKNOWN-EXT-KEEP] BER ColorV1: ENUMERATED value 10 — kept
[UNKNOWN-EXT-KEEP] PER ColorV1: ENUMERATED extension ordinal 2 — kept
[UNKNOWN-EXT-KEEP] XER ColorV1: ENUMERATED identifier "yellow" — kept
[UNKNOWN-EXT-KEEP] BER MsgV1: CHOICE alternative tag cls=2 num=3 — kept
[UNKNOWN-EXT-KEEP] PER MsgV1: CHOICE extension index 1, 4 open-type octets — kept
```

#### Validation output vs. validation reporting

Constraint failures have two independent channels:

| Channel | Controlled by | Purpose |
|---------|--------------|---------|
| **Counter** (`validate_fail_count`) | always active when `ASN1CPP_VALIDATE=1` | machine-readable; poll after encode/decode to detect violations |
| **Report** (`ValidationReport`) | `ASN1CPP_VALIDATE_REPORT=1` + `ValidationReportScope` | structured per-failure records with type name, delta, path, and encode/decode direction; used by application code |
| **stderr trace** | `ASN1CPP_DEBUG=0x40` (`DBG_VALIDATE_TRACE`) | human-readable line per failure; includes type name, delta, codec tag, and (for BER) the ASN.1 tag class+number; for debugging only |

Validation failures are **silent on output** unless `DBG_VALIDATE_TRACE` is set.
`record_validate_fail` and `bump_validate_fail` always fire regardless of debug flags.

### Validation API

```cpp
#include <asn1cpp/Validation.hpp>

// Encode with strict validation (returns false if any constraint violated):
bool ok = asn1::encode_validated(codec, buf, asn_DEF_MyType, &obj,
                                 asn1::ValidationPolicy::Strict);

// Decode with strict validation (returns DecodeError if constraint violated):
auto result = asn1::decode_validated(codec, stream, asn_DEF_MyType, &obj,
                                     asn1::ValidationPolicy::Strict);
```

---

## 10. Design Philosophy

### High Performance Without Compromise

gambas-asn1 is designed for throughput. The target workloads — ETSI lawful interception
processing, RRC message parsing — involve millions of records per hour, often in
single-threaded pipelines. Performance is not an afterthought.

Key design decisions that serve performance:

**No heap allocation in the encode hot path.** `BerWriter::write_constructed` uses a
reserve-and-patch strategy: it reserves space for the length field in the flat output
buffer, writes the nested content, then patches the length in place. No temporary
`vector` is allocated per nesting level. For a PS-PDU with 20 nesting levels, this
eliminates 20 heap allocations per record.

**Stack buffers for small variable-length data.** OID and RELATIVE-OID encoding builds
the contents octets in a 640-byte stack buffer (128 arcs at the 5-octet maximum), with
a heap buffer only for longer values. Decoding sizes the arc vector once from the
contents length.

**Table-driven dispatch, not virtual functions.** The runtime dispatches on
`TypeDescriptor` tables, not virtual function tables. A SEQUENCE encode pass iterates
`asn_MBR_T[]` directly. There is no polymorphic overhead per member.

**No generated codec logic.** Generated files contain only data tables. The codec
logic is compiled once into the runtime library, not instantiated per type. A schema
with 200 types does not produce 200 copies of SEQUENCE encode logic.

### asn1c Drop-in Replacement (Architecture, Not ABI)

gambas-asn1 is not a wrapper around asn1c. It generates C++ directly from the ASN.1
source, with no dependency on asn1c-generated headers at runtime.

However, it is designed as a conceptual drop-in: the same ASN.1 schemas that asn1c
compiles, gambas-asn1 also compiles. The descriptor table structure mirrors asn1c's
`asn_TYPE_descriptor_t` family closely enough that a developer familiar with asn1c's
output can read gambas-asn1's generated code without confusion.

### Cross-Validation and Round-Trip Testing

asn1c is the ground truth. Any divergence between asn1c output and gambas-asn1 output
is presumed a gambas-asn1 bug until proven otherwise.

The primary correctness tool is `compare_random.py` (in the umbrella validation tools,
not part of the gambas-asn1 repository itself). For each run it:

1. Generates N random records using gambas-asn1's `RandomFiller` — a type-aware random
   data generator that respects constraints and produces valid ASN.1 object graphs.
2. Encodes each record to BER with gambas-asn1.
3. Decodes that BER with gambas-asn1; re-encodes; checks BER-roundtrip identity.
4. Encodes to XER with gambas-asn1.
5. Feeds the BER to asn1c's `ber-to-xer` converter.
6. Compares the XER outputs byte-for-byte.

Each record is put through 11 checks (encode, decode, roundtrip, XER match, and
combinations). Running four seeds × 10 records = 440 records total, 4,840 assertions.
A failure names the seed, record index, and check that failed — narrowing the bug to
a specific type within seconds.

`RandomFiller` is deterministic (seed-controlled) and schema-aware: it fills required
members, randomly includes optional members, and respects SIZE (including a lower bound
alone, `SIZE (lb..MAX)`) and value constraints. The xval_sweep `randgen` checks this
itself: when a record generated without `--invalid-percent` breaks a constraint, it exits
with status 2 (rerun with `ASN1CPP_DEBUG=0x40` to see which value), so a filler gap fails
the sweep instead of showing up as a decoder disagreement.
A [contained field](#contained-values) gets a random inner value, encoded through the
field's decoder (`pkcs7` pads; `zero_padding` adds 0–15 zero octets), so the nested
decode is exercised too. Corrupted-record variants (`BerCorruptor`) test that the decoder never crashes or
asserts on malformed input.

Inside the repository, `validation-tools/xval_sweep/xval_sweep.py` runs the same kind
of matrix (C++ vs Rust, BER/XER/JER/PER, every round trip) over each schema and PDU
type in `targets.txt`. It adds independent ground-truth legs when the tools are found:

- **asn1c**, when `asn1c` is on `PATH`, in `ASN1C_BIN_DIR` or in `/usr/local/bin`
  (`--asn1c-dir DIR` to point elsewhere, `--no-asn1c` to skip it).
  Besides asn1c's XER of the records (`asn1c.B2X vs cpp.B2X` and the Rust and
  Java rows), asn1c re-encodes that XER in CER (X.690 §9: indefinite lengths
  everywhere, strings above 1000 octets split into segments) and each runtime
  must decode the CER file to the XER asn1c decodes from it
  (`asn1c.B2X(asn1c.CER) vs cpp.B2X(asn1c.CER)`, and the same for `rust` and
  `java`). The reference is asn1c's decode of the CER file, because CER can
  change the form of a value: it sorts SET OF components by their CER encodings
  (§9.3) and drops trailing zero bits of a BIT STRING with named bits (§11.2.2).
  These rows gate. A type asn1c cannot encode in CER skips
  them with asn1c's message (`asn1c CER leg: skipped (...)`). asn1c stops at
  the first record it cannot encode in CER; the rows then cover the records
  before it, and the sweep prints `asn1c CER leg: asn1c encoded N of M records
  in CER (...)`.
- **Erlang/OTP asn1**, when `erlc` and `escript` are on `PATH` (`--no-erlang` to skip
  it). The schema is compiled once with `-bber +der` and once with `-buper`, and
  `erl_harness.escript` adds these rows per target:
  - `orig vs erl.B2D(orig)`: Erlang decodes the records and re-encodes them as DER.
  - `erl.PER vs cpp.PER` and `erl.PER vs rust.PER`: Erlang's UPER for the same
    values.
  - `orig vs erl.P2B(cpp.PER)`: Erlang decodes our UPER.
  - `cpp.PER vs erl.P2P(cpp.PER)`: Erlang decodes our UPER and re-encodes it.

  Every Erlang row is informational: a mismatch is printed for comparison but never
  fails the target. Before compiling, comments and XER/JER encoding instructions are
  removed from the schema copy, since BER and PER ignore them. When `erlc` rejects the
  schema for one codec, only the rows that need that codec are skipped. Erlang has no
  XER, and its JER is not compared.

### Fully Table-Based: Minimal Generated Code

The fundamental principle is that generated files are data, not code. No `switch`
statements. No inline encode/decode logic. No type-specific codec helpers.

The benefit is proportional to schema size. A schema with 300 types generates 300 ×
(a few hundred lines of tables). The runtime is compiled once. Adding a new codec rule —
say, strict DER ordering — means changing one file in the runtime, not touching 300
generated files.

### Limitations

#### Owning value types — decode copies, objects are self-contained

Every leaf type owns its data: `OctetString` and the restricted string types hold a
`std::string`, `Integer` holds an `int64_t`, and generated SEQUENCE/CHOICE structs embed
these by value. Decoding a primitive therefore **copies** its value bytes out of the input
buffer into the object's own storage (e.g. `OctetString::set()` does `bytes_.assign(...)`).

This is a deliberate choice, not an oversight. The payoff is a simple, safe lifetime
contract: **a decoded object is fully self-contained and outlives the buffer it was decoded
from.** You can free or reuse the input immediately after `decode()` returns; the object
keeps working. That is what makes streaming loops trivial — e.g. `PspduStream` decodes each
PDU into a reused byte buffer, and the decoded object remains valid because it copied
everything it needs. Accessors like `OctetString::bytes()` then return a zero-copy
`std::span` **view into the owned storage**, so reading is free; the copy happened once, at
decode time.

The cost is that decode is copy- and allocation-heavy: one `std::string` per string/octet
field per object. For a value nested inside an encryption container this happens twice — the
container's `encryptedPayload` is copied on the outer decode, and the inner value again on the
inner decode. At current throughput (hundreds of MB/s) this is not the bottleneck, but it is
the reason decode dominates the profile.

#### Not implemented: borrowing decode (view-backed leaves)

When the caller can guarantee the input buffer outlives the decoded object — as
`etsi-pcap` can — those copies are avoidable. That path is **not implemented**. Three shapes
were considered:

- **Full shadow / ownership-templated types** — a parallel `…View` family (or every generated
  type templated on an ownership policy). Rejected: it forks both the codec and the generated
  code into two families for a niche gain.
- **Projection / cursor (available today)** — `BerProjection` and `BerCursor` sidestep the
  issue by never building owning objects: they hand back `std::span`s into the frame on demand,
  zero-copy and zero-allocation (except a string leaf sent in segments, which is
  joined into a buffer). The trade-off is navigation by path/tag instead of typed field
  access. This is the supported zero-copy route for hot scan/extract paths.
- **Hybrid owning-or-view leaves (the plausible future option)** — give only the relevant leaf
  types (OCTET STRING, the large string types, `ANY`) an internal "owned `std::string` *or*
  borrowed `span`" mode, selected by a decode flag; scalars and generated code stay unchanged,
  and `bytes()` returns a span either way. This would delete the decode copies (and, more
  significantly, the per-field allocations). It is non-trivial because: the lifetime contract
  inverts (the whole object then borrows from the frame, needing enforcement or a debug guard);
  constructed/segmented BER strings are not contiguous and must fall back to owning; and a
  borrowed value is read-only until a `set()` transitions it to owned. Whether it is worth the
  complexity is gated on measuring how much of decode time is allocation versus traversal — if
  allocation dominates, this becomes attractive; if not, the owning default stands.

---

## 11. How asn1cpp Was Built

### Starting Point: the asn1c Grammar

ASN.1 is a large and somewhat irregular language. Its grammar is ambiguous in places,
context-sensitive in others, and has evolved across five decades of ITU-T revisions.
Writing a correct ASN.1 parser from scratch is a multi-year project.

The asn1c grammar, developed by Lev Walkin over many years and maintained by Mouse, is
the accepted reference implementation for open-source ASN.1 parsing. Rather than
rewriting it, gambas-asn1 ports it — with the smallest possible changes needed for
RE/flex and Bison C++ mode.

The grammar files `compiler/grammar/asn1.l` and `asn1.y` are direct derivatives of
`asn1c/libasn1parser/asn1p_l.l` and `asn1p_y.y`. Diffs between the two are
intentionally minimal and are tracked via `compare_tokens.py` in the validation tools.

### RE/flex: Modern Lexing

asn1c uses the classic flex/lex for tokenisation. gambas-asn1 uses RE/flex 6.1.0, a
C++ replacement that integrates cleanly with Bison's C++ API and supports Unicode
natively.

The migration required two non-trivial adaptations:

1. **Grouped state blocks.** RE/flex 6.1.0 generates broken C++ from flex's grouped
   `<state>{ ... }` syntax. All grouped rules were expanded to individual
   `<state>rule` lines.

2. **`bison-complete` mode, not `bison-cc`.** The `bison-cc-parser` option causes
   RE/flex to emit a double-namespace `yy::yy` prefix that conflicts with Bison's
   generated parser. `bison-complete` emits the correct single `yy::` prefix.

### Bison C++: Parser Generation

The grammar uses Bison's `%skeleton "lalr1.cc"` mode with `api.token.constructor` and
`api.value.type variant`. This gives type-safe semantic values throughout the parse
tree without `union` and without manual `new`/`delete`.

The AST is a `std::vector<ast::Module>`, one per input file. Modules reference each
other's types through the `Resolver` semantic analysis pass.

### Cross-Validation as the Development Loop

The primary development tool is `compare_random.py`. It:

1. Generates N random records using gambas-asn1's `RandomFiller`.
2. Encodes each record to BER with gambas-asn1.
3. Decodes each BER record back to an object with gambas-asn1; re-encodes to BER;
   checks that the two BER buffers are identical.
4. Encodes each record to XER with gambas-asn1.
5. Feeds the original BER to asn1c's `ber-to-xer` tool.
6. Compares the XER outputs byte-for-byte.

Eleven checks, four seeds, 110 records per run. A failure points to a specific record
and a specific check, which narrows the bug to a specific type or encoding path within
seconds.

This loop made it practical to implement complex features incrementally. UPER support,
for example, was validated with 40,000 cross-checks against asn1c across four RRC types
before being declared complete.

---

## 12. Challenges in Building a Fast ASN.1 Implementation

This chapter documents the non-obvious performance problems encountered and the
solutions chosen. The git history has the full record; this is the distilled version.

### The Heap Allocation Problem

The original `BerWriter::write_constructed` allocated a fresh `std::vector<uint8_t>`
for each nested construct, wrote the nested content into it, prepended the tag and
length, then appended the whole thing to the parent buffer. ETSI PS-PDU records have
roughly 20 nesting levels. That is 20 heap allocations per record, every record.

Profiling (gperftools, `-O0`) showed `malloc`/`free` at 35% of CPU time in BER encoding.

The fix: reserve space for the length field in the flat output buffer before writing
nested content. After the content is written, compute the actual length and patch it in
place. If the content fits in 65535 bytes (true for all ETSI constructs), no movement
is needed. Longer content falls back to the old path.

Throughput improvement at `-O3`: BER encode went from 40 MB/s to 53 MB/s — a 30% gain.

### OID Encoding Allocations

`Oid::encode` originally used a `std::vector<uint8_t>` to accumulate the arc bytes
before writing them as a BER primitive. The same pattern for decode: a
`std::vector<uint32_t>` to accumulate decoded arcs.

Both were replaced with stack buffers. An OID encoding never exceeds 20 bytes for any
realistic OID (the longest ETSI OIDs are 10–12 bytes). An OID never has more than 16
arcs in practice. Stack buffers cover 100% of real-world cases with no heap involvement.

### IMPLICIT-Member Re-Tagging

When a SEQUENCE member carries an IMPLICIT context tag, the original decoder allocated
a temporary buffer to re-tag the value bytes before passing them to the inner decoder.
For example, `[0] IMPLICIT UTF8String` means the UTF8String tag (0x0C) is replaced by
the context tag (0x80). The original code built a new TLV with the universal tag, then
decoded that.

The fix: pass the value bytes directly, with the context tag stripped and the universal
tag synthesised inline. No allocation.

### The `void *` Problem

Early versions of the runtime used `void *` throughout the codec interface:

```cpp
virtual void encode(IEncodeStream& dst, const TypeDescriptor& def,
                    const void* src) const = 0;
```

`void *` forces a reinterpret cast somewhere, and that cast carries an implicit layout
assumption. As the type hierarchy grew — `Integer`, `UInteger`, `EnumValue`,
`AsnStringBase`, CHOICE variants — layout assumptions accumulated silently.

The fix was a mandatory base class: `Asn1Object`. Every encodable type inherits from it.
The codec interface uses `Asn1Object *` throughout. Layout is expressed by the language,
not by programmer discipline.

### Why -O3 Absorbed Some Improvements

Some micro-optimisations that showed large gains in Debug profiles showed no measurable
gain in Release builds. The `read_tlv` fast path — a hand-written inline version of
the common case — is an example. At `-O3 -flto`, the compiler already inlines and
optimises the function call chain to produce equivalent code.

The lesson: profile in Release, not Debug, before deciding that an optimisation is worth
the maintenance cost. Debug profiles identify hot spots correctly but overstate the
benefit of eliminating function call overhead, which LTO already eliminates.

---

## 13. The Honest Parts: Where Complexity Lives

Every project has ugly corners. Documenting them honestly is more useful than pretending
they do not exist.

### No Per-Instance VTables in Generated Types

Generated types do not use `virtual` methods for their own member operations (get, set,
presence query). This is a design choice, not an oversight. Understanding why requires
examining what "normal inheritance" would cost.

**Why not virtual member accessors?**

A SEQUENCE type with 20 members, compiled with virtual `get_<member>()` accessors, would
carry a vptr in every instance — 8 bytes of overhead before any payload. More
importantly, a virtual call through a vptr requires loading the vtable, loading the
function pointer, and an indirect branch. In a BER encode loop that iterates all 20
members sequentially, these 20 indirect branches defeat the branch predictor. At the
scale of millions of records per hour, this matters.

**Why not `std::variant<>` for CHOICE?**

`std::variant<Alt1, Alt2, ..., AltN>` looks attractive for CHOICE: it is type-safe,
standard, and has a discriminator. The problem is template instantiation. A CHOICE with
20 alternatives visited by a codec that calls `std::visit` with a lambda produces 20
template instantiations of the visitor — one per alternative. With 50 CHOICE types in a
schema, that is 1,000 instantiations that the compiler cannot merge even when the
generated code is identical. Compile time explodes; binary size grows.

**The actual approach: opaque storage + TypeDescriptor function pointers**

Generated CHOICE types use a fixed-size opaque storage buffer sized to `sizeof` of the
largest alternative:

```cpp
alignas(max_align_t) char storage_[MaxAltSize];
int index_{-1};  // which alternative is active
```

This is a manual union — not `std::variant`, not a pointer, not a heap allocation. Every
mandatory member of a SEQUENCE lives inline inside the SEQUENCE object, and every
alternative of a CHOICE lives inline inside the CHOICE storage. The entire object graph
for a deeply nested SEQUENCE is allocated in one block.

The TypeDescriptor carries a table of function pointers (`get_const_fn`, `get_mut_fn`,
`construct_fn`, `destruct_fn`) per alternative. These are **type-level** function
pointers, not **instance-level** vptrs. There is one table entry per type, shared across
all instances of that type — the same information a vtable carries, but stored in static
data alongside the descriptor rather than behind a pointer in each object.

This is the ugliest part of the design, and it deserves an honest apology. Manual storage
management, placement new in the alternative slots, and explicit destructor calls are
not idiomatic C++. They are a deliberate trade: one design-time complexity for zero
runtime overhead on every instance, every access, every encode loop.

The result: a SEQUENCE with 20 members and no optional fields allocates exactly once.
No virtual dispatch per member. No per-instance overhead beyond the fields themselves.

### External Descriptor Tables

The descriptor tables (`asn_MBR_T`, `asn_SPC_T`, `asn_DEF_T`) are static data in the
generated `.cpp` files. They reference runtime type descriptors by pointer
(`&asn1::asn_DEF_Integer`, `&asn1::asn_DEF_OctetString`). This means the generated
`.cpp` files must be compiled together with the runtime.

It also means the tables are correct only for the runtime version they were generated
against. Regenerating after a runtime `TypeDescriptor` change is required. In practice
this is managed by the `make regen` target in the ETSI example Makefile.

### The `Expected<T, E>` Return Type

gambas-asn1 uses a hand-rolled `Expected<T, E>` type (similar to `std::expected` from
C++23) throughout the codec return paths. This avoids exceptions — which are
incompatible with the no-allocation goal in hot paths — but requires callers to check
every return value explicitly.

The pattern is verbose:

```cpp
auto tag_r = read_tag();
if (!tag_r) return make_unexpected<TLV, DecodeError>(tag_r.error());
Tag tag = *tag_r;
```

C++23's `std::expected` with monadic `.and_then()` / `.transform()` would be cleaner.
The current `Expected<>` was written before C++23 was widely available and is
functionally correct. Replacing it with `std::expected` is a future cleanup.

### PER Extension Points

UPER extension handling is complete:

- SEQUENCE preamble bitmap and extension flag (X.691 §18.1).
- Extension members: present-bitmap (normally-small number of extensions, then n bits),
  each present member wrapped as an open-type (length-prefixed octet string, X.691 §12).
- CHOICE root alternatives encoded by canonical-tag-order index in ⌈log₂(n)⌉ bits.
  Extension alternatives, and extension items of an ENUMERATED, use the normally small
  non-negative whole number (X.691 2021 §23.8, §14.3, §11.6): 6 bits up to 63, above that
  one bit, the octet count as a length determinant and the octets, as asn1c writes it.
- Unknown extension members from newer senders are skipped by consuming the open-type
  length prefix. `PerDecodeStream::skipped_extensions()` reports the skip count.
- A known extension member, extension addition group or CHOICE extension alternative is
  decoded from its open type, which holds one complete encoding (X.691 §11.2): after the
  value only the padding of its last octet may follow, or the open type is the single
  `00` octet of an empty encoding. An octet or more left over fails the decode in the
  C++, Rust and Java runtimes, as asn1c's `uper_open_type_get` does; Java's relaxed
  decoding (`DecodeOptions.withRelaxed(true)`) accepts it:

  ```
  PER: trailing data in an open type
  ```

**Canonical ordering**: The generator (`Generator.cpp`) emits CHOICE alternative tables
in canonical tag order (tag class ascending, then tag number ascending, separately for
root and extension alternatives). The runtime uses the array index directly as the
canonical index — no runtime sorting.

---

## 14. Status and Conformance

### Compiler

The compiler reads and processes all ASN.1 modules in both ETSI TS 102 232 and
3GPP TS 25.331 without error. It passes all 145 asn1c parser pass-tests and all
3 reject-tests. 34 of 35 semantic-error tests are correctly handled.

Parser conformance is tracked by `tests/run_parser_tests.py`, which runs the asn1cpp
compiler on ~200 asn1c test files and checks pass/fail outcomes. Known failures are
listed in `tests/parser_known_failures.txt`; both the ctest harness and the convenience
wrapper `asn1cpp-validation-tools/validate_parser.py` read from that file.

### Backends

Three backends generate code from the same compiler decisions: C++
(`--target=cpp`, the reference), Rust (`--target=rust`, runtime crate
`asn1cpp-wire` in `rust-runtime/wire/`) and Java (`--target=java`, runtime
`io.github.schramp.gambasasn1:gambasasn1-wire` in `java-runtime/`, on Maven
Central). Each emits descriptor tables only; in each runtime one
table-driven walker per codec does the encoding. Every runtime implements
BER, XER, JER and unaligned PER, constraint validation, contained values and
the 256-level decode depth limit, so the codec sections below hold for all
three.

Two tools keep the backends in step, and CI runs both on every pull request:

- `validation-tools/table_diff/table_diff.py` dumps each runtime's tables
  as canonical JSON and diffs the Rust and Java tables against the C++ ones.
- `validation-tools/xval_sweep/xval_sweep.py` runs 72 schema/PDU targets
  (`targets.txt`) through every encode and decode path of the three runtimes
  and compares the output, also against asn1c, with an Erlang/OTP leg for
  information. Its `--fuzz` pass feeds corrupted input to every
  decoder and fails only on a crash.

Gaps between the backends:

- Rust: a few member shapes (an OPTIONAL member whose type has no tag to
  detect its presence, some SEQUENCE OF / SET OF element combinations)
  generate, but every record using them fails to encode or decode with
  `member '<name>' not supported: <reason>`.
- Java: a DEFAULT member of a kind that has no default setter stops
  generation.
- INTEGER storage beyond 64 bits: none of the three (see [Known
  Limitations](#15-known-limitations)).

### BER Codec

BER encode and decode are complete for all types present in ETSI LI PS-PDU:

- SEQUENCE, SET, SEQUENCE OF, SET OF
- CHOICE (tagged and untagged alternatives, extension skip)
- IMPLICIT and EXPLICIT tagging (all tag classes)
- ALL primitive types (INTEGER, OCTET STRING, BIT STRING, OID, RELATIVE-OID,
  BOOLEAN, NULL, REAL, ENUMERATED, all string types, UTCTime, GeneralizedTime)
- ANY (stored and replayed as verbatim BER bytes)
- DEFAULT value suppression on encode, fill on decode
- Indefinite-length encoding (decode only; encode always uses definite)
- Constructed-form strings (decode only, C++, Rust and Java runtimes; see below)
- Extension marker skip on decode

**Constructed-form strings.** BER lets a sender split an OCTET STRING, BIT STRING
or character string (UTCTime and GeneralizedTime included) into segments: a
constructed TLV, of definite or indefinite length, whose contents are the
segments' own encodings (X.690 §8.6.4, §8.7.3, §8.23.6). CER does this for every
string longer than 1000 octets (X.690 §9.2), so asn1c's `-ocer` output has it.
The C++, Rust and Java decoders join the segments, in order, into one value, under the type's
own tag and under an IMPLICIT tag, also for an OCTET STRING CONTAINING another
type, whose contained value is then decoded from the joined bytes. Segments may
themselves be constructed. The value is rebuilt in memory, from the record that
is already in memory: the joined contents are never larger than the encoding.
Encode always writes the primitive form. The lazy `BerProjection` reader joins
segments too, in definite-length frames; see its section. The joining covers
the codec entry points, which decode through the type tables: C++ `BerCodec`,
Rust `decode_pdu` and the `ber::object` functions, Java `BerObject`. The
single-type helpers below them read one primitive TLV and reject the
constructed form: C++ `BerTraits<T>::decode` and `asn1::decode<BER, T>` on a
builtin type, and the Rust `read_*_tagged` functions (`read_octet_string_tagged`,
`read_bit_string_tagged`, ...).

Segment errors fail the decode with one of:

```
segment of a constructed string is not an OCTET STRING
segment of a constructed BIT STRING is not a BIT STRING
BIT STRING segment other than the last has unused bits
BIT STRING segment is empty (need at least unused-bits byte)
BIT STRING segment has 3 unused bits in 0 octets
constructed string segments nest deeper than 30 levels
```

The segments of a character string are OCTET STRINGs (X.690 §8.23.6), not the
string type itself; end-of-contents octets inside a definite length are a
wrong segment tag. Segments nest at most 30 levels deep, counting the string
itself: the limit of asn1c (X.690 sets none; CER never nests segments). The
join reads each segment's header once, so its cost is linear in the size of
the value at any nesting.

Only strings take the constructed form. BOOLEAN, INTEGER, ENUMERATED, REAL,
NULL, OBJECT IDENTIFIER and RELATIVE-OID are primitive only (X.690 §8.2.1,
§8.3.1, §8.4, §8.5.1, §8.8.1, §8.19.1, §8.20.1), and SEQUENCE, SET,
SEQUENCE OF and SET OF constructed only (§8.9.1–§8.12.1). A value in the
other form fails the decode. Under an IMPLICIT tag C++ reports, for example:

```
constructed encoding of primitive type INTEGER
```

Rust and Java report the tag they expected (`expected tag ..., got ...`).
Test vectors: `tests/vectors/constructed_strings_test.vectors`
(asn1c's CER and DER, and the X.690 §8.6.4.2 and §8.23.6 examples). Random
records in constructed form: `randgen --corrupt-percent P --corrupt-mode segment`.

Cross-validation: **440/440** records across seeds {1, 7, 42, 99}, 10 records per seed,
all 11 checks passing. Wire-fuzz (8 corruption modes, 180k ETSI + 45k PKIX records):
zero signal kills, zero assertion failures.

The asn1c BER vector suite for schema 62 (32 vectors) passes in full, in the C++ and
Rust runtimes, including the 5 whose ANY contents are malformed (decode must fail).

The asn1c XER→UPER→XER vector suite for schema 119 (25 inputs) passes in full, in the
C++, Rust and Java runtimes: the 11 valid inputs encode to asn1c's UPER byte for byte
(`tests/vectors/per_strings_119.vectors`), and the 14 `-P` inputs, which break an
alphabet or SIZE constraint, fail to encode.

### UPER (PER) Codec

UPER encode and decode are complete for all types present in 3GPP TS 25.331 (RRC):

- SEQUENCE preamble bitmap (root optional members)
- DEFAULT suppression per X.691 §18.5
- Constrained INTEGER encoding (bit-packed)
- CONSTRAINED ENUMERATED encoding (index-packed)
- CHOICE canonical-index dispatch (generator emits alternatives in canonical tag order;
  runtime uses array index directly)
- SEQUENCE OF with SIZE constraints
- Extension bitmap (root extension flag)
- Extension member open-type wrapping (X.691 §12): encode present members, decode with
  skip of unknown alternatives

Cross-validation: **40,000/40,000** records (2,000 × 4 RRC types × 5 paths) against
asn1c UPER.

The asn1c XER→UPER vector suite for schema 126 (21 vectors) passes in full, in the C++
and Rust runtimes. File 04-P, whose extension's open type carries octets after the
value, fails to decode as the suite requires, with `PER: trailing data in an open type`.

### XER Codec

XER encode and decode are complete. Entity escaping (`&amp;`, `&lt;`, `&gt;`,
`&apos;`, `&quot;`, numeric references) is implemented per X.693. BmpString and
UniversalString transcode between UCS-2BE/UCS-4BE and UTF-8.

A SEQUENCE OF / SET OF whose elements are BOOLEAN, ENUMERATED or NULL, also
through a type reference or a tag, uses the XMLValueList form (X.680 §25.5
Table 5): each value is written bare, with no element tag, and a NULL value is
the empty element of its type name. The layout follows asn1c: SEQUENCE OF
values stay on the opening tag's line, while SET OF values and NULL values each
start a new line:

```xml
<ec><green/><green/>    </ec>
<bt>
        <false/>
        <true/>    </bt>
<na>
        <ANull/>    </na>
```

Other elements are each enclosed in a tag. When the SEQUENCE OF / SET OF names
its element (`rows SEQUENCE OF row SEQUENCE OF INTEGER`, `SEQUENCE OF item
SEQUENCE { … }`), that identifier is the tag (`<row>`, `<item>`, X.680 §25.10);
otherwise it is the element's type reference or the built-in type's XML name
(`<SEQUENCE>`, `<SEQUENCE_OF>`, `<INTEGER>`, §25.11).

A CHOICE value encoded as the document root is wrapped in its type name
(X.693 §8.3.1). The closing tag follows the alternative's line directly, as in
asn1c's output:

```xml
<Pick>
    <num>5</num>
</Pick>
```

A SEQUENCE OF / SET OF CHOICE writes each element as the chosen alternative's
element, with an empty line between elements, as asn1c does:

```xml
<items>
        <num>3</num>

        <flag><true/></flag>
</items>
```

The C++ decoder defaults to strict BASIC-XER (X.693 §8). Pass `XerDecodeMode::Lenient`
to `XerDecodeStream` to additionally accept non-standard asn1c extensions: BOOLEAN
text content (`true`/`false`) and hex BIT STRING (`AABBCC…` pairs). See §6 for
details.

### JER Codec

JER encode and decode (X.697) are complete in all three runtimes, which write
identical text: xval_sweep's BER→JER and JER→BER legs compare them on every
target. Details: [JSON Encoding Rules](#json-encoding-rules-jer).

### Constraint Validation

Constraint validation runs at encode and decode time in Debug builds. Supported:

- Integer range constraints (inclusive bounds, root + extension)
- Size constraints (OCTET STRING, BIT STRING, SEQUENCE OF, all string types; strings
  count characters, not bytes)
- FROM alphabet constraints (IA5String, PrintableString, VisibleString,
  NumericString, and custom alphabets); without a FROM, those four kinds are
  checked against their own character set
- Path tracking (`ValidationReport`) for locating violations in nested structures

---

## 15. Known Limitations

| Area | Limitation |
|------|-----------|
| **WITH COMPONENTS / PATTERN** | WITH COMPONENTS and PATTERN constraints are not enforced by the validator. Neither is PER-visible, so PER encoding is unaffected. Not present in ETSI LI or 3GPP RRC schemas. |
| **BigInteger / ArbitraryInteger** | Unconstrained INTEGER values that exceed int64_t / uint64_t range have stub types with deleted constructors. Codec cannot encode or decode these. Not used by supported schemas. A constrained INTEGER must fit int64 (−2^63..2^63−1) or, when its lower bound is non-negative, uint64 (0..2^64−1). Anything else — a bound below −2^63 (e.g. `INTEGER (-2^64..2^64-1)`) or a range mixing negative values with values above 2^63−1 (e.g. `INTEGER (-1..2^64-1)`) — is deliberately not implemented; supporting it would mean promoting such a member to a big-integer type with its own PER path ([Issue #754](https://github.com/Schramp/gambas-asn1/issues/754)). Full 64-bit ranges such as `(0..2^64-1)` and `(-2^63..2^63-1)` are encoded as 64-bit constrained whole numbers in PER. The Rust `BigInteger` storage type has no PER or validate implementation at all; no generated code uses it. |
| **FROM alphabet: one-byte characters only** | The generated `FROM` alphabet table has 256 entries indexed by code point, so it covers only U+0000..U+00FF, and code generation only reads one-character literals (`"A"`) and one-character ranges (`"A".."Z"`). A character above U+00FF in a UTF8String, BMPString or UniversalString value never satisfies a `FROM`, so `validate()` (Java: constraint checks) and PER encode reject it in the C++, Rust and Java runtimes; the PER encoder has always behaved this way. Code generation also drops some `FROM` entries without a warning: a non-ASCII literal such as `"Ä"` (more than one byte of UTF-8) is left out of the alphabet, so values containing it are rejected; a multi-character string such as `FROM ("ABC")`, or Quadruple / Tuple endpoints (X.680 §41.8) such as `FROM ({0,0,3,145}..{0,0,3,169})`, leave the type with no `FROM` constraint at all, so every character is accepted and PER does not use the alphabet: write `FROM ("A" | "B" | "C")` or a range instead, as asn1c reads the multi-character form and its PER encoding then differs ([Issue #1132](https://github.com/Schramp/gambas-asn1/issues/1132)). |
| **PER: at most 200 zero-width list items** | A PER SEQUENCE OF/SET OF whose length counts more than 200 items fails to decode with `more than 200 items encoded in zero bits` as soon as one of its elements takes no input: a NULL (X.691 §18), or an INTEGER or ENUMERATED with a single value (§11.1.3). Such elements cost no octets, so without the limit a few octets of length determinant (64K items per fragment, §11.9.3.8) would make the decoder allocate millions of elements. The encoding is valid ASN.1, so a real list of 201 NULLs is refused too. Lists of elements that take input, and any number of short lists, are not limited. asn1c applies the same limit (`constr_SET_OF_uper.c`), more broadly: it also refuses more than 200 SEQUENCE, CHOICE or SET OF elements, whose decoders report no input used. The limit is a build-time constant: C++ `asn1::kMaxZeroWidthItems` (`codec/DecodeDepth.hpp`), set with `-DASN1CPP_MAX_ZERO_WIDTH_ITEMS=N` when building the runtime; Rust `asn1cpp_wire::nesting::MAX_ZERO_WIDTH_ITEMS`; Java `Nesting.MAX_ZERO_WIDTH_ITEMS` (package `io`). In Rust and Java, edit the constant and rebuild the runtime. |
| **Aligned PER (APER)** | Only the UNALIGNED variant of PER (UPER) is implemented, in the C++, Rust and Java runtimes; the ALIGNED variant (X.691: octet alignment of constrained whole numbers above 255, of length determinants and of string contents, padding to an octet) is not. A contained value with `encoding: aper` (or `ENCODED BY` aligned PER) keeps its raw bytes and reports `aligned PER contents are not supported` (C++, Rust) or `PER_ALIGNED contents are not supported` (Java) ([Issue #758](https://github.com/Schramp/gambas-asn1/issues/758)). |
| **32-bit platforms not supported** | asn1cpp requires a 64-bit host. Both the compiler and the generated runtime use 64-bit `long`/`uint64_t` types. Building or running on a 32-bit CPU is untested and unsupported. |
| **-flong-size cross-compilation** | asn1cpp compiled for a 64-bit host generates code assuming 64-bit `long`. Cross-compilation to 32-bit targets may produce wrong native INTEGER storage types ([Issue #15](https://github.com/Schramp/gambas-asn1/issues/15)). |
| **Indefinite-length encode** | Decoder accepts indefinite-length BER. Encoder always uses definite-length encoding. |
| **RandomFiller coverage** | ENUMERATED fill, UInteger, Real, Null, OID, UTCTime, and GeneralizedTime fill paths have zero test coverage. |
| **Constructed strings: single-type helpers** | Segments of a constructed string (X.690 §8.6.4, §8.7.3, §8.23.6) are joined by the codec entry points only: C++ `BerCodec`, Rust `decode_pdu` and the `ber::object` functions, Java `BerObject`. C++ `BerTraits<T>::decode`, `asn1::decode<BER, T>` on a builtin type and the Rust `read_*_tagged` functions read one primitive TLV and reject the constructed form. See Constructed-form strings. |
| **Constructed strings: Java positions** | A string sent in constructed form has no contents or value span in `Positions` (-1): its octets are spread over the segment TLVs. It keeps its encoding span (`bitOffset`, `sizeBits`). The inner value of a contained field in constructed form gets no positions. See Source positions. |
| **BerProjection: EXPLICIT leaves, segmented strings** | The projection models IMPLICIT tagging only: an EXPLICIT-tagged leaf may be reported not found by `apply()` / `load()`, and `commit()` returns `false` for it. A string leaf sent in segments is joined on `apply()` / `load()`, into a buffer (the one allocation on that path), but `commit()` returns `false` for it. A frame with indefinite lengths ends the walk. See BerProjection vs full decode/encode. |
| **Information object classes (X.681–X.683)** | CLASS definitions, `WITH SYNTAX`, information object sets and table constraints (`({Set}{@id})`) are parsed but not resolved: nothing selects the type of an open-type field from its identifier, so an open type (`CLASS.&Type`) is at best the raw encoding of its value. Under PER that works: the field is its length plus the raw octets. Under BER a class-field open type is not usable yet: with AUTOMATIC or IMPLICIT TAGS the C++ runtime applies the member's tag implicitly, where X.680 §31.2.7 c) makes it EXPLICIT, so the encoding differs from asn1c's and other decoders', and an untagged one consumes the rest of the enclosing value; the Rust runtime refuses the member (`untagged ANY has no tag to detect presence`). `ANY` and `ANY DEFINED BY` (the PKIX 1988 modules) are not affected. XER and JER have no form for an open type. Schemas built on IOC dispatch tables (the 3GPP `PROTOCOL-IES` pattern of S1AP/NGAP, the PKIX 2009 modules of RFC 5912) decode only down to the raw open-type octets, under PER. ETSI LI and 3GPP RRC do not use IOC ([Issue #65](https://github.com/Schramp/gambas-asn1/issues/65)). |
| **Open range endpoints (`lo<..<hi`)** | X.680 §47.4.3 open endpoints are honoured for REAL only. In an INTEGER or SIZE constraint the `<` is ignored and the endpoint counts as closed: `INTEGER (0<..<10)` is treated as `INTEGER (0..10)`, in validation and in the PER range (lower bound and bit width). asn1c rejects the syntax. Write the closed range (`1..9`) instead. |
| **PER INTEGER edge cases (C++, Rust)** | Two rare shapes differ from X.691, in the C++ and Rust runtimes only (Java follows the standard; asn1c has no PER for 64-bit ranges). An unsigned value of 2^63 or more that lies outside an extensible root is written as a negative two's-complement number (X.691 §11.8.3 needs nine octets); it round-trips between these runtimes but is not the standard encoding. And decode of a constrained whole number does not check the offset against the range: for `INTEGER (0..4)` the 3-bit field `111` decodes as 7, a value outside the constraint, which `validate()` then reports. |
| **DER/CER time values not canonical** | UTCTime and GeneralizedTime are stored and encoded as the text given. X.690 §11.7 and §11.8 require DER and CER to use UTC ending in `Z`, without trailing zeros in the fraction; a value with a local-time offset (`20240115143000.5+0200`) is encoded unchanged, where asn1c's DER writes `20240115123000.5Z`. Decode accepts every form. Normalise the value before encoding when the output must be DER. |
| **XER decode: comments and mixed content** | The XER decoder does not skip XML comments (`<!-- ... -->`, X.693 §4) or processing instructions, and does not accept elements inside string text (`<s>one <nul/> two</s>`, X.693 §9.4): the decode fails or the string is cut at the first `<`. asn1c accepts both. XER written by the three runtimes and by asn1c contains neither, apart from the `inline_raw` contained-value comment, which the decoder does read. |
| **Java diagnostics: offsets in some error reports** | With rich errors or tracing on, three reports carry a wrong position or path, the decoded value is unaffected: offsets inside a SET whose components arrive out of table order are relative to an internal reordered copy; a contained-value failure under PER is reported at byte 0; and under PER a SEQUENCE OF element constraint violation is reported per element (`...[i]`), where BER, XER and JER report it on the list. |

---

## 16. Performance Figures

Benchmarks run on an AMD system under WSL2, Release build (`-O3`), using
randomly generated `EncryptedPayload` records (BER, seed=42, `etsitools/asn1cpp/perf/perf_ber`
and `etsitools/asn1c/perf/perf_ber_c`).

### asn1cpp vs asn1c (10,000 records, 15.57 MB)

| Operation | asn1cpp | asn1c | Ratio |
|-----------|---------|-------|-------|
| BER decode | 72.5 MB/s | 46.4 MB/s | 1.6× faster |
| BER decode (object reuse) | 78.8 MB/s | — | — |
| BER encode | 148.6 MB/s | 5.0 MB/s | ~30× faster |
| XER encode | 326.8 MB/s | — | — |
| XER decode | 200.8 MB/s | — | — |
| JER encode | 182.2 MB/s | 165.9 MB/s | 1.1× faster |
| JER decode | 86.7 MB/s | 56.3 MB/s | 1.5× faster |

asn1c BER encode is slow because it generates a temporary buffer per nested construct
and uses repeated `realloc`. gambas-asn1's reserve-and-patch approach avoids this.

### BerProjection vs full decode/encode (perf_projection, 706,270 PS-PDU frames, 208 MB)

`BerProjection` reads and rewrites specific fields directly in the BER wire bytes,
without decoding the surrounding SEQUENCE/CHOICE tree into objects. A projection
is set up once (a set of paths, e.g. `"pSHeader/lawfulInterceptionIdentifier"`,
compiled into a trie of tag offsets against a `TypeDescriptor`), then applied
per-record: `apply()` walks the trie against one frame's bytes and hands back
`Asn1Optional<T>` views bound to each path; `commit()` re-encodes a modified
field and patches it back into the frame in place (same-size replacement, no
buffer growth for BER's TLV length fields). A string field sent in constructed
form (segments, X.690 §8.7.3) is joined by `apply()` and `load()`, but
`commit()` returns `false` for it and leaves the frame unchanged: the frame
holds segment TLVs, not the value octets. Other constructed fields (an
IMPLICIT-tagged SEQUENCE such as `pSHeader/microSecondTimeStamp`) commit
normally. Projection models IMPLICIT tagging only: an EXPLICIT-tagged field is
not supported, so `apply()` and `load()` may report it not found and `commit()`
returns `false` for it. The walk only follows definite lengths: a frame or member with an indefinite length
(as CER writes every constructed value) ends it, and the fields inside are not
found. `apply()` returns `false` when the root TLV cannot be read or a field's
TLV repeats in the frame (each SEQUENCE/SET component occurs once, X.680 §25,
§27; the full decoder rejects such a frame). A repeated field keeps its first
occurrence and the fields after it are still found. The walk stops once every
registered field is found, so a repeat after the last of them is not noticed.
This is the same mechanism behind
`etsi-pcap`'s and `pseudonimiser`'s ability to touch a handful of fields across
millions of records without paying for a full object graph each time.

`perf_projection` benchmarks this against full decode+modify+encode on real
PS-PDU capture data, projecting two fields per PS-PDU header:

- `pSHeader/lawfulInterceptionIdentifier` — the LIID, rewritten (first byte
  XOR'd, same byte length) as a stand-in for anonymisation/relabelling
- `pSHeader/microSecondTimeStamp/seconds` — the timestamp, rewritten (+20s) as
  a stand-in for clock adjustment/normalisation

Both are single-field, same-size, in-place rewrites — the case `BerProjection`
is built for. Fields not on a projected path are left untouched in the wire
bytes; the rest of the PS-PDU tree (payload, CHOICE alternatives, nested
SEQUENCE OFs) is never decoded at all.

| Path                               | Throughput   | Records/s |
|------------------------------------|--------------|-----------|
| Full decode + encode               | 222.1 MB/s   | 753,719   |
| BerProjection (lazy field access)  | 1,048.2 MB/s | 3,556,692 |


4.7× speedup for selective field reads/rewrites that avoid materialising the
full object tree. The gain scales with how much of the record is *not* on a
projected path — a projection touching most fields of a small record sees
less benefit than this two-field-in-a-large-PS-PDU case.

### Real-World Throughput (perf_pspdu, operator-captured ETSI LI data)

Processing real operator-captured ETSI LI files (4,761 records, 1.57 MB per pass):

| Operation | Throughput |
|-----------|-----------|
| BER decode | 150 MB/s |
| Object copy (deep copy) | 505 MB/s |
| BER encode | 66 MB/s |

Deep copy throughput reflects the `TypeDescriptor`-driven deep copy path, which uses
`memcpy` for fixed-size members and `std::string` copy for variable-length fields.

### Notes on Measurement

WSL2 introduces 15–30% run-to-run timing variance. The `asn1cpp` vs `asn1c` and
`perf_projection` figures above are single runs (`make perf-run`, runtime rebuilt with
`-DCMAKE_BUILD_TYPE=Release`); the real-world `perf_pspdu` figures are medians over 8
rounds from an earlier session. Small optimisations (< 10% expected gain) are not
reliably distinguishable from noise in this environment. The figures should be treated
as order-of-magnitude characterisations, not precise benchmarks.

For rigorous measurement, rebuild the runtime with `-DCMAKE_BUILD_TYPE=Release` and
run on native Linux.

---

## 17. Contributing

Contributions are welcome. The project follows these conventions:

### Code Style

- C++20. No exceptions in runtime hot paths. `Expected<T, E>` for fallible operations.
- No `void *` in codec interfaces. Use `Asn1Object *` or a typed base class.
- No generated codec logic. Tables only in generated files.
- No comments that say what the code does. Comments explain *why* when the reason
  is non-obvious.
- Doxygen blocks in `compiler/` and `runtime/` are checked: the `doxygen` target
  (`cmake -DBUILD_DOCS=ON`, built by CI) fails on any warning, such as a
  documented function with an undocumented parameter, an `@param` naming a
  parameter that does not exist, or a `#include` / `A::b` in the text that
  doxygen takes for a link (write `` `#include` `` or `\#include`).

### Adding a Target Language

A new codegen backend plus runtime follows [`doc/backend-guide.md`](backend-guide.md):
the Backend contract, the shared descriptor-table model every backend renders,
the runtime shape, language-mapping decisions, naming rules, the construct order,
and the validation ladder (including the cross-language table dump format).

The Java runtime (`java-runtime/`) is a Gradle build with the
wrapper committed and a Java 21 toolchain:

```bash
./java-runtime/gradlew -p java-runtime test
```

`cmake` finds a JDK 21 or newer and turns on `WITH_JAVA_RUNTIME_TEST`, so the
same run is the ctest `java_runtime_test`. The first run downloads Gradle and
the test dependencies.

The Java backend (`--target=java`) keeps ASN.1 names as the other backends
do (hyphen to underscore, no recasing). A name that is a Java keyword,
literal (`true`, `false`, `null`) or contextual keyword (`record`, `var`,
`yield`, ...) gets a trailing underscore: `class` becomes `class_`. So does a
name equal to the first segment of a package that generated code names in
full: `io` and `java` always, and in the per-module layout the root of
`--package` (with `--package=gen.etsi`, a member `gen` becomes `gen_`). A
field or type of that name would otherwise hide the package (JLS §6.4.2).

A builtin type assignment (`Flag ::= BOOLEAN`) becomes a class holding the
runtime's builtin wrapper in its `value` field; `BerObject.encode`/`decode`
encode any generated value with its type's own tagging:

```java
Flag f = new Flag();
f.value.set(true);
byte[] der = BerObject.encode(f);   // 01 01 FF
BerObject.decode(f, der);
```

An INTEGER type assignment holds an `Asn1Integer` (signed 64-bit `long`)
and gets one `long` constant per named number (`Named.minus_one`). An
ENUMERATED type assignment is a class whose nested enum `Value` lists the
items in declaration order; `get()`/`set(Value)` read and change the item,
and decoding a value that is not one of the items is an error:

```java
Color c = new Color();
c.set(Color.Value.blue);
byte[] der = BerObject.encode(c);   // 0A 01 05
```

OCTET STRING and BIT STRING type assignments hold an `Asn1OctetString`
(`byte[]`) or an `Asn1BitString` (packed `byte[]` plus the unused-bit
count of the last octet), with their SIZE constraint in `CONSTRAINTS`.
Like the C++ and Rust runtimes, BER decode accepts only the primitive form
of these strings (gambas-asn1#929).

Each restricted character string kind has its own wrapper (`Asn1Utf8String`,
`Asn1Ia5String`, `Asn1BmpString`, ...; base class `Asn1CharString`). The
value is stored as its contents octets, so octets a peer sends survive a
decode and re-encode unchanged, as in the C++ runtime; `get()`/`set(String)`
convert through the kind's encoding (UTF-8, UTF-16BE for BMPString,
UTF-32BE for UniversalString, one octet per character otherwise).

OBJECT IDENTIFIER and RELATIVE-OID hold an `Asn1ObjectIdentifier` or an
`Asn1RelativeOid` (base class `Asn1Arcs`): the arcs as a `long[]`, each in
0..2³²−1 like the C++ and Rust runtimes and asn1c (`set` rejects values
outside that range, and BER decode rejects a wider subidentifier).

UTCTime and GeneralizedTime (`Asn1UtcTime`, `Asn1GeneralizedTime`) are
character string wrappers holding the time text as sent, as in the C++ and
Rust runtimes; the text is not parsed or checked against the time format.

REAL (`Asn1Real`) has the same three storage classes as the C++ and Rust
runtimes: `DOUBLE` (an IEEE 754 double), `BINARY` (a base-2 value a double
cannot hold exactly) and `DECIMAL` (base 10, from the BER decimal form).
`value()` is the nearest double; `exact()` gives the mantissa and exponent
of the other two. Equality follows the abstract value, so a base-2 and a
base-10 value are never equal (X.680 §21.5 NOTE 1) and
`numericallyEqual()` compares the doubles. BER decode accepts every form of
X.690 §8.5; encode writes a `DOUBLE` in the binary form with the fewest
octets and the other two in their DER form (X.690 §11.3).

An INTEGER whose range needs unsigned 64-bit storage (`INTEGER (0..MAX)`, or
an upper bound above 2⁶³−1) holds an `Asn1UInteger`: a `long` read as
unsigned (`Long.toUnsignedString`, `Long.compareUnsigned`), encoded with a
leading 00 octet when its top bit is set. A negative value is a decode error.

ANY (`Asn1Any`) holds the complete encoding of whatever value was on the
wire and replays it unchanged; an EXPLICIT tag wraps it, as for any other
type.

A CHOICE type is a class holding the selected alternative's index and
value. Each alternative has a getter named after it (its value, or `null`
when another alternative is selected) and a setter of the same name that
selects it:

```java
Plain p = new Plain();
p.num(new Asn1Integer(5));        // selects num
BerObject.encode(p);               // 02 01 05
p.flag();                          // null
```

`select(i)` selects alternative `i` (in the table's canonical order) with
a default value. An extensible CHOICE keeps an alternative it does not
know as raw bytes (`unknownExtension()`, `activeIndex()` -1) and writes it
back unchanged. A tagged CHOICE type is always EXPLICIT (X.680 §31.2.7).

A SEQUENCE becomes a class with one field per member. An OPTIONAL member's
getter returns null when it is absent, and setting it to null makes it absent;
a mandatory member always holds a value. A member with a DEFAULT value (X.680
§25.6) starts out holding it, and setting it to null puts the default back; a
package-private class `<Type>_<member>_DEFAULT` beside the type's class makes
it. Decode fills a DEFAULT member that is absent with its default, and encode
leaves out a member equal to it (X.690 §11.5). Generated equality compares
member by member. On decode, an OPTIONAL member is present when the next tag is the one
its row starts with: for an untagged CHOICE member, one of the CHOICE's
alternative tags. A SET is the same class shape with its members in canonical
tag order (X.680 §8.6): decode accepts its components in any order (X.690
§8.11.2), and encode writes them in that order. Extension additions, including
the members of an extension addition group, are OPTIONAL members encoded like
root ones, since BER ignores the extension marker (X.690 §8.1.1.4). Decoding
an extensible SEQUENCE or SET skips the TLVs left after its last known member:
the extension additions of a later version of the type (X.680 §7.1). They
are not kept, so re-encoding leaves them out. In a type without an extension
marker, such TLVs are an error. A SET component given twice is an error in
either case (X.690 §8.11.1). A recursive type (X.680 §3.6.55) needs nothing
special: a member is a reference, and a recursion ends at an OPTIONAL member,
a CHOICE or a SEQUENCE OF. Decoding counts each SEQUENCE/SET, CHOICE and
SEQUENCE OF/SET OF level and fails past 256 levels (`Nesting.MAX_DECODE_DEPTH`
in the runtime package `io`), the limit the C++ and Rust runtimes use. PER
decoding refuses a list of more than 200 items once an element is encoded
in zero bits (`Nesting.MAX_ZERO_WIDTH_ITEMS`; see Known Limitations). The
compiler rejects a SEQUENCE or SET with a DEFAULT value other than a BOOLEAN,
INTEGER (up to 64 bits), character string, ENUMERATED or REAL one with
`emit_sequence: ... not implemented for this backend`.

A contained value (an OCTET STRING with `CONTAINING`, X.682 §11, or a
`--container-config` field) is a `Containing<T>` (runtime package `spec`),
the same model as the C++ `asn1::Containing<T>`. `bytes()` are the raw octets,
which stay authoritative: a value decoded and not changed re-encodes byte for
byte. Decode fills `value()` and `status()` (`DECODED`, `SKIPPED` when a
`when` condition does not hold or contained decoding is off, `FAILED` with the
reason in `error()`; `on_error: fail` makes it a decode error instead). `set(v)`
or a change through `edit()` makes encode write the inner value's encoding.
The contained members are decoded after the others, so a `when` condition sees
the sibling member it names. Contained settings for one call go in the decoder
settings,
`BerObject.decode(v, der, DecodeOptions.DEFAULT.withContained(new ContainedOptions(registry, off)))`
(the same for PER, XER and JER); a
`ContainedDecoders` registry adds custom decoders by name beside the built-in
`plain`, `zero_padding`, `pkcs7` and `none`. An OPTIONAL contained member is
made with its row: `new Containing<>(Inner::new, Outer.SPEC.members().get(i).contained())`.

A member, alternative or collection element with an inline constraint
(`INTEGER (0..255)`, `IA5String (SIZE (1..8))`) gets its own constraint table:
a package-private class `<Type>_<member>` beside the type's class, holding
`CONSTRAINTS`, which its row's `constraints()` returns. INTEGER value ranges
and SIZE constraints are carried; a REAL range and a FROM alphabet are not
yet. A collection member's SIZE is its collection type's `CONSTRAINTS`.

A SEQUENCE OF is a `SeqOf<T>` and a SET OF a `SetOf<T>` (runtime package
`spec`). `items()` is the element list, which can be changed in place, and
`add(v)` appends an element. A named SEQUENCE OF / SET OF type is a class that
extends one of these. An inline collection member or alternative
(`parties [9] SET SIZE(1..10) OF Party` in `Rec`) has a class generated for
it too, named after its type and member (`RecParties extends SetOf<Party>`),
and the field has that class as its type, so `Extract.all(v, RecParties.class)`
finds it; to set the member, pass a `new RecParties()`. A nested inline
collection's elements have generated classes of their own as well
(`HolderNested extends SeqOf<HolderNestedAnon>`). Decoding replaces the elements a
collection held. A SET OF keeps the order its elements were added or decoded
in; BER encode writes them in DER order (X.690 §11.6), as asn1c does.

So far the Java backend emits BOOLEAN, NULL, INTEGER (64-bit storage),
ENUMERATED, OCTET STRING, BIT STRING, character string, OBJECT IDENTIFIER,
RELATIVE-OID, UTCTime, GeneralizedTime, REAL, ANY, CHOICE, SEQUENCE and
SEQUENCE OF / SET OF type assignments, INTEGER in both signed and unsigned
64-bit storage, and contained values under BER. The Java
legs of the codec tests (`tests/java/`, ctest `java_legs`) check the
generated code against asn1c's DER in `tests/vectors/`.

A type assignment that only references another type (`A ::= B`) becomes
`public class A extends B {}`: Java has no type alias, so the subclass keeps
the ASN.1 name and shares B's tables, as the C++ alias does. Generated
classes are therefore not `final`.

The full ETSI LI PS-PDU module set generates and compiles in Java (`-Xlint:all
-Werror`); `java_legs` compiles it under `--package=gen.etsi`, one package per
module (`gen.etsi.LI_PS_PDU.PS_PDU`), and the cpp/java table diff covers it
(under `--flat-package`, so its class names line up with the C++ ones).

**Java examples.** Two examples build with plain `javac` (no Gradle) against
the `java-runtime` sources and the compiler in the tree:

- `examples/contact-book/java/`: the contact-book tutorial of sections 7 and 8.
  `Main.java` builds a `Contact`, BER-encodes it, decodes it back and prints
  it as XER, the same steps and output as `examples/contact-book/main.cpp`.
- `examples/sample.source.ETSI-LI-PS-PDU/java-nested-decoder/`: the ETSI LI
  nested PS-PDU decoder. It reads the file one record at a time through
  `BerFrames` and skips a record that does not decode, as the C++
  `nested-decoder` does. It generates the PS-PDU modules with
  `container_fields.json`, so one `BerFrames.decode` of a `PS_PDU` also
  decodes `EncryptionContainer.encryptedPayload` as an `EncryptedPayload`
  (`Containing<EncryptedPayload>`: `status()`, `error()`, `value()`,
  `bytes()`). `--xer-form hex|inline|inline_raw` sets the XER form of the
  contained value through `ContainedOptions`, as in the C++ `nested-decoder`.

```sh
make -C examples/contact-book/java run
make -C examples/sample.source.ETSI-LI-PS-PDU/java-nested-decoder run IN=file.etsi FORM=inline
```

`make test` in each directory diffs the output against the committed
expected output of the C++ example (`nested-decoder/pdu-00000001.expected`
and `.inline.expected` for the nested decoder); ctest runs both as
`java_example_contact_book` and `java_example_nested_decoder` when a JDK is
found.

**Source positions.** `BerObject.decodeWithPositions` and
`PerObject.decodeWithPositions` decode like `decode` and also return where
each decoded node starts in the input, as a `Decoded(bytesConsumed,
positions)`:

```java
Decoded d = BerObject.decodeWithPositions(pdu, bytes, null);   // null: default DecodeOptions
long at = d.positions().byteOffset(pdu.payload());             // -1 when not decoded
```

A node is any value object of the decoded tree (a SEQUENCE, CHOICE, SEQUENCE
OF element or primitive), looked up by identity. Offsets are in bits from the
start of the input (`bitOffset`; `byteOffset` divides by 8): for BER the first
tag octet of the node's TLV (the outer tag of an EXPLICIT member), for
unaligned PER the node's first bit. SET components keep their wire positions
after the reorder into table order, and an extension addition or CHOICE
extension decoded from its open type keeps its place in the outer input. A
contained value (`Containing`) is placed at the field's contents octets,
and the inner value's own nodes from there on, when the bytes its decoder
decodes are a prefix of those octets (`plain`, `zero_padding`, `pkcs7`). A
decoder that changes the bytes first, say decrypts them, and passes the result
to `ContainedDecoders.decodeValueFrom` gets no positions for the inner value:
those bytes are not in the input. A builtin alias class
(`LIID ::= OCTET STRING`) and the builtin in its `value` field are the same
node: `p.bitOffset(liid)` and `p.bitOffset(liid.value)` agree.

Each node also has an end: `endBitOffset` is the bit just after its encoding
(`endByteOffset` rounds up), and `sizeBits` is the length of its whole
encoding, header included, and for an indefinite length the end-of-contents
octets too. A BER primitive value and a contained field also have a contents
span, their contents octets alone (X.690 §8.1.1; inside an EXPLICIT tag the
inner TLV's): `contentsBitOffset`, `contentsEndBitOffset`, `contentsSizeBits`.
Under PER only a contained field has one, its octets after the length
determinant. This gives the byte range of, say, a captured packet:

```java
Positions p = d.positions().withBase(8L * recordStart);
long from = p.contentsBitOffset(packet) / 8;    // packet: an OCTET STRING node
long to = p.contentsEndBitOffset(packet) / 8;   // exclusive
```

The inner value of a contained field ends where its own encoding ends, so
padding stripped by the contained-value decoder lies between its end and the
field's contents end.

The value span (`valueBitOffset`, `valueEndBitOffset`, `valueSizeBits`) is
where the decoded value itself lies, without any encoding rule to apply:

| Node | Value span |
|---|---|
| BER primitive, ENUMERATED, contained field | its contents octets |
| BER BIT STRING | its contents without the unused-bits octet and the unused bits (`valueSizeBits` = `bitCount()`) |
| BER SEQUENCE, SET, SEQUENCE OF, SET OF | its contents octets, without end-of-contents octets |
| CHOICE | its chosen alternative's value span |
| PER OCTET STRING, BIT STRING, contained field | the octets or bits after the length determinant, unless the length is 16K or more (fragmented, X.691 §11.9.3.8) |

Every other node reports -1. A BER string sent in constructed form (segments,
X.690 §8.7.3, as CER writes strings above 1000 octets) is joined from octets
spread over its segment TLVs, so it has no contents or value span: it keeps
its encoding span (`bitOffset`, `sizeBits`) and reports -1 for the others. The
inner value of a contained field in constructed form then has no positions
either, as its bytes are not one range of the input.
`decodeWithPositions(v, BerReader)` reads one record from a reader and leaves
it after that record; its offsets are from the record's own first octet, and
`positions().withBase(bits)` shifts them to a file offset. A plain `decode`
records nothing and costs one null check per node.

Two worked examples. `CcOffsets.java` in
`examples/sample.source.ETSI-LI-PS-PDU/java-nested-decoder/` (`make offsets
IN=<file.etsi>`) reads the file one record at a time (`BerFrames`) and
prints the file byte range of every CC IP packet
(`IPCCContents.iPPackets`, ETSI TS 102 232-3), also inside an
`EncryptedPayload`, from `BerFrames.decodeWithPositions`, whose positions
are already file offsets. It checks the record's bytes there are the
decoded packet.
The committed sample's field values are random, so its one packet prints as
`not IPv4`; `CcOffsetsTest` checks ranges of real IPv4 packets.
Under unaligned PER the offsets are exact bits: in an RRC
`DownlinkDirectTransfer` (3GPP TS 25.331) the NAS message's octets start and
end off a byte boundary, and its value span gives them:

```java
Positions p = PerObject.decodeWithPositions(msg, uper, null).positions();
NAS_Message nas = msg.r3().downlinkDirectTransfer_r3().nas_Message();
long from = p.valueBitOffset(nas);      // 17: after a 12-bit length determinant
long to = p.valueEndBitOffset(nas);     // 33: also p.endBitOffset(msg)
```

The ctest legs `java_example_nested_decoder` and `java_legs`
(`CcOffsetsTest`, `RrcNasBitsTest`) run both.

**Decoder settings.** A `DecodeOptions` record holds the settings of a
decoder. You make it once and pass it to any number of decodes:
`BerObject.decode(v, data, opts)`, `BerObject.decodeWithPositions(v, data, opts)`,
`new BerReader(data).withOptions(opts)` for records read back to back, the
same `PerObject` calls, and `XerObject.decode(v, data, opts)` and
`JerObject.decode(v, data, opts)`. Nested and contained decodes take the
settings of the decode around them.

```java
DecodeOptions opts = DecodeOptions.DEFAULT
        .withConstraintChecks(true)     // reject values outside their constraints
        .withRichErrors(true)           // path and input octets in DecodeException
        .withRelaxed(true)              // tolerate off-standard input with a clear meaning
        .withTrace(System.err::println) // one line per member decoded
        .withContained(containedOptions);
```

- **Constraint checks** (off by default): a decoded value that breaks its
  type's constraints is a `DecodeException` ("constraint violated: INTEGER
  300 outside 0..255"). The constraints checked are INTEGER and REAL value
  ranges, SIZE of strings, BIT STRINGs and SEQUENCE OFs, and a string's
  permitted alphabet (without a `FROM`, the kind's own character set for
  NumericString, PrintableString, IA5String and VisibleString). The rules are the C++ runtime's `validate()`: a
  constraint with an extension marker admits every value, and a string's SIZE
  and permitted alphabet count characters, not contents octets (a 4-character
  `UTF8String` "ÄÖÜß" fits `SIZE(1..4)`; see Constraint Validation). With checks off, the default, a decode takes
  any value the encoding can carry, which is what you want for hostile or
  sloppy input. PER's own range and SIZE limits on the encoding apply either way.
- **Rich errors** (off by default): a `DecodeException` also names the path
  of the value that failed and shows up to 8 input octets from where decoding
  stopped. `e.path()` gives the path, for example `Limits.byte` or
  `PS_PDU.payload.iRIPayloadSequence[2].timeStamp`, and `e.reason()` gives the
  bare reason. A PER error's offset is in the outer input, also inside an
  open type. Under XER and JER the path names the root type only, except for
  a constraint violation, which carries its full path.
- **Relaxed** (off by default) accepts input that a strict decoder rejects
  but whose meaning is clear:
  - BER: TLVs after the last member of a SEQUENCE without an extension
    marker are skipped, as for an extensible one.
  - BER: octets after the value inside an EXPLICIT or CHOICE tag are
    ignored.
  - BER: a BOOLEAN with more than one contents octet is TRUE when any of
    them is non-zero.
  - BER: a NULL with contents is accepted.
  - BER: a BIT STRING with unused bits but no octets is empty, also as a
    segment of a constructed one.
  - PER and JER: data after the value is ignored.
  - XER: asn1c's text forms are accepted, the same as `decodeLenient`.
- **Trace** (null by default) receives one line per member, alternative
  and element as it is decoded, with its offset, path segment and type, for
  example `BER byte 4 .num INTEGER` or `PER bit 16 .flag BOOLEAN` (BER and
  PER).
- **Constraint checks** under XER and JER run over the decoded value once
  the document is read, and the error offset is the end of the document.

**Printing values.** `ValuePrinter.print(v)` (package `print`) renders any
generated value as text in the layout of ASN.1 value notation. It is for
people to read, and is never parsed back. Every generated SEQUENCE, SET,
CHOICE, ENUMERATED and named SEQUENCE OF class returns this text from
`toString()`, so a failed `assertEquals` shows both values:

```
{
  color blue,
  pick s : "z",
  -- opick absent
  points {
    /* [0] */ {
      x 1,
      y 2
    }
  },
  data '0A0B'H,
  payload CONTAINING {
    id 5
  }
}
```

- SEQUENCE and SET members are listed by name, one per line. An absent
  OPTIONAL member is a `-- name absent` line.
- A CHOICE is shown as `alternative : value`.
- SEQUENCE OF elements are numbered in `/* [i] */` comments.
- An ENUMERATED value is shown as its identifier, and an OBJECT IDENTIFIER
  as `{ arcs }`.
- REAL is shown as XER writes it.
- Strings and times are shown in quotes, with quote characters doubled and
  control characters shown as `.`.
- OCTET STRING and ANY are shown as `'..'H`. When all octets are printable,
  a comment shows them as text.
- A BIT STRING is shown as `'..'B` up to 64 bits, and as hex beyond that.
- A contained value that was decoded is shown as `CONTAINING value`.
  Otherwise its octets are shown, with its status and the reason.

`new ValuePrinter(maxOctets, maxChars).format(v)` changes the limits after
which octet and character strings are cut off; the defaults are 32 and 128.
A cut-off value ends in a comment that gives its full size.

**Reading time values.** `Asn1UtcTime` and `Asn1GeneralizedTime` keep the
time text exactly as it was received. Their `parse()` method reads that text
into a `TimeParse`, which is one of two results:

- `TimeParse.Time` holds the fields (year to second, `nanos`,
  `millisecond()`), the precision and the number of fraction digits. Its
  zone is `LOCAL` (no indicator), `UTC` (`Z`) or `OFFSET` (`±hh[mm]`, with
  `offsetMinutes`). It also has `localDateTime()`, and for UTC and offset
  times `offsetDateTime()` and `instant()`.
- `TimeParse.Malformed` gives the reason and the character index. A
  malformed text is never read as zero.

```java
switch (t.parse()) {
    case TimeParse.Time time -> time.instant().ifPresent(this::use);
    case TimeParse.Malformed bad -> log(bad.reason() + " at " + bad.index());
}
```

UTCTime (X.680 §47) is `YYMMDDhhmm[ss]`, then `Z` or `±hhmm`. Its two-digit
year is read in the window 1950..2049, as X.509 does. X.680 itself gives no
century, so the result has `twoDigitYear()` set.

GeneralizedTime (X.680 §46) is `YYYYMMDDhh[mm[ss]]`, then an optional
fraction of the last component after `.` or `,`, then nothing, `Z` or
`±hh[mm]`. A fraction of an hour or a minute is spread over the lower
fields, so `2024011514,25` reads as 14:15:00. Hour 24 and a time difference
beyond 18 hours are malformed. Second 60 (a leap second) is accepted for
GeneralizedTime only.

**Finding values by type.** `Extract.all(root, T.class)` (package `query`)
returns every value of type `T` below a decoded `root`, and `root` itself when
it is one, in depth-first order. Pass the `Decoded` of a positions decode as
well, and you get `Hit(value, bitOffset)` pairs:

```java
List<Timestamp> ts = Extract.all(pdu, Timestamp.class);
List<Extraction.Hit<EncryptedPayload>> eps = Extract.all(pdu, decoded, EncryptedPayload.class);
```

Several targets are found in one pass by a compiled plan:

```java
ExtractPlan plan = ExtractPlan.of(PS_PDU::new, List.of(Timestamp.class, IRIContents.class));
Extraction x = plan.run(pdu, decoded.positions());   // positions may be null
x.values(Timestamp.class);  x.get(IRIContents.class);
```

A plan is built from the tables, not from data. It is compiled once per root
type and target set, and cached, so `ExtractPlan.of` returns the same plan
again. Members that cannot hold a target are left out of it, and
`plan.toString()` prints what remains. A plan runs over a value of its root
type or of any named type below it.

A value matches when it is an instance of the target class, so an alias type
(`A ::= B`, generated as `class A extends B`) also matches `B`. Builtin
targets such as `Asn1Integer` match every value of that builtin. A builtin
alias class (`LIID ::= OCTET STRING`, a class with a `value` field) matches
as itself, the hit being the `LIID` object, and its `value` matches the
builtin target.

Every occurrence is a hit: each SEQUENCE OF element, each present OPTIONAL or
extension member, and the selected CHOICE alternative. Absent members are not
hits and not errors. The search does not look into unknown extensions, ANY,
or a `Containing` field whose contents were not decoded. A decoded contained
value is searched.

**As a Maven dependency.** The runtime is the artifact
`io.github.schramp.gambasasn1:gambasasn1-wire`, with sources and javadoc jars:

```xml
<dependency>
  <groupId>io.github.schramp.gambasasn1</groupId>
  <artifactId>gambasasn1-wire</artifactId>
  <version>X.Y.Z</version>
</dependency>
```

The generated sources compile against it with nothing else on the class
path. `examples/contact-book/maven/` shows the setup. Its `pom.xml` runs the
compiler in the `generate-sources` phase (exec-maven-plugin, with
`-require-version=${gambasasn1.version}`, so the build stops when compiler
and runtime versions differ) and adds the output as a source root
(build-helper-maven-plugin). The `asn1cpp.executable` property names the
compiler; the default is `asn1cpp` on the `PATH`. Before that, in the
`initialize` phase, the pom runs `asn1cpp --version` (maven-antrun-plugin).
When the compiler is missing, too old to know `--version`, or another
version, the build stops and prints the version required, the git ref to
build it from (`main` for a `-SNAPSHOT` runtime, the release tag
`vX.Y.Z` otherwise), the project URL, and the clone, build and
install commands. With `-Dasn1cpp.skip=true` the pom skips the check and the
compiler and compiles the Java already in `asn1cpp.generated`: a project that
checks its generated code in needs only the runtime to build, and the
runtime version marker (above) still rejects a runtime of another version.
`make test` publishes
`java-runtime` into a private local repository, runs `mvn compile` and
checks the output, then repeats that from a copy of the generated code with
`-Dasn1cpp.skip=true` and no compiler. ctest runs it as
`java_example_maven` when `mvn` is found. For a published version, run
`make test GAMBASASN1_VERSION=X.Y.Z SKIP_PUBLISH=1`, which resolves the
runtime from Maven Central.

`./java-runtime/gradlew -p java-runtime publishToMavenLocal` installs a
snapshot (`X.Y.Z-SNAPSHOT`, `VERSION` plus `-SNAPSHOT`, or `-Pversion=...`)
into `~/.m2`. A released runtime is on Maven Central as
`io.github.schramp.gambasasn1:gambasasn1-wire:X.Y.Z`, the compiler of that
version in the release tarball (README, "Using a release").

**Releasing.** One version covers the compiler and every runtime. Start the
`release` workflow (`.github/workflows/release.yml`) on `main`, by hand, with
the version `X.Y.Z` (digits and dots only; anything else, a `-SNAPSHOT`
suffix included, stops it). It:

1. sets `VERSION` and its copies to `X.Y.Z` (`tools/set-version.sh`), then
   builds and runs ctest as CI does;
2. tags `vX.Y.Z` and pushes the tag to `main`; when `main` held another
   version than `X.Y.Z` (step 5 of the last release normally set it to
   `X.Y.Z` already), it first commits the change as `release: X.Y.Z`;
3. creates the GitHub Release `vX.Y.Z` with
   `asn1cpp-X.Y.Z-linux-x86_64.tar.gz` (the `cmake --install` tree: compiler,
   C++ runtime, Rust runtime crate), `asn1cpp-X.Y.Z-linux-x86_64-static.tar.gz`
   (the same tree with a fully static compiler, `-DASN1CPP_STATIC_COMPILER=ON`)
   and the source tarball `gambas-asn1-X.Y.Z.tar.gz`. Before that it checks
   that the static compiler needs no shared library, and runs it on Ubuntu
   20.04, Debian 11, Rocky Linux 8 and Alpine 3.20 (containers), where it must
   generate the same files as the dynamic one;
4. publishes the Java runtime through the `java-release` workflow: the
   runtime tests, a signed bundle, uploaded to the Central Portal as a
   user-managed deployment, which you publish from the Portal's Deployments
   page;
5. sets the next patch version `X.Y.(Z+1)` on `main` and pushes that as
   `version: X.Y.(Z+1) development`.

With `dry_run` it does step 1 and builds the step-3 files, on any branch, and
pushes and publishes nothing. If step 4 fails, start `java-release` by hand
with the same version; it publishes from the tag `vX.Y.Z`.

The workflow pushes to `main` with its own `GITHUB_TOKEN`, which works while
`main` has no branch protection; with protection, GitHub Actions needs a
bypass for it. The Java runtime workflow needs the repository secrets `CENTRAL_TOKEN_USERNAME` and
`CENTRAL_TOKEN_PASSWORD` (a Central Portal user token for the
`io.github.schramp` namespace), and `SIGNING_KEY` and `SIGNING_PASSWORD` (an
ASCII-armoured PGP key whose public half is on a key server).

`validation-tools/xval_sweep/xval_sweep.py --java` adds a Java leg to the
cross-validation sweep: for every target, the C++ randgen records are
BER-decoded and re-encoded by the Java runtime and must come back byte for
byte (`orig vs java.BER(orig)`). The XER rows mirror the Rust ones: Java's
BASIC-XER of those records must equal C++'s (`cpp.B2X vs java.B2X`) and,
when the asn1c leg runs, asn1c's (`asn1c.B2X vs java.B2X`); Java's XER must
decode back to the original BER in Java and in C++, and C++'s XER in Java
(`orig vs java.X2B(java.XER)`, `orig vs cpp.X2B(java.XER)`,
`orig vs java.X2B(cpp.XER)`). The JER rows have the same shape: Java's
compact JER equals C++'s byte for byte (`cpp.B2J vs java.B2J`) and asn1c's
as parsed JSON (`asn1c.B2J vs java.B2J`), and `orig vs java.J2B(java.JER)`,
`orig vs java.J2B(cpp.JER)` and `orig vs cpp.J2B(java.JER)` round-trip.
The PER rows run where the PER leg runs, with ber-to-per's framing (each
record's complete encoding after a 4-octet big-endian length): Java's
unaligned PER equals C++'s (`cpp.PER vs java.PER`) and, where asn1c
round-trips its own encoding, asn1c's (`asn1c.PER vs java.PER`), and
`orig vs java.P2B(java.PER)`, `orig vs java.P2B(cpp.PER)` and
`orig vs cpp.P2B(java.PER)` round-trip.
All of them gate. It needs a JDK 21 `javac`/`java` on `PATH`
(no Gradle). A target with a construct the Java backend does not emit yet
is skipped with the compiler's message; the summary counts the targets the
leg ran on and skipped. CI runs the sweep with `--java`.

With `--fuzz --java`, the Java BER decoder gets the same corrupted BER files
as the C++ and Rust tools, plus `--mutations` byte-mutated BER records, in
one JVM run per target (heap capped at 256 MB), and its PER decoder the
same `--mutations` mutated PER records as the C++ and Rust tools, one
encoding per file, in a second run. A `DecodeException` or
`EncodeException` is the expected outcome; any other throwable (an index or
null-pointer error, `OutOfMemoryError`, `StackOverflowError`) is a crash and
fails the target. CI runs a bounded smoke pass (`--fuzz-seeds 3 --mutations
20`) after each pull-request shard.

XER (`XerObject` in runtime package `xer`) writes any generated value as a
BASIC-XER document in the C++ runtime's layout, which is asn1c's, and reads it
back:

```java
byte[] xer = XerObject.encode(f);   // <Flag><true/></Flag>\n
XerObject.decode(f, xer);
```

The text is handled as octets: a character string's octets are written as
they are, with only `<`, `&` and `>` escaped, and BMPString and
UniversalString as UTF-8. OCTET STRING, ANY and the TeletexString,
VideotexString, GraphicString and GeneralString kinds are unspaced hex, BIT
STRING is `0`/`1` digits 64 to a line, and a REAL is a C `%.15f` with the
trailing zeros dropped (a base-10 REAL as its exact digits).
A SEQUENCE or SET member, CHOICE alternative or SEQUENCE OF element is an
element of its own, one level (four spaces) deeper; a SEQUENCE OF BOOLEAN,
ENUMERATED or NULL lists bare values (X.680 §25.5). An OPTIONAL or DEFAULT
member is present on decode when the next element names it, and otherwise
gets its DEFAULT. An OCTET STRING under an X.693 §21 BASE64 or UTF8
instruction (inline, on a named type, or in an ENCODING-CONTROL block) is
written as Base64 or as UTF-8 text with the C0 controls as empty elements
(`<dc3/>`), wherever it is used: SEQUENCE member, CHOICE alternative,
SEQUENCE OF element or the document itself. A contained value is written as
the hex of its bytes, or, when its row's `xer` form is `inline`, as the inner
value's own element in place of the hex (X.680 §22.4); `inline_raw` adds the
bytes in a `<!-- raw: … -->` comment. Decode accepts all three. An inline
value without the comment gets its bytes by encoding it with the field's
decoder, and the contained members are then decoded as after a BER decode. The
form can be set for one call: `XerObject.encode(v, new ContainedOptions(null,
false, ContainedText.INLINE_RAW, null))` writes every contained field that
way, in place of each row's `xer` form, and `XerObject.decode(v, xer,
DecodeOptions.DEFAULT.withContained(opts))` takes the same settings. `XerObject.decodeLenient` also accepts asn1c's text BOOLEAN
(`true`) and a hex BIT STRING. The vectors in `tests/vectors/` carry asn1c's own XER,
JER and unaligned PER output for each DER value after the DER column. The Java
XER legs compare the XER byte for byte, the Java JER legs the JER as JSON values
(asn1c indents its JER); the PER column is hex, or `-` where asn1c cannot encode
the type in PER (SET, 64-bit constrained ranges).

JER (`JerObject` in runtime package `jer`) writes builtin and ENUMERATED values
as one compact JSON value in the C++ and Rust runtimes' text, and reads them
back, and walks SEQUENCE/SET, CHOICE and SEQUENCE OF/SET OF values through
the same tables as BER and XER. A value outside a PDU
takes its type's constraints as an argument, which pick the BIT STRING and REAL
forms:

```java
byte[] jer = JerObject.encode(bits, Bits.CONSTRAINTS);   // {"value":"B380","length":9}
JerObject.decode(bits, jer, Bits.CONSTRAINTS);
```

Strings are their octets with `"`, `\` and the C0 controls escaped (RFC 8259
§7), BMPString and UniversalString included; the decoder takes every JSON
escape. OCTET STRING, ANY and the hex string kinds are uppercase hex strings,
OBJECT IDENTIFIER and RELATIVE-OID dotted strings, ENUMERATED its identifier.
A BIT STRING of a fixed, non-extensible SIZE is a bare hex string, any other
`{"value":…,"length":…}`. A REAL is the shortest number that converts back to
the same double (plain for decimal exponents -4 to 14, `d.dddE<exp>` beyond),
`"NaN"`, `"INF"`, `"-INF"` or `"-0"`; a base-10 REAL is its exact digits, bare
under a base-10-only constraint and in `{"base10Value":…}` otherwise
(X.697 §23).

A SEQUENCE or SET is an object of its present members, named by identifier
(X.697 §27.3); members of an extension addition group sit flat in it. The
decoder takes members in any order, skips a key it has no member for, and
fills a missing OPTIONAL or DEFAULT member as absent or its DEFAULT. A CHOICE
is a one-member object named by its alternative (§31.3), a SEQUENCE OF or
SET OF an array (§28, §30). asn1c differs in two layouts: it nests
extension-group members in an `extN` object and leaves out some absent
DEFAULT members. The generated Java tables carry REAL constraints (range,
open bounds, base-10-only) like the C++ and Rust tables.

A contained field (X.682 §11) is in its row's `jer` form, in the C++ runtime's
layout: its bytes as a hex string, `{"containing":<inner value>}` (X.697
§25.4), or that object with `"raw":"<hex>"` after it. `JerObject.encode(v,
opts)` takes a `ContainedOptions`, and `JerObject.decode(v, jer,
DecodeOptions.DEFAULT.withContained(opts))` takes it inside the decoder
settings; its `jer` form replaces every row's. The decoder takes every form; `raw`, when
given, is kept as the field's bytes, otherwise the inner value is encoded to
get them.

Unaligned PER (`PerObject` in runtime package `per`, X.691 UNALIGNED) is being
ported construct by construct. It writes BOOLEAN as one bit and NULL as no
bits; a complete encoding is padded to whole octets, an empty one is a single
zero octet (X.691 §11.1.3.1), and the decoder accepts only that padding after
the value. Tags take no part (X.691 §10.6.3). A type whose PER field is not
written yet fails the call with an `EncodeException` or `DecodeException`. A
PER `DecodeException` gives the octet as its position and the bit offset in
its message (`… (bit 13)`).
`PerLength` holds the length determinants (X.691 §11.9: constrained SIZE
counts, general lengths with 16K fragmentation, normally small lengths) and
the length-prefixed whole numbers (semi-constrained, unconstrained, normally
small), which the type fields build on.
INTEGER takes its table's constraints (X.691 §13): a constrained whole number
in the table's `rangeBits` (64-bit ranges included), semi-constrained,
unconstrained, and the extension bit with the unconstrained form outside an
extensible root. A value outside a non-extensible range fails the encode,
and a field beyond the range fails the decode. With unsigned storage, a
value from 2^63 up outside the root takes nine octets (§11.8.3).
ENUMERATED is its item's index in the value-sorted table (X.691 §14): the root
index in the table's `rootBits`, and with an extension marker a bit first and
an extension item's index as a normally small number. A value that is no item
fails the encode, and a root index past the root items the decode; an
extension index past the known items is kept as an unknown item, which no
encoder writes (see "Items of a newer schema version").
OCTET STRING and BIT STRING are a length determinant under their SIZE, with
the extension bit of an extensible SIZE, then the octets or bits (X.691 §16,
§17). A NamedBitList BIT STRING drops its trailing 0 bits down to the SIZE's
lower bound (§16.2, §16.3). A count outside a non-extensible SIZE fails the
encode and the decode.
Restricted character strings follow X.691 §30 and the C++ and Rust table:
NumericString in 4 bits (space 0, digits 1 to 10), PrintableString, IA5String,
VisibleString, UTCTime and GeneralizedTime in 7 bits, BMPString in 16 and
UniversalString in 32, each other kind as its octets; a PER-visible FROM
alphabet writes each character's index, and an extensible SIZE or FROM adds
the extension bit. For a type assignment that only renames UTCTime,
GeneralizedTime or NumericString, asn1c drops the builtin's PER constraints
and writes 8-bit time characters or unmapped digits; as a SEQUENCE member it
writes the X.691 encoding, which the Java PER leg checks those types against.
asn1c, like the C++ and Rust runtimes, applies SIZE to UTF8String and the
other kinds that X.691 §30.6 leaves unconstrained (#1043).
OBJECT IDENTIFIER, RELATIVE-OID and REAL are their BER (for REAL, DER)
contents octets after a general length (X.691 §24, §25, §15), and ANY its
captured encoding as an open-type field (§11.2).
SEQUENCE and SET follow X.691 §19 and §21: the extension bit of an extensible
type, one presence bit per root OPTIONAL or DEFAULT member (a DEFAULT member
equal to its default is left out, §19.5), the root members, then, when an
extension addition is present, a normally small count of the additions, one
presence bit each and each present addition as an open-type field (§19.7 to
§19.9). An extension addition group is one addition holding its members as a
SEQUENCE. The decoder skips additions it has no member for, so an earlier
version reads a later version's encoding, and fills absent DEFAULT members.
A mandatory member left unset fails the encode.
A CHOICE is the extension bit of an extensible type, then a root
alternative's index in the table's `rangeBits` and its value, or an extension
alternative's index as a normally small number and its value as an open-type
field (X.691 §23); the table lists the alternatives in the canonical order of
their tags (§23.3). An extension alternative the table does not know is kept
as an unknown extension (`UnknownExtension.per`: its extension index and
open-type contents, X.680 §52.1), for inspection only: PER does not write it
back. Encoding it throws `EncodeException`, e.g.
`CHOICE MsgV1: extension alternative of a newer schema version, read from PER, has no PER encoding`
(a member holding it is left out where it is OPTIONAL, DEFAULT or an
extension addition).
A SEQUENCE OF or SET OF is its count under the SIZE, with the extension bit
of an extensible SIZE, then its elements, each under the element's
constraints: an inline element constraint or the referenced type's own
(X.691 §20). A SET OF is written with its components sorted as X.691 §22.1
orders them, as asn1c and the C++ and Rust runtimes do; the decoder takes
them in any order.
A contained field (X.682 §11) is an OCTET STRING under its SIZE (X.691 §17)
holding the inner value's complete encoding. Without ENCODED BY the contents
follow the outer rules (X.682 §11.4): contents read from BER are written as
PER when the outer value is written as PER, and back; a `--container-config`
field keeps its configured rules. The inner value is decoded after the
enclosing value, through the same decoder registry as BER, and
`PerObject.encode(v, opts)` takes a `ContainedOptions`, and
`PerObject.decode(v, data, DecodeOptions.DEFAULT.withContained(opts))` takes it
inside the decoder settings. asn1c, which has no contents constraints, writes a
field's bytes as they are.

```java
byte[] uper = PerObject.encode(flag);   // 80 for TRUE
PerObject.decode(flag, uper);
```

### Commits

- One logical change per commit.
- Commit message subject: `area: short description` (e.g. `codegen: fix CHOICE tag emission`).
- No `Co-Authored-By` lines.

### Tests

Before submitting:

```bash
cmake --build build --parallel $(nproc)
ctest --test-dir build/tests --output-on-failure
python3 asn1cpp-validation-tools/compare_random.py --count 10 --seed 1 7 42 99
```

440/440 xval and 41/41 ctest must pass.

### Release Testing

Before tagging a release or merging to `main`, run the smoke matrix in addition to the
standard suite. The smoke matrix compiles 17 ASN.1 built-in types under four flag
combinations (`-fprefix=`, `-pdu=`, and both combined) and verifies the generated C++
compiles without error — 68 checks total.

Enable and run:

```bash
cmake -S . -B build -DWITH_SMOKE_MATRIX=ON
cmake --build build
ctest --test-dir build/tests --output-on-failure
```

The `smoke_matrix` test runs its 68 combinations in parallel, one per CPU (about 1.5
minutes on 8 cores). It is disabled by default
(`-DWITH_SMOKE_MATRIX=OFF`) so routine development cycles stay fast. CI enables it
on every run, pull requests included.

### Open Work

Open issues are tracked at https://github.com/Schramp/gambas-asn1/issues.
See `CLAUDE.md` in the repository root for detailed technical context on each item.

---

## 18. References

**Standards**

- ITU-T X.680 (2021): *Abstract Syntax Notation One (ASN.1): Specification of basic notation*
- ITU-T X.690 (2021): *ASN.1 encoding rules: Specification of Basic Encoding Rules (BER),
  Canonical Encoding Rules (CER) and Distinguished Encoding Rules (DER)*
- ITU-T X.691 (2021): *ASN.1 encoding rules: Specification of Packed Encoding Rules (PER)*
- ITU-T X.693 (2021): *ASN.1 encoding rules: XML Encoding Rules (XER)*
- ETSI TS 102 232-1 V3.32.1 (2024-07): *Lawful Interception (LI); Handover Interface and
  Service-Specific Details (SSD) for IP delivery; Part 1: Framework and instruction*
- 3GPP TS 25.331 V17.x: *Radio Resource Control (RRC); Protocol specification*
- RFC 5280: *Internet X.509 Public Key Infrastructure Certificate and
  Certificate Revocation List (CRL) Profile*

**Tools and Libraries**

- asn1c (Lev Walkin): https://github.com/vlm/asn1c
- asn1c fork (Mouse): https://github.com/mouse07410/asn1c
- RE/flex: https://github.com/Genivia/RE-flex
- GNU Bison: https://www.gnu.org/software/bison/
- gperftools (Google Performance Tools): https://github.com/gperftools/gperftools

**This Project**

- gambas-asn1: https://github.com/Schramp/gambas-asn1
