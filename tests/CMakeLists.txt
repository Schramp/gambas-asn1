enable_testing()

# ---- BerProjection trie tests -----------------------------------------------
add_executable(test_ber_projection_trie ber/test_ber_projection_trie.cpp)
target_link_libraries(test_ber_projection_trie PRIVATE asn1cpp_runtime)
add_test(NAME ber_projection_trie COMMAND test_ber_projection_trie)

# ---- BerProjectionResult tests (#173) ----------------------------------------
add_executable(test_ber_projection_result ber/test_ber_projection_result.cpp)
target_link_libraries(test_ber_projection_result PRIVATE asn1cpp_runtime)
add_test(NAME ber_projection_result COMMAND test_ber_projection_result)

# ---- BerInspect tests (#174) ------------------------------------------------
add_executable(test_ber_inspect ber/test_ber_inspect.cpp)
target_link_libraries(test_ber_inspect PRIVATE asn1cpp_runtime)
add_test(NAME ber_inspect COMMAND test_ber_inspect)

# ---- BerProjectionResult stress test (#175) ---------------------------------
add_executable(test_ber_projection_stress ber/test_ber_projection_stress.cpp)
target_link_libraries(test_ber_projection_stress PRIVATE asn1cpp_runtime)
add_test(NAME ber_projection_stress COMMAND test_ber_projection_stress)

# ---- BerProjection end-to-end test with real PS_PDU (#175) -----------------
set(ETSI_E2E_FRAME "${CMAKE_SOURCE_DIR}/../pdu-00000001.etsi")
if(EXISTS "${ETSI_E2E_FRAME}")
    set(ETSI_GEN_DIR "${CMAKE_SOURCE_DIR}/examples/sample.source.ETSI-LI-PS-PDU/gen")
    set(ETSI_LIB     "${CMAKE_SOURCE_DIR}/examples/sample.source.ETSI-LI-PS-PDU/lib/libasn1cpp_etsi.a")
    if(EXISTS "${ETSI_LIB}")
        add_executable(test_ber_projection_e2e ber/test_ber_projection_e2e.cpp)
        target_include_directories(test_ber_projection_e2e PRIVATE ${ETSI_GEN_DIR})
        target_link_libraries(test_ber_projection_e2e PRIVATE asn1cpp_runtime ${ETSI_LIB})
        add_test(NAME ber_projection_e2e
            COMMAND test_ber_projection_e2e "${ETSI_E2E_FRAME}")
    endif()
endif()

# ---- BerCursor / BerLayer / BerMutableCursor tests -------------------------
add_executable(test_ber_cursor ber/test_ber_cursor.cpp)
target_link_libraries(test_ber_cursor PRIVATE asn1cpp_runtime)
add_test(NAME ber_cursor COMMAND test_ber_cursor)

# ---- BER record framing: shared vectors (tests/framing), book.md contract --
add_executable(test_ber_frames ber/test_ber_frames.cpp)
target_link_libraries(test_ber_frames PRIVATE asn1cpp_runtime)
add_test(NAME ber_frames COMMAND test_ber_frames ${CMAKE_CURRENT_SOURCE_DIR}/framing)
add_executable(test_ber_frames_large ber/test_ber_frames_large.cpp)
target_link_libraries(test_ber_frames_large PRIVATE asn1cpp_runtime)
add_test(NAME ber_frames_large COMMAND test_ber_frames_large)

# ---- Asn1Optional<T> layout tests ------------------------------------------
add_executable(test_asn1_optional ber/test_asn1_optional.cpp)
target_link_libraries(test_asn1_optional PRIVATE asn1cpp_runtime)
add_test(NAME asn1_optional COMMAND test_asn1_optional)

# ---- BER primitive unit tests ----------------------------------------------
add_executable(test_ber_primitives ber/test_primitives.cpp)
target_link_libraries(test_ber_primitives PRIVATE asn1cpp_runtime)
add_test(NAME ber_primitives COMMAND test_ber_primitives)

# ---- BER REAL contents decoding (X.690 §8.5); vectors shared with Rust ----
add_executable(test_real_ber ber/test_real_ber.cpp)
target_link_libraries(test_real_ber PRIVATE asn1cpp_runtime)
add_test(NAME real_ber COMMAND test_real_ber)

# ---- Contained values: Containing<T> + built-in decoders (X.682 §11) -------
add_executable(test_contained_runtime ber/test_contained_runtime.cpp)
target_link_libraries(test_contained_runtime PRIVATE asn1cpp_runtime)
add_test(NAME contained_runtime COMMAND test_contained_runtime)

# ---- BER SEQUENCE / CHOICE tests ------------------------------------------
add_executable(test_ber_sequence ber/test_sequence.cpp)
target_link_libraries(test_ber_sequence PRIVATE asn1cpp_runtime)
add_test(NAME ber_sequence COMMAND test_ber_sequence)

# ---- SEQUENCE BER / XER / PER tests (no tagging, no OPTIONAL) -------------
# Generated C++ from simple_seq.asn1 using the asn1cpp compiler.
set(SIMPLE_SEQ_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_simple_seq)
add_custom_command(
    OUTPUT  ${SIMPLE_SEQ_GEN_DIR}/Point.hpp         ${SIMPLE_SEQ_GEN_DIR}/Point.cpp
            ${SIMPLE_SEQ_GEN_DIR}/ColoredPoint.hpp  ${SIMPLE_SEQ_GEN_DIR}/ColoredPoint.cpp
    COMMAND ${CMAKE_COMMAND} -E make_directory ${SIMPLE_SEQ_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/simple_seq.asn1
                                   -o ${SIMPLE_SEQ_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/simple_seq.asn1
    COMMENT "Generating C++ from simple_seq.asn1"
)
add_executable(test_seq_simple
    seq/test_seq_simple.cpp
    ${SIMPLE_SEQ_GEN_DIR}/Point.cpp
    ${SIMPLE_SEQ_GEN_DIR}/ColoredPoint.cpp
)
target_include_directories(test_seq_simple PRIVATE ${SIMPLE_SEQ_GEN_DIR})
target_link_libraries(test_seq_simple PRIVATE asn1cpp_runtime)
add_test(NAME seq_simple COMMAND test_seq_simple)

# ---- TypedVisitor / TypedMutator (object-tree callback walker) --------------
set(TYPED_VISITOR_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_typed_visitor)
add_custom_command(
    OUTPUT  ${TYPED_VISITOR_GEN_DIR}/Coord.hpp     ${TYPED_VISITOR_GEN_DIR}/Coord.cpp
            ${TYPED_VISITOR_GEN_DIR}/Payload.hpp   ${TYPED_VISITOR_GEN_DIR}/Payload.cpp
            ${TYPED_VISITOR_GEN_DIR}/Item.hpp      ${TYPED_VISITOR_GEN_DIR}/Item.cpp
            ${TYPED_VISITOR_GEN_DIR}/ItemList.hpp  ${TYPED_VISITOR_GEN_DIR}/ItemList.cpp
            ${TYPED_VISITOR_GEN_DIR}/Container.hpp ${TYPED_VISITOR_GEN_DIR}/Container.cpp
    COMMAND ${CMAKE_COMMAND} -E make_directory ${TYPED_VISITOR_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/typed_visitor_test.asn1
                                   -o ${TYPED_VISITOR_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/typed_visitor_test.asn1
    COMMENT "Generating C++ from typed_visitor_test.asn1"
)
add_executable(test_typed_visitor
    ber/test_typed_visitor.cpp
    ${TYPED_VISITOR_GEN_DIR}/Coord.cpp
    ${TYPED_VISITOR_GEN_DIR}/Payload.cpp
    ${TYPED_VISITOR_GEN_DIR}/Item.cpp
    ${TYPED_VISITOR_GEN_DIR}/ItemList.cpp
    ${TYPED_VISITOR_GEN_DIR}/Container.cpp
)
target_include_directories(test_typed_visitor PRIVATE ${TYPED_VISITOR_GEN_DIR})
target_link_libraries(test_typed_visitor PRIVATE asn1cpp_runtime)
add_test(NAME typed_visitor COMMAND test_typed_visitor)

# ---- EXPLICIT tagging on non-CHOICE ----------------------------------------
set(EXPLICIT_TAG_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_explicit_tag_test)
add_custom_command(
    OUTPUT  ${EXPLICIT_TAG_GEN_DIR}/WithExplicitInt.hpp ${EXPLICIT_TAG_GEN_DIR}/WithExplicitInt.cpp
            ${EXPLICIT_TAG_GEN_DIR}/WithExplicitSeq.hpp ${EXPLICIT_TAG_GEN_DIR}/WithExplicitSeq.cpp
            ${EXPLICIT_TAG_GEN_DIR}/Mixed.hpp           ${EXPLICIT_TAG_GEN_DIR}/Mixed.cpp
            ${EXPLICIT_TAG_GEN_DIR}/Inner.hpp           ${EXPLICIT_TAG_GEN_DIR}/Inner.cpp
    COMMAND ${CMAKE_COMMAND} -E make_directory ${EXPLICIT_TAG_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/explicit_tag_test.asn1
                                   -o ${EXPLICIT_TAG_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/explicit_tag_test.asn1
    COMMENT "Generating C++ from explicit_tag_test.asn1"
)
add_executable(test_explicit_tag
    seq/test_explicit_tag.cpp
    ${EXPLICIT_TAG_GEN_DIR}/WithExplicitInt.cpp
    ${EXPLICIT_TAG_GEN_DIR}/WithExplicitSeq.cpp
    ${EXPLICIT_TAG_GEN_DIR}/Mixed.cpp
    ${EXPLICIT_TAG_GEN_DIR}/Inner.cpp
)
target_include_directories(test_explicit_tag PRIVATE ${EXPLICIT_TAG_GEN_DIR})
target_link_libraries(test_explicit_tag PRIVATE asn1cpp_runtime)
add_test(NAME explicit_tag COMMAND test_explicit_tag)

# ---- Top-level type's own [N] IMPLICIT tag (gambas-asn1#339) --------------
set(TOPLEVEL_TAG_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_toplevel_tag_test)
add_custom_command(
    OUTPUT  ${TOPLEVEL_TAG_GEN_DIR}/MyInt.hpp    ${TOPLEVEL_TAG_GEN_DIR}/MyInt.cpp
            ${TOPLEVEL_TAG_GEN_DIR}/MyEnum.hpp   ${TOPLEVEL_TAG_GEN_DIR}/MyEnum.cpp
            ${TOPLEVEL_TAG_GEN_DIR}/MySeq.hpp    ${TOPLEVEL_TAG_GEN_DIR}/MySeq.cpp
            ${TOPLEVEL_TAG_GEN_DIR}/MySeqOf.hpp  ${TOPLEVEL_TAG_GEN_DIR}/MySeqOf.cpp
            ${TOPLEVEL_TAG_GEN_DIR}/MyExplicitInt.hpp ${TOPLEVEL_TAG_GEN_DIR}/MyExplicitInt.cpp
            ${TOPLEVEL_TAG_GEN_DIR}/MyExplicitChoice.hpp ${TOPLEVEL_TAG_GEN_DIR}/MyExplicitChoice.cpp
            ${TOPLEVEL_TAG_GEN_DIR}/Wrapper.hpp  ${TOPLEVEL_TAG_GEN_DIR}/Wrapper.cpp
            ${TOPLEVEL_TAG_GEN_DIR}/WrapperTso.hpp ${TOPLEVEL_TAG_GEN_DIR}/WrapperTso.cpp
    COMMAND ${CMAKE_COMMAND} -E make_directory ${TOPLEVEL_TAG_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/toplevel_tag_test.asn1
                                   -o ${TOPLEVEL_TAG_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/toplevel_tag_test.asn1
    COMMENT "Generating C++ from toplevel_tag_test.asn1"
)
add_executable(test_toplevel_tag
    seq/test_toplevel_tag.cpp
    ${TOPLEVEL_TAG_GEN_DIR}/MyInt.cpp
    ${TOPLEVEL_TAG_GEN_DIR}/MyEnum.cpp
    ${TOPLEVEL_TAG_GEN_DIR}/MySeq.cpp
    ${TOPLEVEL_TAG_GEN_DIR}/MySeqOf.cpp
    ${TOPLEVEL_TAG_GEN_DIR}/MyExplicitInt.cpp
    ${TOPLEVEL_TAG_GEN_DIR}/MyExplicitChoice.cpp
    ${TOPLEVEL_TAG_GEN_DIR}/Wrapper.cpp
    ${TOPLEVEL_TAG_GEN_DIR}/WrapperTso.cpp
)
target_include_directories(test_toplevel_tag PRIVATE ${TOPLEVEL_TAG_GEN_DIR})
target_link_libraries(test_toplevel_tag PRIVATE asn1cpp_runtime)
add_test(NAME toplevel_tag COMMAND test_toplevel_tag)

# ---- Type-assignment tag on a builtin type (X.680 §31.2) -------------------
set(TYPEDEF_TAG_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_typedef_tag_test)
add_custom_command(
    OUTPUT  ${TYPEDEF_TAG_GEN_DIR}/TBool.hpp ${TYPEDEF_TAG_GEN_DIR}/TBool.cpp
            ${TYPEDEF_TAG_GEN_DIR}/TOid.hpp ${TYPEDEF_TAG_GEN_DIR}/TOid.cpp
            ${TYPEDEF_TAG_GEN_DIR}/TOct.hpp ${TYPEDEF_TAG_GEN_DIR}/TOct.cpp
            ${TYPEDEF_TAG_GEN_DIR}/TBit.hpp ${TYPEDEF_TAG_GEN_DIR}/TBit.cpp
            ${TYPEDEF_TAG_GEN_DIR}/TReal.hpp ${TYPEDEF_TAG_GEN_DIR}/TReal.cpp
            ${TYPEDEF_TAG_GEN_DIR}/TRel.hpp ${TYPEDEF_TAG_GEN_DIR}/TRel.cpp
            ${TYPEDEF_TAG_GEN_DIR}/TUInt.hpp ${TYPEDEF_TAG_GEN_DIR}/TUInt.cpp
            ${TYPEDEF_TAG_GEN_DIR}/TInt.hpp ${TYPEDEF_TAG_GEN_DIR}/TInt.cpp
            ${TYPEDEF_TAG_GEN_DIR}/TStr.hpp ${TYPEDEF_TAG_GEN_DIR}/TStr.cpp
            ${TYPEDEF_TAG_GEN_DIR}/TNull.hpp ${TYPEDEF_TAG_GEN_DIR}/TNull.cpp
            ${TYPEDEF_TAG_GEN_DIR}/TEnum.hpp ${TYPEDEF_TAG_GEN_DIR}/TEnum.cpp
            ${TYPEDEF_TAG_GEN_DIR}/TSeq.hpp ${TYPEDEF_TAG_GEN_DIR}/TSeq.cpp
            ${TYPEDEF_TAG_GEN_DIR}/TExp.hpp ${TYPEDEF_TAG_GEN_DIR}/TExp.cpp
            ${TYPEDEF_TAG_GEN_DIR}/Pick.hpp ${TYPEDEF_TAG_GEN_DIR}/Pick.cpp
            ${TYPEDEF_TAG_GEN_DIR}/Tagged.hpp ${TYPEDEF_TAG_GEN_DIR}/Tagged.cpp
            ${TYPEDEF_TAG_GEN_DIR}/TaggedLst.hpp ${TYPEDEF_TAG_GEN_DIR}/TaggedLst.cpp
            ${TYPEDEF_TAG_GEN_DIR}/TaggedLq.hpp ${TYPEDEF_TAG_GEN_DIR}/TaggedLq.cpp
            ${TYPEDEF_TAG_GEN_DIR}/TaggedLw.hpp ${TYPEDEF_TAG_GEN_DIR}/TaggedLw.cpp
            ${TYPEDEF_TAG_GEN_DIR}/TaggedLe.hpp ${TYPEDEF_TAG_GEN_DIR}/TaggedLe.cpp
            ${TYPEDEF_TAG_GEN_DIR}/TaggedLb.hpp ${TYPEDEF_TAG_GEN_DIR}/TaggedLb.cpp
            ${TYPEDEF_TAG_GEN_DIR}/TaggedLn.hpp ${TYPEDEF_TAG_GEN_DIR}/TaggedLn.cpp
            ${TYPEDEF_TAG_GEN_DIR}/TaggedLo.hpp ${TYPEDEF_TAG_GEN_DIR}/TaggedLo.cpp
    COMMAND ${CMAKE_COMMAND} -E make_directory ${TYPEDEF_TAG_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/typedef_tag_test.asn1
                                   -o ${TYPEDEF_TAG_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/typedef_tag_test.asn1
    COMMENT "Generating C++ from typedef_tag_test.asn1"
)
add_executable(test_typedef_tag
    seq/test_typedef_tag.cpp
    ${TYPEDEF_TAG_GEN_DIR}/TBool.cpp
    ${TYPEDEF_TAG_GEN_DIR}/TOid.cpp
    ${TYPEDEF_TAG_GEN_DIR}/TOct.cpp
    ${TYPEDEF_TAG_GEN_DIR}/TBit.cpp
    ${TYPEDEF_TAG_GEN_DIR}/TReal.cpp
    ${TYPEDEF_TAG_GEN_DIR}/TRel.cpp
    ${TYPEDEF_TAG_GEN_DIR}/TUInt.cpp
    ${TYPEDEF_TAG_GEN_DIR}/TInt.cpp
    ${TYPEDEF_TAG_GEN_DIR}/TStr.cpp
    ${TYPEDEF_TAG_GEN_DIR}/TNull.cpp
    ${TYPEDEF_TAG_GEN_DIR}/TEnum.cpp
    ${TYPEDEF_TAG_GEN_DIR}/TSeq.cpp
    ${TYPEDEF_TAG_GEN_DIR}/TExp.cpp
    ${TYPEDEF_TAG_GEN_DIR}/Pick.cpp
    ${TYPEDEF_TAG_GEN_DIR}/Tagged.cpp
    ${TYPEDEF_TAG_GEN_DIR}/TaggedLst.cpp
    ${TYPEDEF_TAG_GEN_DIR}/TaggedLq.cpp
    ${TYPEDEF_TAG_GEN_DIR}/TaggedLw.cpp
    ${TYPEDEF_TAG_GEN_DIR}/TaggedLe.cpp
    ${TYPEDEF_TAG_GEN_DIR}/TaggedLb.cpp
    ${TYPEDEF_TAG_GEN_DIR}/TaggedLn.cpp
    ${TYPEDEF_TAG_GEN_DIR}/TaggedLo.cpp
)
target_include_directories(test_typedef_tag PRIVATE ${TYPEDEF_TAG_GEN_DIR})
target_link_libraries(test_typedef_tag PRIVATE asn1cpp_runtime)
add_test(NAME typedef_tag COMMAND test_typedef_tag)

# ---- Lengths of 2^24 bytes and more (X.690 §8.1.3.5) -----------------------
set(LONG_LENGTH_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_long_length_test)
add_custom_command(
    OUTPUT  ${LONG_LENGTH_GEN_DIR}/LongLen.hpp ${LONG_LENGTH_GEN_DIR}/LongLen.cpp
    COMMAND ${CMAKE_COMMAND} -E make_directory ${LONG_LENGTH_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/long_length_test.asn1
            -o ${LONG_LENGTH_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/long_length_test.asn1
    COMMENT "Generating C++ from long_length_test.asn1"
)
add_executable(test_long_length seq/test_long_length.cpp ${LONG_LENGTH_GEN_DIR}/LongLen.cpp)
target_include_directories(test_long_length PRIVATE ${LONG_LENGTH_GEN_DIR})
target_link_libraries(test_long_length PRIVATE asn1cpp_runtime)
add_test(NAME long_length COMMAND test_long_length)

# ---- XER XMLValueList: SEQUENCE OF BOOLEAN/ENUMERATED/NULL (X.680 §25.5) ---
set(XER_VALUE_LIST_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_xer_value_list_test)
set(XER_VALUE_LIST_TYPES Color TEnum ABool TBool ANull TNull VlPick VlRec
    VlRecEc VlRecEt VlRecBb VlRecBa VlRecBt VlRecNb VlRecNa VlRecNt VlRecSt
    VlRecLl VlRecLlAnon VlRecLc VlTopBool VlTopNull)
set(XER_VALUE_LIST_SRCS "")
set(XER_VALUE_LIST_OUT "")
foreach(t ${XER_VALUE_LIST_TYPES})
    list(APPEND XER_VALUE_LIST_SRCS ${XER_VALUE_LIST_GEN_DIR}/${t}.cpp)
    list(APPEND XER_VALUE_LIST_OUT ${XER_VALUE_LIST_GEN_DIR}/${t}.cpp ${XER_VALUE_LIST_GEN_DIR}/${t}.hpp)
endforeach()
add_custom_command(
    OUTPUT  ${XER_VALUE_LIST_OUT}
    COMMAND ${CMAKE_COMMAND} -E make_directory ${XER_VALUE_LIST_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/xer_value_list_test.asn1
            -o ${XER_VALUE_LIST_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/xer_value_list_test.asn1
    COMMENT "Generating C++ from xer_value_list_test.asn1"
)
add_executable(test_xer_value_list seq/test_xer_value_list.cpp ${XER_VALUE_LIST_SRCS})
target_include_directories(test_xer_value_list PRIVATE ${XER_VALUE_LIST_GEN_DIR})
target_link_libraries(test_xer_value_list PRIVATE asn1cpp_runtime)
add_test(NAME xer_value_list COMMAND test_xer_value_list)

# ---- SEQUENCE OF / SET OF inline ENUMERATED (X.680 §20); Rust leg: rust/inline_seqof_enum
set(INLINE_SEQOF_ENUM_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_inline_seqof_enum_test)
set(INLINE_SEQOF_ENUM_TYPES IsRec IsRecEb IsRecEbEnum IsRecEs IsRecEsEnum IsRecEn IsRecEnItem
    IsRecEc IsRecEcX IsTop IsTopEnum
    IsNest IsNestLl IsNestLlAnon IsNestLlAnonEnum IsNestNn IsNestNnRow IsNestNnRowCell IsNestNi IsNestNiItem
    IsNestIn IsNestInK IsNestInKEnum IsTopNest IsTopNestAnon IsTopNestAnonEnum
    IsDeep IsDeepCc IsDeepCcAnon IsDeepCcAnonAnon IsDeepL3 IsDeepL3Anon IsDeepL3AnonAnon
    IsDeepL3AnonAnonEnum IsDeepCh IsDeepChL IsDeepChLAnon IsDeepChLAnonEnum)
set(INLINE_SEQOF_ENUM_SRCS "")
set(INLINE_SEQOF_ENUM_OUT "")
foreach(t ${INLINE_SEQOF_ENUM_TYPES})
    list(APPEND INLINE_SEQOF_ENUM_SRCS ${INLINE_SEQOF_ENUM_GEN_DIR}/${t}.cpp)
    list(APPEND INLINE_SEQOF_ENUM_OUT ${INLINE_SEQOF_ENUM_GEN_DIR}/${t}.cpp ${INLINE_SEQOF_ENUM_GEN_DIR}/${t}.hpp)
endforeach()
add_custom_command(
    OUTPUT  ${INLINE_SEQOF_ENUM_OUT}
    COMMAND ${CMAKE_COMMAND} -E make_directory ${INLINE_SEQOF_ENUM_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/inline_seqof_enum_test.asn1
            ${CMAKE_CURRENT_SOURCE_DIR}/asn1/inline_seqof_deep_test.asn1
            -o ${INLINE_SEQOF_ENUM_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/inline_seqof_enum_test.asn1
            ${CMAKE_CURRENT_SOURCE_DIR}/asn1/inline_seqof_deep_test.asn1
    COMMENT "Generating C++ from inline_seqof_enum_test.asn1, inline_seqof_deep_test.asn1"
)
add_executable(test_inline_seqof_enum seq/test_inline_seqof_enum.cpp ${INLINE_SEQOF_ENUM_SRCS})
target_include_directories(test_inline_seqof_enum PRIVATE ${INLINE_SEQOF_ENUM_GEN_DIR})
target_link_libraries(test_inline_seqof_enum PRIVATE asn1cpp_runtime)
add_test(NAME inline_seqof_enum COMMAND test_inline_seqof_enum)

# ---- XER text layout vs asn1c (X.693 §8); Rust leg: rust/xer_layout ------------
set(XER_LAYOUT_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_xer_layout_test)
set(XER_LAYOUT_TYPES XlRoot XlRootRec XlRootList XlRootColor XlSub XlSeq XlSeqItems XlItem XlItemRec XlItemList)
set(XER_LAYOUT_SRCS "")
set(XER_LAYOUT_OUT "")
foreach(t ${XER_LAYOUT_TYPES})
    list(APPEND XER_LAYOUT_SRCS ${XER_LAYOUT_GEN_DIR}/${t}.cpp)
    list(APPEND XER_LAYOUT_OUT ${XER_LAYOUT_GEN_DIR}/${t}.cpp ${XER_LAYOUT_GEN_DIR}/${t}.hpp)
endforeach()
add_custom_command(
    OUTPUT  ${XER_LAYOUT_OUT}
    COMMAND ${CMAKE_COMMAND} -E make_directory ${XER_LAYOUT_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/xer_layout_test.asn1
            -o ${XER_LAYOUT_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/xer_layout_test.asn1
    COMMENT "Generating C++ from xer_layout_test.asn1"
)
add_executable(test_xer_layout seq/test_xer_layout.cpp ${XER_LAYOUT_SRCS})
target_include_directories(test_xer_layout PRIVATE ${XER_LAYOUT_GEN_DIR})
target_link_libraries(test_xer_layout PRIVATE asn1cpp_runtime)
add_test(NAME xer_layout COMMAND test_xer_layout)

# ---- Wrong tag on a value decoded through its own type (X.690 §8.1.2) ------
set(WRONG_TAG_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_wrong_tag_test)
set(WRONG_TAG_TYPES Inner TCont TContE WtPick WtSeq WtSeqL WtListSeq WtListOct WtListList WtListListAnon)
set(WRONG_TAG_SRCS "")
set(WRONG_TAG_OUT "")
foreach(t ${WRONG_TAG_TYPES})
    list(APPEND WRONG_TAG_SRCS ${WRONG_TAG_GEN_DIR}/${t}.cpp)
    list(APPEND WRONG_TAG_OUT ${WRONG_TAG_GEN_DIR}/${t}.cpp ${WRONG_TAG_GEN_DIR}/${t}.hpp)
endforeach()
add_custom_command(
    OUTPUT  ${WRONG_TAG_OUT}
    COMMAND ${CMAKE_COMMAND} -E make_directory ${WRONG_TAG_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/wrong_tag_test.asn1
            -o ${WRONG_TAG_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/wrong_tag_test.asn1
    COMMENT "Generating C++ from wrong_tag_test.asn1"
)
add_executable(test_wrong_tag seq/test_wrong_tag.cpp ${WRONG_TAG_SRCS})
target_include_directories(test_wrong_tag PRIVATE ${WRONG_TAG_GEN_DIR})
target_link_libraries(test_wrong_tag PRIVATE asn1cpp_runtime)
add_test(NAME wrong_tag COMMAND test_wrong_tag)

# ---- NULL member BER tests -------------------------------------------------
set(NULL_TEST_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_null_test)
add_custom_command(
    OUTPUT  ${NULL_TEST_GEN_DIR}/HasNull.hpp ${NULL_TEST_GEN_DIR}/HasNull.cpp
    COMMAND ${CMAKE_COMMAND} -E make_directory ${NULL_TEST_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/null_test.asn1
                                   -o ${NULL_TEST_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/null_test.asn1
    COMMENT "Generating C++ from null_test.asn1"
)
add_executable(test_null
    seq/test_null.cpp
    ${NULL_TEST_GEN_DIR}/HasNull.cpp
)
target_include_directories(test_null PRIVATE ${NULL_TEST_GEN_DIR})
target_link_libraries(test_null PRIVATE asn1cpp_runtime)
add_test(NAME null_member COMMAND test_null)

# ---- REAL member BER tests -------------------------------------------------
set(REAL_TEST_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_real_test)
add_custom_command(
    OUTPUT  ${REAL_TEST_GEN_DIR}/HasReal.hpp ${REAL_TEST_GEN_DIR}/HasReal.cpp
    COMMAND ${CMAKE_COMMAND} -E make_directory ${REAL_TEST_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/real_test.asn1
                                   -o ${REAL_TEST_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/real_test.asn1
    COMMENT "Generating C++ from real_test.asn1"
)
add_executable(test_real
    seq/test_real.cpp
    ${REAL_TEST_GEN_DIR}/HasReal.cpp
)
target_include_directories(test_real PRIVATE ${REAL_TEST_GEN_DIR})
target_link_libraries(test_real PRIVATE asn1cpp_runtime)
add_test(NAME real_member COMMAND test_real)

# ---- REAL DEFAULT values (X.680 §25.1); Rust leg: rust/real_default -------
set(REAL_DEFAULT_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_real_default_test)
add_custom_command(
    OUTPUT  ${REAL_DEFAULT_GEN_DIR}/Defaults.cpp ${REAL_DEFAULT_GEN_DIR}/Temp.cpp
    COMMAND ${CMAKE_COMMAND} -E make_directory ${REAL_DEFAULT_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/real_default_test.asn1
            -o ${REAL_DEFAULT_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/real_default_test.asn1
    COMMENT "Generating C++ from real_default_test.asn1"
)
add_executable(test_real_default seq/test_real_default.cpp
               ${REAL_DEFAULT_GEN_DIR}/Defaults.cpp ${REAL_DEFAULT_GEN_DIR}/Temp.cpp)
target_include_directories(test_real_default PRIVATE ${REAL_DEFAULT_GEN_DIR})
target_link_libraries(test_real_default PRIVATE asn1cpp_runtime)
add_test(NAME real_default COMMAND test_real_default)

# ---- REAL value-range constraints (X.680 §47.4); Rust leg: rust/real_constraint
set(REAL_CONSTRAINT_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_real_constraint_test)
add_custom_command(
    OUTPUT  ${REAL_CONSTRAINT_GEN_DIR}/Ranges.cpp ${REAL_CONSTRAINT_GEN_DIR}/Pct.cpp ${REAL_CONSTRAINT_GEN_DIR}/Finite.cpp
    COMMAND ${CMAKE_COMMAND} -E make_directory ${REAL_CONSTRAINT_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/real_constraint_test.asn1
            -o ${REAL_CONSTRAINT_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/real_constraint_test.asn1
    COMMENT "Generating C++ from real_constraint_test.asn1"
)
add_executable(test_real_constraint seq/test_real_constraint.cpp
               ${REAL_CONSTRAINT_GEN_DIR}/Ranges.cpp ${REAL_CONSTRAINT_GEN_DIR}/Pct.cpp
               ${REAL_CONSTRAINT_GEN_DIR}/Finite.cpp)
target_include_directories(test_real_constraint PRIVATE ${REAL_CONSTRAINT_GEN_DIR})
target_link_libraries(test_real_constraint PRIVATE asn1cpp_runtime)
add_test(NAME real_constraint COMMAND test_real_constraint)

# ---- PER SIZE violation on encode (X.691 §10.9.4.1); Rust leg: rust/per_size_violation
set(PER_SIZE_VIOL_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_per_size_violation_test)
set(PER_SIZE_VIOL_SRCS Probe ProbeL ProbeLElem Sized Bits)
list(TRANSFORM PER_SIZE_VIOL_SRCS PREPEND ${PER_SIZE_VIOL_GEN_DIR}/)
list(TRANSFORM PER_SIZE_VIOL_SRCS APPEND .cpp)
add_custom_command(
    OUTPUT  ${PER_SIZE_VIOL_SRCS}
    COMMAND ${CMAKE_COMMAND} -E make_directory ${PER_SIZE_VIOL_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/per_size_violation_test.asn1
            -o ${PER_SIZE_VIOL_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/per_size_violation_test.asn1
    COMMENT "Generating C++ from per_size_violation_test.asn1"
)
add_executable(test_per_size_violation per/test_per_size_violation.cpp ${PER_SIZE_VIOL_SRCS})
target_include_directories(test_per_size_violation PRIVATE ${PER_SIZE_VIOL_GEN_DIR})
target_link_libraries(test_per_size_violation PRIVATE asn1cpp_runtime)
add_test(NAME per_size_violation COMMAND test_per_size_violation)

# ---- SIZE(lb..MAX) lower bound (X.680 §51.5) + 64K edge of the PER length
# determinant (X.691 §11.9.4); Rust leg: rust/size_lower_bound
set(SIZE_LB_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_size_lower_bound_test)
set(SIZE_LB_SRCS Os Ia5 Bits Ints Probe Ub65535 Ub65536 Lb10Ub70k Lb10Max)
list(TRANSFORM SIZE_LB_SRCS PREPEND ${SIZE_LB_GEN_DIR}/)
list(TRANSFORM SIZE_LB_SRCS APPEND .cpp)
add_custom_command(
    OUTPUT  ${SIZE_LB_SRCS}
    COMMAND ${CMAKE_COMMAND} -E make_directory ${SIZE_LB_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/size_lower_bound_test.asn1
            -o ${SIZE_LB_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/size_lower_bound_test.asn1
    COMMENT "Generating C++ from size_lower_bound_test.asn1"
)
add_executable(test_size_lower_bound per/test_size_lower_bound.cpp ${SIZE_LB_SRCS})
target_include_directories(test_size_lower_bound PRIVATE ${SIZE_LB_GEN_DIR})
target_link_libraries(test_size_lower_bound PRIVATE asn1cpp_runtime)
add_test(NAME size_lower_bound COMMAND test_size_lower_bound)

# ---- cmake --install: the layout INSTALL.md documents, used from a moved
# prefix by a C++ program built from generated code.
add_test(NAME install_smoke
    COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/install/install_smoke.sh
            ${CMAKE_BINARY_DIR} ${CMAKE_SOURCE_DIR} ${CMAKE_CXX_COMPILER})
set_tests_properties(install_smoke PROPERTIES TIMEOUT 300)

# ---- asn1cpp --version / --require-version (the Maven build pins the
# compiler to its runtime version with the latter).
add_test(NAME compiler_version COMMAND $<TARGET_FILE:asn1cpp> --version)
set_tests_properties(compiler_version PROPERTIES
    PASS_REGULAR_EXPRESSION "^asn1cpp ${PROJECT_VERSION}\n$")
add_test(NAME compiler_require_version_snapshot
    COMMAND $<TARGET_FILE:asn1cpp> --require-version=${PROJECT_VERSION}-SNAPSHOT -E
            ${CMAKE_CURRENT_SOURCE_DIR}/asn1/simple_seq.asn1)
add_test(NAME compiler_require_version_mismatch
    COMMAND $<TARGET_FILE:asn1cpp> --require-version=999.0.0 -E
            ${CMAKE_CURRENT_SOURCE_DIR}/asn1/simple_seq.asn1)
set_tests_properties(compiler_require_version_mismatch PROPERTIES
    PASS_REGULAR_EXPRESSION "does not match the required version 999.0.0")
# Several generated sources in one translation unit (a unity build) still
# compile: the runtime version reference is emitted once per unit.
set(_dir ${CMAKE_CURRENT_BINARY_DIR}/cpp_generated_unity_build)
add_test(NAME cpp_generated_unity_build
    COMMAND sh -c "set -e; rm -rf '${_dir}'; mkdir -p '${_dir}'; cd '${_dir}'; \
                   '$<TARGET_FILE:asn1cpp>' '${CMAKE_CURRENT_SOURCE_DIR}/asn1/simple_seq.asn1' -o gen >/dev/null; \
                   for f in gen/*.cpp; do echo \"#include \\\"$PWD/$f\\\"\"; done > unity.cpp; \
                   test $(grep -c include unity.cpp) -ge 2; \
                   '${CMAKE_CXX_COMPILER}' -std=c++20 -I'${CMAKE_SOURCE_DIR}/runtime/include' -Igen -c unity.cpp -o unity.o")

# The "other" runtime version for the version-mismatch tests: the patch
# after this one, so it always differs from VERSION.
math(EXPR _other_patch "${PROJECT_VERSION_PATCH} + 1")
set(ASN1CPP_OTHER_VERSION "${PROJECT_VERSION_MAJOR}.${PROJECT_VERSION_MINOR}.${_other_patch}")

# Generated C++ headers static_assert on the runtime version: against a
# runtime of another version (a copy of runtime/include with Version.hpp
# set to ASN1CPP_OTHER_VERSION) they do not compile, with the message
# naming both.
set(_dir ${CMAKE_CURRENT_BINARY_DIR}/cpp_runtime_version_mismatch)
add_test(NAME cpp_runtime_version_mismatch
    COMMAND sh -c "set -e; rm -rf '${_dir}'; mkdir -p '${_dir}'; \
                   cp -r '${CMAKE_SOURCE_DIR}/runtime/include' '${_dir}/include'; \
                   sed -i -e 's/^#define ASN1CPP_RUNTIME_VERSION_PATCH .*/#define ASN1CPP_RUNTIME_VERSION_PATCH ${_other_patch}/' \
                          -e 's/^#define ASN1CPP_RUNTIME_VERSION .*/#define ASN1CPP_RUNTIME_VERSION \"${ASN1CPP_OTHER_VERSION}\"/' \
                          '${_dir}/include/asn1cpp/Version.hpp'; \
                   '$<TARGET_FILE:asn1cpp>' '${CMAKE_CURRENT_SOURCE_DIR}/asn1/simple_seq.asn1' -o '${_dir}/gen' >/dev/null; \
                   ! '${CMAKE_CXX_COMPILER}' -std=c++20 -fsyntax-only -I'${_dir}/include' -I'${_dir}/gen' \
                       -x c++ '${_dir}/gen/Point.hpp' 2>&1")
set_tests_properties(cpp_runtime_version_mismatch PROPERTIES
    PASS_REGULAR_EXPRESSION "generated by asn1cpp ${PROJECT_VERSION} for the runtime of that version; the runtime is ${ASN1CPP_OTHER_VERSION}")

# Generated C++ sources refer to the runtime library's version symbol: they
# link against libasn1cpp_runtime.a, and not against a copy without the
# object that defines it (as a library of another version would be).
string(REPLACE "." "_" _version_ident "${PROJECT_VERSION}")
set(_dir ${CMAKE_CURRENT_BINARY_DIR}/cpp_runtime_library_mismatch)
add_test(NAME cpp_runtime_library_mismatch
    COMMAND sh -c "set -e; rm -rf '${_dir}'; mkdir -p '${_dir}'; cd '${_dir}'; \
                   '$<TARGET_FILE:asn1cpp>' '${CMAKE_CURRENT_SOURCE_DIR}/asn1/simple_seq.asn1' -o gen >/dev/null; \
                   echo 'int main() { return 0; }' > main.cpp; \
                   '${CMAKE_CXX_COMPILER}' -std=c++20 -I'${CMAKE_SOURCE_DIR}/runtime/include' -Igen main.cpp gen/*.cpp \
                       '$<TARGET_FILE:asn1cpp_runtime>' -o ok; \
                   cp '$<TARGET_FILE:asn1cpp_runtime>' other.a; \
                   member=$(ar t other.a | grep '^Version\\.cpp\\.o$'); ar d other.a \"$member\"; \
                   ! '${CMAKE_CXX_COMPILER}' -std=c++20 -I'${CMAKE_SOURCE_DIR}/runtime/include' -Igen main.cpp gen/*.cpp \
                       other.a -o bad 2>&1")
set_tests_properties(cpp_runtime_library_mismatch PROPERTIES
    PASS_REGULAR_EXPRESSION "undefined reference to `asn1::runtime_version_${_version_ident}'")

# tools/set-version.sh, on a local clone of the committed tree: setting the
# next patch version passes the configure step's version checks, and setting
# the clone's own VERSION back leaves the tree as it was. The clone's VERSION,
# not this build's: the release workflow runs ctest with VERSION set to the
# new release but not yet committed.
set(_dir ${CMAKE_CURRENT_BINARY_DIR}/set_version)
add_test(NAME set_version_roundtrip
    COMMAND sh -c "set -e; rm -rf '${_dir}'; git clone -q --local '${CMAKE_SOURCE_DIR}' '${_dir}'; cd '${_dir}'; \
                   v=$(cat VERSION); \
                   tools/set-version.sh ${ASN1CPP_OTHER_VERSION}; \
                   test \"$(git status --porcelain | wc -l)\" -gt 4; \
                   tools/set-version.sh --no-check $v; \
                   test -z \"$(git status --porcelain)\"; echo roundtrip-clean")
set_tests_properties(set_version_roundtrip PROPERTIES TIMEOUT 300
    PASS_REGULAR_EXPRESSION "configure step's version checks pass.*roundtrip-clean")

# Every generated file, in every target language, starts with the version line.
foreach(_lang cpp rust java)
    set(_dir ${CMAKE_CURRENT_BINARY_DIR}/banner_${_lang})
    set(_pkg "")
    if(_lang STREQUAL "java")
        set(_pkg "--package=p")
    endif()
    add_test(NAME compiler_banner_${_lang}
        COMMAND sh -c "set -e; rm -rf '${_dir}'; \
                       '$<TARGET_FILE:asn1cpp>' --target=${_lang} ${_pkg} \
                           '${CMAKE_CURRENT_SOURCE_DIR}/asn1/simple_seq.asn1' -o '${_dir}' >/dev/null; \
                       n=0; for f in $(find '${_dir}' -type f ! -name .asn1cpp-generated); do \
                         n=$((n+1)); [ \"$(head -n1 \"$f\")\" = '// Generated by asn1cpp ${PROJECT_VERSION} (${PROJECT_HOMEPAGE_URL}). Do not edit.' ] \
                           || { echo \"no version line: $f\"; exit 1; }; done; \
                       [ \"$n\" -gt 1 ]; echo \"$n files\"")
endforeach()

# ---- PER SEQUENCE OF items encoded in zero bits (X.691 §18, §11.9.3.8):
# kMaxZeroWidthItems; Rust leg: rust/zero_width_items, Java: ZeroWidthItemsTest
set(ZW_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_zero_width_items_test)
set(ZW_SRCS Nulls Fives Flags Rows)
list(TRANSFORM ZW_SRCS PREPEND ${ZW_GEN_DIR}/)
list(TRANSFORM ZW_SRCS APPEND .cpp)
add_custom_command(
    OUTPUT  ${ZW_SRCS}
    COMMAND ${CMAKE_COMMAND} -E make_directory ${ZW_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/zero_width_items_test.asn1
            -o ${ZW_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/zero_width_items_test.asn1
    COMMENT "Generating C++ from zero_width_items_test.asn1"
)
add_executable(test_zero_width_items per/test_zero_width_items.cpp ${ZW_SRCS})
target_include_directories(test_zero_width_items PRIVATE ${ZW_GEN_DIR})
target_link_libraries(test_zero_width_items PRIVATE asn1cpp_runtime)
add_test(NAME zero_width_items COMMAND test_zero_width_items)

# ---- REAL JER base constraints (X.697 §23.1.4); Rust leg: rust/real_jer_base
set(REAL_JER_BASE_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_real_jer_base_test)
add_custom_command(
    OUTPUT  ${REAL_JER_BASE_GEN_DIR}/Bases.cpp ${REAL_JER_BASE_GEN_DIR}/Base10.cpp ${REAL_JER_BASE_GEN_DIR}/Base2.cpp
    COMMAND ${CMAKE_COMMAND} -E make_directory ${REAL_JER_BASE_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/real_jer_base_test.asn1
            -o ${REAL_JER_BASE_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/real_jer_base_test.asn1
    COMMENT "Generating C++ from real_jer_base_test.asn1"
)
add_executable(test_real_jer_base jer/test_real_jer_base.cpp
               ${REAL_JER_BASE_GEN_DIR}/Bases.cpp ${REAL_JER_BASE_GEN_DIR}/Base10.cpp
               ${REAL_JER_BASE_GEN_DIR}/Base2.cpp)
target_include_directories(test_real_jer_base PRIVATE ${REAL_JER_BASE_GEN_DIR})
target_link_libraries(test_real_jer_base PRIVATE asn1cpp_runtime)
add_test(NAME real_jer_base COMMAND test_real_jer_base)

# ---- JER null for an absent OPTIONAL/DEFAULT member (X.697 §27.3.4); Rust leg: rust/jer_null_absent
set(JER_NULL_ABSENT_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_jer_null_absent_test)
add_custom_command(
    OUTPUT  ${JER_NULL_ABSENT_GEN_DIR}/JnRec.cpp ${JER_NULL_ABSENT_GEN_DIR}/JnInner.cpp
    COMMAND ${CMAKE_COMMAND} -E make_directory ${JER_NULL_ABSENT_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/jer_null_absent_test.asn1
            -o ${JER_NULL_ABSENT_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/jer_null_absent_test.asn1
    COMMENT "Generating C++ from jer_null_absent_test.asn1"
)
add_executable(test_jer_null_absent jer/test_jer_null_absent.cpp
               ${JER_NULL_ABSENT_GEN_DIR}/JnRec.cpp ${JER_NULL_ABSENT_GEN_DIR}/JnInner.cpp)
target_include_directories(test_jer_null_absent PRIVATE ${JER_NULL_ABSENT_GEN_DIR})
target_link_libraries(test_jer_null_absent PRIVATE asn1cpp_runtime)
add_test(NAME jer_null_absent COMMAND test_jer_null_absent)
set_tests_properties(jer_null_absent PROPERTIES LABELS "jer")

# ---- JER string escapes (RFC 8259 §7, X.697 §23.4 NOTE); Rust leg: rust/jer_escape
set(JER_ESCAPE_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_jer_escape_test)
add_custom_command(
    OUTPUT  ${JER_ESCAPE_GEN_DIR}/JeRec.cpp ${JER_ESCAPE_GEN_DIR}/JeRecAlt.cpp ${JER_ESCAPE_GEN_DIR}/JeWide.cpp
    COMMAND ${CMAKE_COMMAND} -E make_directory ${JER_ESCAPE_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/jer_escape_test.asn1
            -o ${JER_ESCAPE_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/jer_escape_test.asn1
    COMMENT "Generating C++ from jer_escape_test.asn1"
)
add_executable(test_jer_escape jer/test_jer_escape.cpp
               ${JER_ESCAPE_GEN_DIR}/JeRec.cpp ${JER_ESCAPE_GEN_DIR}/JeRecAlt.cpp ${JER_ESCAPE_GEN_DIR}/JeWide.cpp)
target_include_directories(test_jer_escape PRIVATE ${JER_ESCAPE_GEN_DIR})
target_link_libraries(test_jer_escape PRIVATE asn1cpp_runtime)
add_test(NAME jer_escape COMMAND test_jer_escape)
set_tests_properties(jer_escape PROPERTIES LABELS "jer")

# ---- Contained values in generated code (X.682 §11 + --container-config) ---
set(CONTAINING_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_containing_test)
set(CONTAINING_TYPES Inner Kind Wrapped Holder Pick Envelope)
set(CONTAINING_SRCS "")
set(CONTAINING_OUT "")
foreach(t ${CONTAINING_TYPES})
    list(APPEND CONTAINING_SRCS ${CONTAINING_GEN_DIR}/${t}.cpp)
    list(APPEND CONTAINING_OUT ${CONTAINING_GEN_DIR}/${t}.cpp ${CONTAINING_GEN_DIR}/${t}.hpp)
endforeach()
add_custom_command(
    OUTPUT  ${CONTAINING_OUT}
    COMMAND ${CMAKE_COMMAND} -E make_directory ${CONTAINING_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/containing_test.asn1
            --container-config=${CMAKE_CURRENT_SOURCE_DIR}/asn1/containing_test.container.json
            -o ${CONTAINING_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/containing_test.asn1
            ${CMAKE_CURRENT_SOURCE_DIR}/asn1/containing_test.container.json
    COMMENT "Generating C++ from containing_test.asn1"
)
add_executable(test_containing seq/test_containing.cpp ${CONTAINING_SRCS})
target_include_directories(test_containing PRIVATE ${CONTAINING_GEN_DIR})
target_link_libraries(test_containing PRIVATE asn1cpp_runtime)
add_test(NAME containing COMMAND test_containing)

# ---- BIT STRING member BER tests -------------------------------------------
set(BITSTRING_TEST_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_bitstring_test)
add_custom_command(
    OUTPUT  ${BITSTRING_TEST_GEN_DIR}/HasBitString.hpp ${BITSTRING_TEST_GEN_DIR}/HasBitString.cpp
    COMMAND ${CMAKE_COMMAND} -E make_directory ${BITSTRING_TEST_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/bitstring_test.asn1
                                   -o ${BITSTRING_TEST_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/bitstring_test.asn1
    COMMENT "Generating C++ from bitstring_test.asn1"
)
add_executable(test_bitstring
    seq/test_bitstring.cpp
    ${BITSTRING_TEST_GEN_DIR}/HasBitString.cpp
)
target_include_directories(test_bitstring PRIVATE ${BITSTRING_TEST_GEN_DIR})
target_link_libraries(test_bitstring PRIVATE asn1cpp_runtime)
add_test(NAME bitstring_member COMMAND test_bitstring)

# ---- OID / RELATIVE-OID member BER tests -----------------------------------
set(OID_TEST_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_oid_test)
add_custom_command(
    OUTPUT  ${OID_TEST_GEN_DIR}/HasOid.hpp    ${OID_TEST_GEN_DIR}/HasOid.cpp
            ${OID_TEST_GEN_DIR}/HasRelOid.hpp ${OID_TEST_GEN_DIR}/HasRelOid.cpp
    COMMAND ${CMAKE_COMMAND} -E make_directory ${OID_TEST_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/oid_test.asn1
                                   -o ${OID_TEST_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/oid_test.asn1
    COMMENT "Generating C++ from oid_test.asn1"
)
add_executable(test_oid
    seq/test_oid.cpp
    ${OID_TEST_GEN_DIR}/HasOid.cpp
    ${OID_TEST_GEN_DIR}/HasRelOid.cpp
)
target_include_directories(test_oid PRIVATE ${OID_TEST_GEN_DIR})
target_link_libraries(test_oid PRIVATE asn1cpp_runtime)
add_test(NAME oid_member COMMAND test_oid)

# ---- UTCTime / GeneralizedTime member BER tests ----------------------------
set(TIME_TEST_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_time_test)
add_custom_command(
    OUTPUT  ${TIME_TEST_GEN_DIR}/HasUtcTime.hpp         ${TIME_TEST_GEN_DIR}/HasUtcTime.cpp
            ${TIME_TEST_GEN_DIR}/HasGeneralizedTime.hpp ${TIME_TEST_GEN_DIR}/HasGeneralizedTime.cpp
    COMMAND ${CMAKE_COMMAND} -E make_directory ${TIME_TEST_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/time_test.asn1
                                   -o ${TIME_TEST_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/time_test.asn1
    COMMENT "Generating C++ from time_test.asn1"
)
add_executable(test_time
    seq/test_time.cpp
    ${TIME_TEST_GEN_DIR}/HasUtcTime.cpp
    ${TIME_TEST_GEN_DIR}/HasGeneralizedTime.cpp
)
target_include_directories(test_time PRIVATE ${TIME_TEST_GEN_DIR})
target_link_libraries(test_time PRIVATE asn1cpp_runtime)
add_test(NAME time_member COMMAND test_time)

# ---- String type member BER tests ------------------------------------------
set(STRINGS_TEST_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_strings_test)
add_custom_command(
    OUTPUT  ${STRINGS_TEST_GEN_DIR}/HasNumericString.hpp   ${STRINGS_TEST_GEN_DIR}/HasNumericString.cpp
            ${STRINGS_TEST_GEN_DIR}/HasPrintableString.hpp ${STRINGS_TEST_GEN_DIR}/HasPrintableString.cpp
            ${STRINGS_TEST_GEN_DIR}/HasT61String.hpp        ${STRINGS_TEST_GEN_DIR}/HasT61String.cpp
            ${STRINGS_TEST_GEN_DIR}/HasVisibleString.hpp   ${STRINGS_TEST_GEN_DIR}/HasVisibleString.cpp
            ${STRINGS_TEST_GEN_DIR}/HasGeneralString.hpp   ${STRINGS_TEST_GEN_DIR}/HasGeneralString.cpp
            ${STRINGS_TEST_GEN_DIR}/HasGraphicString.hpp   ${STRINGS_TEST_GEN_DIR}/HasGraphicString.cpp
            ${STRINGS_TEST_GEN_DIR}/HasUniversalString.hpp ${STRINGS_TEST_GEN_DIR}/HasUniversalString.cpp
            ${STRINGS_TEST_GEN_DIR}/HasBmpString.hpp       ${STRINGS_TEST_GEN_DIR}/HasBmpString.cpp
            ${STRINGS_TEST_GEN_DIR}/HasVideotexString.hpp  ${STRINGS_TEST_GEN_DIR}/HasVideotexString.cpp
            ${STRINGS_TEST_GEN_DIR}/HasObjectDescriptor.hpp ${STRINGS_TEST_GEN_DIR}/HasObjectDescriptor.cpp
            ${STRINGS_TEST_GEN_DIR}/HexCharType.hpp        ${STRINGS_TEST_GEN_DIR}/HexCharType.cpp
            ${STRINGS_TEST_GEN_DIR}/YesNoCharType.hpp      ${STRINGS_TEST_GEN_DIR}/YesNoCharType.cpp
            ${STRINGS_TEST_GEN_DIR}/VowelType.hpp          ${STRINGS_TEST_GEN_DIR}/VowelType.cpp
            ${STRINGS_TEST_GEN_DIR}/OutOfOrderType.hpp     ${STRINGS_TEST_GEN_DIR}/OutOfOrderType.cpp
            ${STRINGS_TEST_GEN_DIR}/HasHexStr.hpp          ${STRINGS_TEST_GEN_DIR}/HasHexStr.cpp
            ${STRINGS_TEST_GEN_DIR}/HasYesNoStr.hpp        ${STRINGS_TEST_GEN_DIR}/HasYesNoStr.cpp
            ${STRINGS_TEST_GEN_DIR}/HasVowelStr.hpp        ${STRINGS_TEST_GEN_DIR}/HasVowelStr.cpp
            ${STRINGS_TEST_GEN_DIR}/HasOutOfOrder.hpp      ${STRINGS_TEST_GEN_DIR}/HasOutOfOrder.cpp
            ${STRINGS_TEST_GEN_DIR}/SizedIa5.hpp           ${STRINGS_TEST_GEN_DIR}/SizedIa5.cpp
            ${STRINGS_TEST_GEN_DIR}/SizedVis.hpp           ${STRINGS_TEST_GEN_DIR}/SizedVis.cpp
            ${STRINGS_TEST_GEN_DIR}/SizedNum.hpp           ${STRINGS_TEST_GEN_DIR}/SizedNum.cpp
            ${STRINGS_TEST_GEN_DIR}/SizedPrt.hpp           ${STRINGS_TEST_GEN_DIR}/SizedPrt.cpp
            ${STRINGS_TEST_GEN_DIR}/HasSizedIa5.hpp        ${STRINGS_TEST_GEN_DIR}/HasSizedIa5.cpp
            ${STRINGS_TEST_GEN_DIR}/HasSizedVis.hpp        ${STRINGS_TEST_GEN_DIR}/HasSizedVis.cpp
            ${STRINGS_TEST_GEN_DIR}/HasSizedNum.hpp        ${STRINGS_TEST_GEN_DIR}/HasSizedNum.cpp
            ${STRINGS_TEST_GEN_DIR}/HasSizedPrt.hpp        ${STRINGS_TEST_GEN_DIR}/HasSizedPrt.cpp
    COMMAND ${CMAKE_COMMAND} -E make_directory ${STRINGS_TEST_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/strings_test.asn1
                                   -o ${STRINGS_TEST_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/strings_test.asn1
    COMMENT "Generating C++ from strings_test.asn1"
)
add_executable(test_strings
    seq/test_strings.cpp
    ${STRINGS_TEST_GEN_DIR}/HasNumericString.cpp
    ${STRINGS_TEST_GEN_DIR}/HasPrintableString.cpp
    ${STRINGS_TEST_GEN_DIR}/HasT61String.cpp
    ${STRINGS_TEST_GEN_DIR}/HasVisibleString.cpp
    ${STRINGS_TEST_GEN_DIR}/HasGeneralString.cpp
    ${STRINGS_TEST_GEN_DIR}/HasGraphicString.cpp
    ${STRINGS_TEST_GEN_DIR}/HasUniversalString.cpp
    ${STRINGS_TEST_GEN_DIR}/HasBmpString.cpp
    ${STRINGS_TEST_GEN_DIR}/HasVideotexString.cpp
    ${STRINGS_TEST_GEN_DIR}/HasObjectDescriptor.cpp
    ${STRINGS_TEST_GEN_DIR}/HexCharType.cpp
    ${STRINGS_TEST_GEN_DIR}/YesNoCharType.cpp
    ${STRINGS_TEST_GEN_DIR}/VowelType.cpp
    ${STRINGS_TEST_GEN_DIR}/OutOfOrderType.cpp
    ${STRINGS_TEST_GEN_DIR}/HasHexStr.cpp
    ${STRINGS_TEST_GEN_DIR}/HasYesNoStr.cpp
    ${STRINGS_TEST_GEN_DIR}/HasVowelStr.cpp
    ${STRINGS_TEST_GEN_DIR}/HasOutOfOrder.cpp
    ${STRINGS_TEST_GEN_DIR}/SizedIa5.cpp
    ${STRINGS_TEST_GEN_DIR}/SizedVis.cpp
    ${STRINGS_TEST_GEN_DIR}/SizedNum.cpp
    ${STRINGS_TEST_GEN_DIR}/SizedPrt.cpp
    ${STRINGS_TEST_GEN_DIR}/HasSizedIa5.cpp
    ${STRINGS_TEST_GEN_DIR}/HasSizedVis.cpp
    ${STRINGS_TEST_GEN_DIR}/HasSizedNum.cpp
    ${STRINGS_TEST_GEN_DIR}/HasSizedPrt.cpp
)
target_include_directories(test_strings PRIVATE ${STRINGS_TEST_GEN_DIR})
target_link_libraries(test_strings PRIVATE asn1cpp_runtime)
add_test(NAME strings_member COMMAND test_strings)

# ---- PER integer encoding tests --------------------------------------------
# Validates constrained INTEGER UPER encoding.
# ASN.1 schemas under tests/asn1/ document the intent; TypeDescriptors are
# constructed manually in the test source to avoid build-time code generation.
add_executable(test_per_integer per/test_per_integer.cpp)
target_link_libraries(test_per_integer PRIVATE asn1cpp_runtime)
add_test(NAME per_integer COMMAND test_per_integer)

# ---- Rec3: plain 3-field SEQUENCE ------------------------------------------
set(SEQ3_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_seq3_test)
add_custom_command(
    OUTPUT  ${SEQ3_GEN_DIR}/Rec3.hpp    ${SEQ3_GEN_DIR}/Rec3.cpp
            ${SEQ3_GEN_DIR}/MyByte.hpp  ${SEQ3_GEN_DIR}/MyByte.cpp
            ${SEQ3_GEN_DIR}/MyStr.hpp   ${SEQ3_GEN_DIR}/MyStr.cpp
    COMMAND ${CMAKE_COMMAND} -E make_directory ${SEQ3_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/seq3_test.asn1
                                   -o ${SEQ3_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/seq3_test.asn1
    COMMENT "Generating C++ from seq3_test.asn1"
)
add_executable(test_seq3
    seq/test_seq3.cpp
    ${SEQ3_GEN_DIR}/Rec3.cpp
    ${SEQ3_GEN_DIR}/MyByte.cpp
    ${SEQ3_GEN_DIR}/MyStr.cpp
)
target_include_directories(test_seq3 PRIVATE ${SEQ3_GEN_DIR})
target_link_libraries(test_seq3 PRIVATE asn1cpp_runtime)
add_test(NAME seq3 COMMAND test_seq3)

# ---- Rec5: SEQUENCE with OPTIONAL members -----------------------------------
# Schemas whose generated sources feed more than one executable use a stamp
# OUTPUT plus BYPRODUCTS and a gen_* custom target: each consumer then depends
# on that one target instead of carrying its own copy of the codegen rule, so
# a parallel build never runs two compiler instances into the same directory.
# The stamp (not the generated files) is the OUTPUT because the compiler keeps
# the mtime of unchanged files, which would otherwise leave them stale forever.
set(SEQ_OPT_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_seq_opt_test)
add_custom_command(
    OUTPUT  ${SEQ_OPT_GEN_DIR}/.stamp
    COMMAND ${CMAKE_COMMAND} -E make_directory ${SEQ_OPT_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/seq_opt_test.asn1
                                   -o ${SEQ_OPT_GEN_DIR}
    COMMAND ${CMAKE_COMMAND} -E touch ${SEQ_OPT_GEN_DIR}/.stamp
    BYPRODUCTS ${SEQ_OPT_GEN_DIR}/Rec5.hpp   ${SEQ_OPT_GEN_DIR}/Rec5.cpp
               ${SEQ_OPT_GEN_DIR}/MyByte.hpp ${SEQ_OPT_GEN_DIR}/MyByte.cpp
               ${SEQ_OPT_GEN_DIR}/MyStr.hpp  ${SEQ_OPT_GEN_DIR}/MyStr.cpp
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/seq_opt_test.asn1
    COMMENT "Generating C++ from seq_opt_test.asn1"
)
add_custom_target(gen_seq_opt_test DEPENDS ${SEQ_OPT_GEN_DIR}/.stamp)
add_executable(test_seq_opt
    seq/test_seq_opt.cpp
    ${SEQ_OPT_GEN_DIR}/Rec5.cpp
    ${SEQ_OPT_GEN_DIR}/MyByte.cpp
    ${SEQ_OPT_GEN_DIR}/MyStr.cpp
)
target_include_directories(test_seq_opt PRIVATE ${SEQ_OPT_GEN_DIR})
target_link_libraries(test_seq_opt PRIVATE asn1cpp_runtime)
add_dependencies(test_seq_opt gen_seq_opt_test)
add_test(NAME seq_opt COMMAND test_seq_opt)

# ---- SEQUENCE OF types ------------------------------------------------------
set(SEQ_OF_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_seq_of_test)
add_custom_command(
    OUTPUT  ${SEQ_OF_GEN_DIR}/.stamp
    COMMAND ${CMAKE_COMMAND} -E make_directory ${SEQ_OF_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/seq_of_test.asn1
                                   -o ${SEQ_OF_GEN_DIR}
    COMMAND ${CMAKE_COMMAND} -E touch ${SEQ_OF_GEN_DIR}/.stamp
    BYPRODUCTS ${SEQ_OF_GEN_DIR}/ByteList.hpp ${SEQ_OF_GEN_DIR}/ByteList.cpp
               ${SEQ_OF_GEN_DIR}/StrList.hpp  ${SEQ_OF_GEN_DIR}/StrList.cpp
               ${SEQ_OF_GEN_DIR}/MyByte.hpp   ${SEQ_OF_GEN_DIR}/MyByte.cpp
               ${SEQ_OF_GEN_DIR}/MyStr.hpp    ${SEQ_OF_GEN_DIR}/MyStr.cpp
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/seq_of_test.asn1
    COMMENT "Generating C++ from seq_of_test.asn1"
)
add_custom_target(gen_seq_of_test DEPENDS ${SEQ_OF_GEN_DIR}/.stamp)
add_executable(test_seq_of
    seq/test_seq_of.cpp
    ${SEQ_OF_GEN_DIR}/ByteList.cpp
    ${SEQ_OF_GEN_DIR}/StrList.cpp
    ${SEQ_OF_GEN_DIR}/MyByte.cpp
    ${SEQ_OF_GEN_DIR}/MyStr.cpp
)
target_include_directories(test_seq_of PRIVATE ${SEQ_OF_GEN_DIR})
target_link_libraries(test_seq_of PRIVATE asn1cpp_runtime)
add_dependencies(test_seq_of gen_seq_of_test)
add_test(NAME seq_of COMMAND test_seq_of)

# ---- Anonymous nested SEQUENCE OF/SET OF (gambas-asn1#427) ------------------
set(NESTED_SEQ_OF_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_nested_seq_of_test)
add_custom_command(
    OUTPUT  ${NESTED_SEQ_OF_GEN_DIR}/Matrix.hpp ${NESTED_SEQ_OF_GEN_DIR}/Matrix.cpp
            ${NESTED_SEQ_OF_GEN_DIR}/MatrixRows.hpp ${NESTED_SEQ_OF_GEN_DIR}/MatrixRows.cpp
            ${NESTED_SEQ_OF_GEN_DIR}/MatrixRowsAnon.hpp ${NESTED_SEQ_OF_GEN_DIR}/MatrixRowsAnon.cpp
    COMMAND ${CMAKE_COMMAND} -E make_directory ${NESTED_SEQ_OF_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/nested_seq_of_test.asn1
                                   -o ${NESTED_SEQ_OF_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/nested_seq_of_test.asn1
    COMMENT "Generating C++ from nested_seq_of_test.asn1"
)
add_executable(test_nested_seq_of
    seq/test_nested_seq_of.cpp
    ${NESTED_SEQ_OF_GEN_DIR}/Matrix.cpp
    ${NESTED_SEQ_OF_GEN_DIR}/MatrixRows.cpp
    ${NESTED_SEQ_OF_GEN_DIR}/MatrixRowsAnon.cpp
)
target_include_directories(test_nested_seq_of PRIVATE ${NESTED_SEQ_OF_GEN_DIR})
target_link_libraries(test_nested_seq_of PRIVATE asn1cpp_runtime)
add_test(NAME nested_seq_of COMMAND test_nested_seq_of)

# ---- CHOICE types -----------------------------------------------------------
set(CHOICE_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_choice_test)
add_custom_command(
    OUTPUT  ${CHOICE_GEN_DIR}/.stamp
    COMMAND ${CMAKE_COMMAND} -E make_directory ${CHOICE_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/choice_test.asn1
                                   -o ${CHOICE_GEN_DIR}
    COMMAND ${CMAKE_COMMAND} -E touch ${CHOICE_GEN_DIR}/.stamp
    BYPRODUCTS ${CHOICE_GEN_DIR}/HasAlt2.hpp ${CHOICE_GEN_DIR}/HasAlt2.cpp
               ${CHOICE_GEN_DIR}/HasAlt4.hpp ${CHOICE_GEN_DIR}/HasAlt4.cpp
               ${CHOICE_GEN_DIR}/Alt2.hpp    ${CHOICE_GEN_DIR}/Alt2.cpp
               ${CHOICE_GEN_DIR}/Alt4.hpp    ${CHOICE_GEN_DIR}/Alt4.cpp
               ${CHOICE_GEN_DIR}/MyByte.hpp  ${CHOICE_GEN_DIR}/MyByte.cpp
               ${CHOICE_GEN_DIR}/MyStr.hpp   ${CHOICE_GEN_DIR}/MyStr.cpp
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/choice_test.asn1
    COMMENT "Generating C++ from choice_test.asn1"
)
add_custom_target(gen_choice_test DEPENDS ${CHOICE_GEN_DIR}/.stamp)
add_executable(test_choice
    seq/test_choice.cpp
    ${CHOICE_GEN_DIR}/HasAlt2.cpp
    ${CHOICE_GEN_DIR}/HasAlt4.cpp
    ${CHOICE_GEN_DIR}/Alt2.cpp
    ${CHOICE_GEN_DIR}/Alt4.cpp
    ${CHOICE_GEN_DIR}/MyByte.cpp
    ${CHOICE_GEN_DIR}/MyStr.cpp
)
target_include_directories(test_choice PRIVATE ${CHOICE_GEN_DIR})
target_link_libraries(test_choice PRIVATE asn1cpp_runtime)
add_dependencies(test_choice gen_choice_test)
add_test(NAME choice COMMAND test_choice)

# ---- ENUMERATED items of a newer schema version (X.680 §52.1) ---------------
set(ENUM_UNKNOWN_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_enum_unknown_test)
set(ENUM_UNKNOWN_TYPES ColorV1 FixedColor PaletteV1 FixedPalette ColorV2 PaletteV2)
set(_eu_outputs)
set(_eu_cpps)
foreach(t IN LISTS ENUM_UNKNOWN_TYPES)
    list(APPEND _eu_outputs ${ENUM_UNKNOWN_GEN_DIR}/${t}.hpp ${ENUM_UNKNOWN_GEN_DIR}/${t}.cpp)
    list(APPEND _eu_cpps ${ENUM_UNKNOWN_GEN_DIR}/${t}.cpp)
endforeach()
add_custom_command(
    OUTPUT  ${_eu_outputs}
    COMMAND ${CMAKE_COMMAND} -E make_directory ${ENUM_UNKNOWN_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/enum_unknown_test.asn1
                                   -o ${ENUM_UNKNOWN_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/enum_unknown_test.asn1
    COMMENT "Generating C++ from enum_unknown_test.asn1"
)
add_executable(test_enum_unknown seq/test_enum_unknown.cpp ${_eu_cpps})
target_include_directories(test_enum_unknown PRIVATE ${ENUM_UNKNOWN_GEN_DIR})
target_link_libraries(test_enum_unknown PRIVATE asn1cpp_runtime)
add_test(NAME enum_unknown COMMAND test_enum_unknown)

# ---- CHOICE alternatives of a newer schema version (X.680 §52.1) ------------
set(CHOICE_UNKNOWN_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_choice_unknown_test)
add_custom_command(
    OUTPUT  ${CHOICE_UNKNOWN_GEN_DIR}/MsgV1.hpp ${CHOICE_UNKNOWN_GEN_DIR}/MsgV1.cpp
            ${CHOICE_UNKNOWN_GEN_DIR}/MsgV2.hpp ${CHOICE_UNKNOWN_GEN_DIR}/MsgV2.cpp
            ${CHOICE_UNKNOWN_GEN_DIR}/MsgV2D.hpp ${CHOICE_UNKNOWN_GEN_DIR}/MsgV2D.cpp
            ${CHOICE_UNKNOWN_GEN_DIR}/HolderV1.hpp ${CHOICE_UNKNOWN_GEN_DIR}/HolderV1.cpp
            ${CHOICE_UNKNOWN_GEN_DIR}/HolderV2.hpp ${CHOICE_UNKNOWN_GEN_DIR}/HolderV2.cpp
            ${CHOICE_UNKNOWN_GEN_DIR}/MandatoryV1.hpp ${CHOICE_UNKNOWN_GEN_DIR}/MandatoryV1.cpp
            ${CHOICE_UNKNOWN_GEN_DIR}/MixedHolderV1.hpp ${CHOICE_UNKNOWN_GEN_DIR}/MixedHolderV1.cpp
            ${CHOICE_UNKNOWN_GEN_DIR}/MixedHolderV2.hpp ${CHOICE_UNKNOWN_GEN_DIR}/MixedHolderV2.cpp
            ${CHOICE_UNKNOWN_GEN_DIR}/MandatoryV2.hpp ${CHOICE_UNKNOWN_GEN_DIR}/MandatoryV2.cpp
            ${CHOICE_UNKNOWN_GEN_DIR}/ListV1.hpp ${CHOICE_UNKNOWN_GEN_DIR}/ListV1.cpp
            ${CHOICE_UNKNOWN_GEN_DIR}/ListV2.hpp ${CHOICE_UNKNOWN_GEN_DIR}/ListV2.cpp
            ${CHOICE_UNKNOWN_GEN_DIR}/ExtHolderV1.hpp ${CHOICE_UNKNOWN_GEN_DIR}/ExtHolderV1.cpp
            ${CHOICE_UNKNOWN_GEN_DIR}/ExtHolderV2.hpp ${CHOICE_UNKNOWN_GEN_DIR}/ExtHolderV2.cpp
            ${CHOICE_UNKNOWN_GEN_DIR}/GroupHolderV1.hpp ${CHOICE_UNKNOWN_GEN_DIR}/GroupHolderV1.cpp
            ${CHOICE_UNKNOWN_GEN_DIR}/GroupHolderV2.hpp ${CHOICE_UNKNOWN_GEN_DIR}/GroupHolderV2.cpp
    COMMAND ${CMAKE_COMMAND} -E make_directory ${CHOICE_UNKNOWN_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/choice_unknown_test.asn1
                                   -o ${CHOICE_UNKNOWN_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/choice_unknown_test.asn1
    COMMENT "Generating C++ from choice_unknown_test.asn1"
)
add_executable(test_choice_unknown seq/test_choice_unknown.cpp
    ${CHOICE_UNKNOWN_GEN_DIR}/MsgV1.cpp ${CHOICE_UNKNOWN_GEN_DIR}/MsgV2.cpp
    ${CHOICE_UNKNOWN_GEN_DIR}/MsgV2D.cpp
    ${CHOICE_UNKNOWN_GEN_DIR}/HolderV1.cpp
    ${CHOICE_UNKNOWN_GEN_DIR}/HolderV2.cpp
    ${CHOICE_UNKNOWN_GEN_DIR}/MandatoryV1.cpp
    ${CHOICE_UNKNOWN_GEN_DIR}/MixedHolderV1.cpp
    ${CHOICE_UNKNOWN_GEN_DIR}/MixedHolderV2.cpp
    ${CHOICE_UNKNOWN_GEN_DIR}/MandatoryV2.cpp
    ${CHOICE_UNKNOWN_GEN_DIR}/ListV1.cpp
    ${CHOICE_UNKNOWN_GEN_DIR}/ListV2.cpp
    ${CHOICE_UNKNOWN_GEN_DIR}/ExtHolderV1.cpp
    ${CHOICE_UNKNOWN_GEN_DIR}/ExtHolderV2.cpp
    ${CHOICE_UNKNOWN_GEN_DIR}/GroupHolderV1.cpp
    ${CHOICE_UNKNOWN_GEN_DIR}/GroupHolderV2.cpp)
target_include_directories(test_choice_unknown PRIVATE ${CHOICE_UNKNOWN_GEN_DIR})
target_link_libraries(test_choice_unknown PRIVATE asn1cpp_runtime)
add_test(NAME choice_unknown COMMAND test_choice_unknown)

# DBG_UNKNOWN_EXT (0x100): every decoder that keeps an ENUMERATED item or
# CHOICE alternative of a newer schema version prints a trace line.
add_test(NAME unknown_ext_trace
    COMMAND sh -c "set -e; out=$(ASN1CPP_DEBUG=0x100 '$<TARGET_FILE:test_enum_unknown>' 2>&1 >/dev/null; \
                             ASN1CPP_DEBUG=0x100 '$<TARGET_FILE:test_choice_unknown>' 2>&1 >/dev/null); \
        for p in 'BER ColorV1: ENUMERATED value' 'PER ColorV1: ENUMERATED extension ordinal' \
                 'XER ColorV1: ENUMERATED identifier' 'JER ColorV1: ENUMERATED identifier' \
                 'BER MsgV1: CHOICE alternative' 'PER MsgV1: CHOICE extension index'; do \
            printf '%s\\n' \"$out\" | grep -qF \"[UNKNOWN-EXT-KEEP] $p\" || { echo \"missing trace: $p\"; exit 1; }; \
        done")

# ---- CHOICE selection state after a failed alternative decode ---------------
set(CHOICE_STATE_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_choice_state_test)
add_custom_command(
    OUTPUT  ${CHOICE_STATE_GEN_DIR}/Pick.hpp ${CHOICE_STATE_GEN_DIR}/Pick.cpp
            ${CHOICE_STATE_GEN_DIR}/Root.hpp ${CHOICE_STATE_GEN_DIR}/Root.cpp
    COMMAND ${CMAKE_COMMAND} -E make_directory ${CHOICE_STATE_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/choice_state_test.asn1
                                   -o ${CHOICE_STATE_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/choice_state_test.asn1
    COMMENT "Generating C++ from choice_state_test.asn1"
)
add_executable(test_choice_state
    seq/test_choice_state.cpp
    ${CHOICE_STATE_GEN_DIR}/Pick.cpp
    ${CHOICE_STATE_GEN_DIR}/Root.cpp
)
target_include_directories(test_choice_state PRIVATE ${CHOICE_STATE_GEN_DIR})
target_link_libraries(test_choice_state PRIVATE asn1cpp_runtime)
add_test(NAME choice_state COMMAND test_choice_state)

# ---- Deep-copy (SEQUENCE-with-optionals + CHOICE) ---------------------------
add_executable(test_deep_copy
    seq/test_deep_copy.cpp
    ${SEQ_OPT_GEN_DIR}/Rec5.cpp
    ${CHOICE_GEN_DIR}/HasAlt4.cpp
    ${CHOICE_GEN_DIR}/Alt4.cpp
    ${CHOICE_GEN_DIR}/MyByte.cpp
    ${CHOICE_GEN_DIR}/MyStr.cpp
)
# Both gen dirs define MyByte/MyStr — include only one set (.cpp) to avoid ODR.
# SEQ_OPT_GEN_DIR listed second so its headers are found after CHOICE_GEN_DIR.
target_include_directories(test_deep_copy PRIVATE ${CHOICE_GEN_DIR} ${SEQ_OPT_GEN_DIR})
target_link_libraries(test_deep_copy PRIVATE asn1cpp_runtime)
add_dependencies(test_deep_copy gen_choice_test)
add_dependencies(test_deep_copy gen_seq_opt_test)
add_test(NAME deep_copy COMMAND test_deep_copy)

# ---- Constrained INTEGER types ----------------------------------------------
set(INT_RANGE_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_int_range_test)
add_custom_command(
    OUTPUT  ${INT_RANGE_GEN_DIR}/HasBit1.hpp   ${INT_RANGE_GEN_DIR}/HasBit1.cpp
            ${INT_RANGE_GEN_DIR}/HasByte.hpp   ${INT_RANGE_GEN_DIR}/HasByte.cpp
            ${INT_RANGE_GEN_DIR}/HasSigned.hpp ${INT_RANGE_GEN_DIR}/HasSigned.cpp
            ${INT_RANGE_GEN_DIR}/HasNarrow.hpp ${INT_RANGE_GEN_DIR}/HasNarrow.cpp
            ${INT_RANGE_GEN_DIR}/HasWord.hpp   ${INT_RANGE_GEN_DIR}/HasWord.cpp
            ${INT_RANGE_GEN_DIR}/MyBit1.hpp    ${INT_RANGE_GEN_DIR}/MyBit1.cpp
            ${INT_RANGE_GEN_DIR}/MyByte.hpp    ${INT_RANGE_GEN_DIR}/MyByte.cpp
            ${INT_RANGE_GEN_DIR}/MySigned.hpp  ${INT_RANGE_GEN_DIR}/MySigned.cpp
            ${INT_RANGE_GEN_DIR}/MyNarrow.hpp  ${INT_RANGE_GEN_DIR}/MyNarrow.cpp
            ${INT_RANGE_GEN_DIR}/MyWord.hpp    ${INT_RANGE_GEN_DIR}/MyWord.cpp
    COMMAND ${CMAKE_COMMAND} -E make_directory ${INT_RANGE_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/int_range_test.asn1
                                   -o ${INT_RANGE_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/int_range_test.asn1
    COMMENT "Generating C++ from int_range_test.asn1"
)
add_executable(test_int_range
    seq/test_int_range.cpp
    ${INT_RANGE_GEN_DIR}/HasBit1.cpp
    ${INT_RANGE_GEN_DIR}/HasByte.cpp
    ${INT_RANGE_GEN_DIR}/HasSigned.cpp
    ${INT_RANGE_GEN_DIR}/HasNarrow.cpp
    ${INT_RANGE_GEN_DIR}/HasWord.cpp
    ${INT_RANGE_GEN_DIR}/MyBit1.cpp
    ${INT_RANGE_GEN_DIR}/MyByte.cpp
    ${INT_RANGE_GEN_DIR}/MySigned.cpp
    ${INT_RANGE_GEN_DIR}/MyNarrow.cpp
    ${INT_RANGE_GEN_DIR}/MyWord.cpp
)
target_include_directories(test_int_range PRIVATE ${INT_RANGE_GEN_DIR})
target_link_libraries(test_int_range PRIVATE asn1cpp_runtime)
add_test(NAME int_range COMMAND test_int_range)

# ---- Name collision: two modules define same type name ----------------------
set(COLLISION_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_collision_test)
add_custom_command(
    OUTPUT  ${COLLISION_GEN_DIR}/CollisionModAStatus.hpp  ${COLLISION_GEN_DIR}/CollisionModAStatus.cpp
            ${COLLISION_GEN_DIR}/CollisionModAWrapper.hpp ${COLLISION_GEN_DIR}/CollisionModAWrapper.cpp
            ${COLLISION_GEN_DIR}/CollisionModBStatus.hpp  ${COLLISION_GEN_DIR}/CollisionModBStatus.cpp
            ${COLLISION_GEN_DIR}/CollisionModBWrapper.hpp ${COLLISION_GEN_DIR}/CollisionModBWrapper.cpp
    COMMAND ${CMAKE_COMMAND} -E make_directory ${COLLISION_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/collision_test.asn1
                                   -o ${COLLISION_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/collision_test.asn1
    COMMENT "Generating C++ from collision_test.asn1"
)
add_executable(test_collision
    seq/test_collision.cpp
    ${COLLISION_GEN_DIR}/CollisionModAStatus.cpp
    ${COLLISION_GEN_DIR}/CollisionModAWrapper.cpp
    ${COLLISION_GEN_DIR}/CollisionModBStatus.cpp
    ${COLLISION_GEN_DIR}/CollisionModBWrapper.cpp
)
target_include_directories(test_collision PRIVATE ${COLLISION_GEN_DIR})
target_link_libraries(test_collision PRIVATE asn1cpp_runtime)
add_test(NAME collision COMMAND test_collision)

# ---- Cross-module IMPORTS ---------------------------------------------------
set(IMPORTS_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_imports_test)
add_custom_command(
    OUTPUT  ${IMPORTS_GEN_DIR}/ZipCode.hpp ${IMPORTS_GEN_DIR}/ZipCode.cpp
            ${IMPORTS_GEN_DIR}/Address.hpp ${IMPORTS_GEN_DIR}/Address.cpp
            ${IMPORTS_GEN_DIR}/Person.hpp  ${IMPORTS_GEN_DIR}/Person.cpp
    COMMAND ${CMAKE_COMMAND} -E make_directory ${IMPORTS_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/imports_test.asn1
                                   -o ${IMPORTS_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/imports_test.asn1
    COMMENT "Generating C++ from imports_test.asn1"
)
add_executable(test_imports
    seq/test_imports.cpp
    ${IMPORTS_GEN_DIR}/ZipCode.cpp
    ${IMPORTS_GEN_DIR}/Address.cpp
    ${IMPORTS_GEN_DIR}/Person.cpp
)
target_include_directories(test_imports PRIVATE ${IMPORTS_GEN_DIR})
target_link_libraries(test_imports PRIVATE asn1cpp_runtime)
add_test(NAME imports COMMAND test_imports)

# ---- Parser conformance: asn1c test suite -----------------------------------
# Runs run_parser_tests.py against all *-OK/-NP/-SE.asn1 files imported from
# the asn1c compiler test suite. Pass --asn1c when WITH_ASN1C_XVAL is ON.
#
# Known failures are maintained in parser_known_failures.txt (one basename per
# line; lines starting with '#' are comments).  CMakeLists and validate_parser.py
# both read the same file, so the list cannot drift between the two.
file(STRINGS ${CMAKE_CURRENT_SOURCE_DIR}/parser_known_failures.txt _parser_known_failures
     REGEX "^[^#]")

set(_parser_test_args
    ${CMAKE_CURRENT_SOURCE_DIR}/run_parser_tests.py
    --asn1cpp $<TARGET_FILE:asn1cpp>
    --test-dir ${CMAKE_CURRENT_SOURCE_DIR}/tests-asn1c-compiler
)
if(_parser_known_failures)
    list(APPEND _parser_test_args --known-failures ${_parser_known_failures})
endif()

if(WITH_ASN1C_XVAL)
    list(APPEND _parser_test_args --asn1c ${ASN1C_EXECUTABLE})
endif()
add_test(
    NAME parser_conformance
    COMMAND ${Python3_EXECUTABLE} ${_parser_test_args}
)
set_tests_properties(parser_conformance PROPERTIES
    TIMEOUT 120
)

# ---- Validation hook coverage ---------------------------------------------
# Built only when validation infrastructure is enabled at compile time.
if(ASN1CPP_VALIDATE AND ASN1CPP_VALIDATE_ON_ENCODE)
    set(VALIDATE_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_validate_test)
    set(VALIDATE_TYPES
        ByteCount Code Color FixedBlob FlagsByte FlagsRange
        HexDigit MidBlob MidList Name NegRange
        PercentInt PositiveInt ShortList SignedSmall Tariff
        TinyBlob Token Visi Vowels WideUnsigned YesNo
        Umlauts Pair Caps Quad
        HasUmlauts HasPair HasCaps HasQuad
        HasByteCount HasCode HasColor HasFixed HasFlagsByte HasFlagsRange
        HasHex HasMid HasMidList HasName HasNeg
        HasPct HasPos HasShortList HasSigned HasTariff
        HasTiny HasToken HasVisi HasVowels HasWide HasYesNo
        HasNumList HasNumListV
        PickAlt PickAltList HasPick Picks
    )
    set(_validate_outputs)
    foreach(t IN LISTS VALIDATE_TYPES)
        list(APPEND _validate_outputs
            ${VALIDATE_GEN_DIR}/${t}.hpp
            ${VALIDATE_GEN_DIR}/${t}.cpp)
    endforeach()
    add_custom_command(
        OUTPUT  ${VALIDATE_GEN_DIR}/.stamp
        COMMAND ${CMAKE_COMMAND} -E make_directory ${VALIDATE_GEN_DIR}
        COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/validate_test.asn1
                                       -o ${VALIDATE_GEN_DIR}
        COMMAND ${CMAKE_COMMAND} -E touch ${VALIDATE_GEN_DIR}/.stamp
        BYPRODUCTS ${_validate_outputs}
        DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/validate_test.asn1
        COMMENT "Generating C++ from validate_test.asn1"
    )
    add_custom_target(gen_validate_test DEPENDS ${VALIDATE_GEN_DIR}/.stamp)
    set(_validate_cpps)
    foreach(t IN LISTS VALIDATE_TYPES)
        list(APPEND _validate_cpps ${VALIDATE_GEN_DIR}/${t}.cpp)
    endforeach()
    add_executable(test_validate
        seq/test_validate.cpp
        ${_validate_cpps}
    )
    target_include_directories(test_validate PRIVATE ${VALIDATE_GEN_DIR})
    target_link_libraries(test_validate PRIVATE asn1cpp_runtime)
    add_dependencies(test_validate gen_validate_test)
    add_test(NAME validate_hooks COMMAND test_validate)
    # Generated constraint tables must be constant-initialized: no initializer
    # may copy fields out of another descriptor (static initialization order).
    add_test(NAME codegen_static_init
        COMMAND ${CMAKE_COMMAND} -DGEN_ROOT=${CMAKE_CURRENT_BINARY_DIR}
                -P ${CMAKE_CURRENT_SOURCE_DIR}/cmake/check_static_init.cmake)

    add_executable(test_jer_validate
        jer/test_jer_validate.cpp
        ${_validate_cpps}
    )
    target_include_directories(test_jer_validate PRIVATE ${VALIDATE_GEN_DIR})
    target_link_libraries(test_jer_validate PRIVATE asn1cpp_runtime)
    add_dependencies(test_jer_validate gen_validate_test)
    add_test(NAME jer_validate COMMAND test_jer_validate)
    set_tests_properties(jer_validate PROPERTIES LABELS "jer")

    add_executable(test_xer_validate
        seq/test_xer_validate.cpp
        ${_validate_cpps}
    )
    target_include_directories(test_xer_validate PRIVATE ${VALIDATE_GEN_DIR})
    target_link_libraries(test_xer_validate PRIVATE asn1cpp_runtime)
    add_dependencies(test_xer_validate gen_validate_test)
    add_test(NAME xer_validate COMMAND test_xer_validate)
    set_tests_properties(xer_validate PROPERTIES LABELS "xer")
endif()

# ---- XER codec coverage: ENUMERATED + ANY ----------------------------------
set(XER_CODEC_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_xer_codec_test)
add_custom_command(
    OUTPUT  ${XER_CODEC_GEN_DIR}/Direction.hpp    ${XER_CODEC_GEN_DIR}/Direction.cpp
            ${XER_CODEC_GEN_DIR}/HasDirection.hpp ${XER_CODEC_GEN_DIR}/HasDirection.cpp
            ${XER_CODEC_GEN_DIR}/HasAny.hpp       ${XER_CODEC_GEN_DIR}/HasAny.cpp
            ${XER_CODEC_GEN_DIR}/Opaque.hpp       ${XER_CODEC_GEN_DIR}/Opaque.cpp
    COMMAND ${CMAKE_COMMAND} -E make_directory ${XER_CODEC_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/xer_codec_test.asn1
                                   -o ${XER_CODEC_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/xer_codec_test.asn1
    COMMENT "Generating C++ from xer_codec_test.asn1"
)
add_executable(test_xer_codec
    seq/test_xer_codec.cpp
    ${XER_CODEC_GEN_DIR}/Direction.cpp
    ${XER_CODEC_GEN_DIR}/HasDirection.cpp
    ${XER_CODEC_GEN_DIR}/HasAny.cpp
    ${XER_CODEC_GEN_DIR}/Opaque.cpp
)
target_include_directories(test_xer_codec PRIVATE ${XER_CODEC_GEN_DIR})
target_link_libraries(test_xer_codec PRIVATE asn1cpp_runtime)
add_test(NAME xer_codec COMMAND test_xer_codec)

# ---- asn1c BER vector suite: data-62 (62-any-OK.asn1) ----------------------
# Mirrors asn1c check-62.c: decode 32 BER files, re-encode, compare.
# Covers: CHOICE of SEQUENCE/tagged-SEQUENCE/tagged-CHOICE, ANY member,
# optional members, indefinite-length, IMPLICIT outer tags, extension marker.
# 5 -B files are skipped (ANY inner-TLV leniency — see test source).
set(BER_VEC_62_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_ber_vectors_62)
set(BER_VEC_62_TYPES T T1_ext T2 T2M3 T3 T4)
set(_bv62_outputs)
foreach(t IN LISTS BER_VEC_62_TYPES)
    list(APPEND _bv62_outputs ${BER_VEC_62_GEN_DIR}/${t}.hpp ${BER_VEC_62_GEN_DIR}/${t}.cpp)
endforeach()
add_custom_command(
    OUTPUT  ${BER_VEC_62_GEN_DIR}/.stamp
    COMMAND ${CMAKE_COMMAND} -E make_directory ${BER_VEC_62_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp>
            ${CMAKE_CURRENT_SOURCE_DIR}/tests-asn1c-compiler/62-any-OK.asn1
            -o ${BER_VEC_62_GEN_DIR}
    COMMAND ${CMAKE_COMMAND} -E touch ${BER_VEC_62_GEN_DIR}/.stamp
    BYPRODUCTS ${_bv62_outputs}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/tests-asn1c-compiler/62-any-OK.asn1
    COMMENT "Generating C++ from 62-any-OK.asn1"
)
add_custom_target(gen_ber_vectors_62 DEPENDS ${BER_VEC_62_GEN_DIR}/.stamp)
set(_bv62_cpps)
foreach(t IN LISTS BER_VEC_62_TYPES)
    list(APPEND _bv62_cpps ${BER_VEC_62_GEN_DIR}/${t}.cpp)
endforeach()
add_executable(test_ber_vectors_62
    seq/test_ber_vectors_62.cpp
    ${_bv62_cpps}
)
target_include_directories(test_ber_vectors_62 PRIVATE ${BER_VEC_62_GEN_DIR})
target_link_libraries(test_ber_vectors_62 PRIVATE asn1cpp_runtime)
add_dependencies(test_ber_vectors_62 gen_ber_vectors_62)
add_test(NAME ber_vectors_62 COMMAND test_ber_vectors_62
    ${CMAKE_CURRENT_SOURCE_DIR}/tests-c-compiler/data-62)
set_tests_properties(ber_vectors_62 PROPERTIES TIMEOUT 30)

# ---- asn1c XER vector suite: data-70 (70-xer-test-OK.asn1) -----------------
# Mirrors asn1c check-70.c: XER decode → BER encode → BER decode → XER encode.
# (none)/-E: round-trip output must equal input (whitespace-stripped).
# -B: XER decode must fail (broken input).
# -D/-X: round-trip succeeds; output may differ from input.
set(XER_VEC_70_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_xer_vectors_70)
set(XER_VEC_70_TYPES
    PDU Sequence Set ExtensibleSet ExtensibleSetEnum
    ExtensibleSequence ExtensibleSequence2
    SetOfNULL SetOfREAL SetOfEnums SetOfEnumsEnum
    NamedSetOfNULL NamedSetOfREAL NamedSetOfEnums NamedSetOfEnumsName
    SequenceOf SeqOfZuka
    SetOfChoice NamedSetOfChoice SimpleChoice
)
set(_xv70_outputs)
foreach(t IN LISTS XER_VEC_70_TYPES)
    list(APPEND _xv70_outputs ${XER_VEC_70_GEN_DIR}/${t}.hpp ${XER_VEC_70_GEN_DIR}/${t}.cpp)
endforeach()
add_custom_command(
    OUTPUT  ${XER_VEC_70_GEN_DIR}/.stamp
    COMMAND ${CMAKE_COMMAND} -E make_directory ${XER_VEC_70_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp>
            ${CMAKE_CURRENT_SOURCE_DIR}/tests-asn1c-compiler/70-xer-test-OK.asn1
            -o ${XER_VEC_70_GEN_DIR}
    COMMAND ${CMAKE_COMMAND} -E touch ${XER_VEC_70_GEN_DIR}/.stamp
    BYPRODUCTS ${_xv70_outputs}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/tests-asn1c-compiler/70-xer-test-OK.asn1
    COMMENT "Generating C++ from 70-xer-test-OK.asn1"
)
add_custom_target(gen_xer_vectors_70 DEPENDS ${XER_VEC_70_GEN_DIR}/.stamp)
set(_xv70_cpps)
foreach(t IN LISTS XER_VEC_70_TYPES)
    list(APPEND _xv70_cpps ${XER_VEC_70_GEN_DIR}/${t}.cpp)
endforeach()
add_executable(test_xer_vectors_70
    seq/test_xer_vectors_70.cpp
    ${_xv70_cpps}
)
target_include_directories(test_xer_vectors_70 PRIVATE ${XER_VEC_70_GEN_DIR})
target_link_libraries(test_xer_vectors_70 PRIVATE asn1cpp_runtime)
add_dependencies(test_xer_vectors_70 gen_xer_vectors_70)
add_test(NAME xer_vectors_70 COMMAND test_xer_vectors_70
    ${CMAKE_CURRENT_SOURCE_DIR}/tests-c-compiler/data-70)
set_tests_properties(xer_vectors_70 PROPERTIES TIMEOUT 30)

# ---- asn1c PER vector suite: data-119 (119-per-strings-OK.asn1) -------------
# Mirrors asn1c check-119.c: XER decode → UPER encode → UPER decode → XER encode;
# then each non -P input's UPER against asn1c's (vectors/per_strings_119.vectors).
# (none): round-trip output must equal input (whitespace-stripped).
# -P: PER-incompatible (constraint violations); skipped — see KNOWN_SKIP in test file.
set(XER_VEC_119_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_xer_vectors_119)
add_custom_command(
    OUTPUT  ${XER_VEC_119_GEN_DIR}/PDU.hpp    ${XER_VEC_119_GEN_DIR}/PDU.cpp
            ${XER_VEC_119_GEN_DIR}/PDUMany.hpp ${XER_VEC_119_GEN_DIR}/PDUMany.cpp
    COMMAND ${CMAKE_COMMAND} -E make_directory ${XER_VEC_119_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp>
            ${CMAKE_CURRENT_SOURCE_DIR}/tests-asn1c-compiler/119-per-strings-OK.asn1
            -o ${XER_VEC_119_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/tests-asn1c-compiler/119-per-strings-OK.asn1
    COMMENT "Generating C++ from 119-per-strings-OK.asn1"
)
add_executable(test_xer_vectors_119
    seq/test_xer_vectors_119.cpp
    ${XER_VEC_119_GEN_DIR}/PDU.cpp
    ${XER_VEC_119_GEN_DIR}/PDUMany.cpp
)
target_include_directories(test_xer_vectors_119 PRIVATE ${XER_VEC_119_GEN_DIR})
target_link_libraries(test_xer_vectors_119 PRIVATE asn1cpp_runtime)
add_test(NAME xer_vectors_119 COMMAND test_xer_vectors_119
    ${CMAKE_CURRENT_SOURCE_DIR}/tests-c-compiler/data-119
    ${CMAKE_CURRENT_SOURCE_DIR}/vectors/per_strings_119.vectors)
set_tests_properties(xer_vectors_119 PROPERTIES TIMEOUT 30)

# ---- Constructed-form strings (X.690 §8.6.4, §8.7.3, §8.23.6; CER §9.2) ------
# Each row of vectors/constructed_strings_test.vectors: BER with constructed
# strings (asn1c CER or an X.690 example) must decode to the value of asn1c's
# DER and re-encode to that DER; see tests/vectors/make_constructed_vectors.py.
set(CONSTRUCTED_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_constructed_strings)
set(CONSTRUCTED_TYPES Tagged Plain Bits Name Wrapped Opt OptSet Label Stamp Octets Lab LabChoice Outer
    CtxChoice NestChoice MixChoice Num When Inner Holder)
set(_cs_outputs)
set(_cs_sources)
foreach(t IN LISTS CONSTRUCTED_TYPES)
    list(APPEND _cs_outputs ${CONSTRUCTED_GEN_DIR}/${t}.hpp ${CONSTRUCTED_GEN_DIR}/${t}.cpp)
    list(APPEND _cs_sources ${CONSTRUCTED_GEN_DIR}/${t}.cpp)
endforeach()
add_custom_command(
    OUTPUT  ${_cs_outputs}
    COMMAND ${CMAKE_COMMAND} -E make_directory ${CONSTRUCTED_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp>
            ${CMAKE_CURRENT_SOURCE_DIR}/asn1/constructed_strings_test.asn1
            -o ${CONSTRUCTED_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/constructed_strings_test.asn1
    COMMENT "Generating C++ from constructed_strings_test.asn1"
)
add_executable(test_constructed_strings seq/test_constructed_strings.cpp ${_cs_sources})
target_include_directories(test_constructed_strings PRIVATE ${CONSTRUCTED_GEN_DIR})
target_link_libraries(test_constructed_strings PRIVATE asn1cpp_runtime)
add_test(NAME constructed_strings COMMAND test_constructed_strings
    ${CMAKE_CURRENT_SOURCE_DIR}/vectors/constructed_strings_test.vectors)
set_tests_properties(constructed_strings PROPERTIES TIMEOUT 30)

# ---- asn1c PER vector suite: data-126 (126-per-extensions-OK.asn1) ----------
# Mirrors asn1c check-126.-gen-UPER.c: XER decode → UPER encode → binary compare
# → UPER decode → XER re-encode compare.
# (none): binary must equal .out; XER round-trip must equal .in.
# -C: binary may differ (schema-version delta); XER round-trip must equal .in.
# -P: UPER decode of .out must fail; our own round-trip must succeed.
# -X: binary must equal .out; XER round-trip must differ from .in.
set(XER_VEC_126_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_xer_vectors_126)
add_custom_command(
    OUTPUT  ${XER_VEC_126_GEN_DIR}/PDU.hpp    ${XER_VEC_126_GEN_DIR}/PDU.cpp
            ${XER_VEC_126_GEN_DIR}/PDU_2.hpp  ${XER_VEC_126_GEN_DIR}/PDU_2.cpp
            ${XER_VEC_126_GEN_DIR}/Singleton.hpp ${XER_VEC_126_GEN_DIR}/Singleton.cpp
    COMMAND ${CMAKE_COMMAND} -E make_directory ${XER_VEC_126_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp>
            ${CMAKE_CURRENT_SOURCE_DIR}/tests-asn1c-compiler/126-per-extensions-OK.asn1
            -o ${XER_VEC_126_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/tests-asn1c-compiler/126-per-extensions-OK.asn1
    COMMENT "Generating C++ from 126-per-extensions-OK.asn1"
)
add_executable(test_xer_vectors_126
    seq/test_xer_vectors_126.cpp
    ${XER_VEC_126_GEN_DIR}/PDU.cpp
    ${XER_VEC_126_GEN_DIR}/PDU_2.cpp
    ${XER_VEC_126_GEN_DIR}/Singleton.cpp
)
target_include_directories(test_xer_vectors_126 PRIVATE ${XER_VEC_126_GEN_DIR})
target_link_libraries(test_xer_vectors_126 PRIVATE asn1cpp_runtime)
add_test(NAME xer_vectors_126 COMMAND test_xer_vectors_126
    ${CMAKE_CURRENT_SOURCE_DIR}/tests-c-compiler/data-126)
set_tests_properties(xer_vectors_126 PROPERTIES TIMEOUT 30)

# ---- asn1c XER vector suite: data-202 (202-XIOTCertificate-OK.asn1) --------
# Single vector s1.xer: X.509-style certificate with BIT STRING in hex XER format.
# Verifies XER decode, field values, and BER round-trip.
set(XER_VEC_202_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_xer_vectors_202)
set(XER_VEC_202_TYPES
    AlgorithmIdentifier Certificate CommonName DistinguishedName
    Extension Extensions Name SignatureIdentifier SubjectPublicKeyInfo
    TBSCertificate Validity
    ansi_X9_62 ecdsa_with_SHA256 id_at_commonName id_ecPublicKey prime256v1
)
set(_xv202_outputs)
foreach(t IN LISTS XER_VEC_202_TYPES)
    list(APPEND _xv202_outputs ${XER_VEC_202_GEN_DIR}/${t}.hpp ${XER_VEC_202_GEN_DIR}/${t}.cpp)
endforeach()
add_custom_command(
    OUTPUT  ${_xv202_outputs}
    COMMAND ${CMAKE_COMMAND} -E make_directory ${XER_VEC_202_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp>
            ${CMAKE_CURRENT_SOURCE_DIR}/tests-asn1c-compiler/202-XIOTCertificate-OK.asn1
            -o ${XER_VEC_202_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/tests-asn1c-compiler/202-XIOTCertificate-OK.asn1
    COMMENT "Generating C++ from 202-XIOTCertificate-OK.asn1"
)
set(_xv202_cpps)
foreach(t IN LISTS XER_VEC_202_TYPES)
    list(APPEND _xv202_cpps ${XER_VEC_202_GEN_DIR}/${t}.cpp)
endforeach()
add_executable(test_xer_vectors_202
    seq/test_xer_vectors_202.cpp
    ${_xv202_cpps}
)
target_include_directories(test_xer_vectors_202 PRIVATE ${XER_VEC_202_GEN_DIR})
target_link_libraries(test_xer_vectors_202 PRIVATE asn1cpp_runtime)
add_test(NAME xer_vectors_202 COMMAND test_xer_vectors_202
    ${CMAKE_CURRENT_SOURCE_DIR}/tests-c-compiler/data-202)
set_tests_properties(xer_vectors_202 PROPERTIES TIMEOUT 30)

# ---- PER extension members (issue #13) ------------------------------------
# Verifies SEQUENCE and CHOICE extension member encode/decode in UPER:
#   root-only (ext flag=0), one extension present, both present, CHOICE ext alt.
# Cross-validated against asn1c converter during development.
set(PER_EXT_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_per_ext_test)
set(PER_EXT_TYPES SeqWithExt ChoiceWithExt InnerSeq SeqDeepExt SeqDeepExtRootOnly BigExtEnum)
set(_pe_outputs)
foreach(t IN LISTS PER_EXT_TYPES)
    list(APPEND _pe_outputs ${PER_EXT_GEN_DIR}/${t}.hpp ${PER_EXT_GEN_DIR}/${t}.cpp)
endforeach()
add_custom_command(
    OUTPUT  ${_pe_outputs}
    COMMAND ${CMAKE_COMMAND} -E make_directory ${PER_EXT_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp>
            ${CMAKE_CURRENT_SOURCE_DIR}/asn1/per_ext_test.asn1
            -o ${PER_EXT_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/per_ext_test.asn1
    COMMENT "Generating C++ from per_ext_test.asn1"
)
set(_pe_cpps)
foreach(t IN LISTS PER_EXT_TYPES)
    list(APPEND _pe_cpps ${PER_EXT_GEN_DIR}/${t}.cpp)
endforeach()
add_executable(test_per_ext seq/test_per_ext.cpp ${_pe_cpps})
target_include_directories(test_per_ext PRIVATE ${PER_EXT_GEN_DIR})
target_link_libraries(test_per_ext PRIVATE asn1cpp_runtime)
add_test(NAME per_ext COMMAND test_per_ext)
set_tests_properties(per_ext PROPERTIES TIMEOUT 30)

# ---- SET component order (X.680 §8.6, X.690 §8.11.2/§10.3, X.691 §20) -------
# per_set_order_test.asn1 declares SET components out of tag order: BER
# decode must accept any order, BER and PER encode the canonical order.
# Expected bytes are asn1c's DER / UPER output (see seq/test_set_order.cpp).
set(SET_ORDER_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_set_order_test)
add_custom_command(
    OUTPUT  ${SET_ORDER_GEN_DIR}/Rec.hpp ${SET_ORDER_GEN_DIR}/Rec.cpp
    COMMAND ${CMAKE_COMMAND} -E make_directory ${SET_ORDER_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp>
            ${CMAKE_CURRENT_SOURCE_DIR}/asn1/per_set_order_test.asn1
            -o ${SET_ORDER_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/per_set_order_test.asn1
    COMMENT "Generating C++ from per_set_order_test.asn1"
)
add_executable(test_set_order seq/test_set_order.cpp ${SET_ORDER_GEN_DIR}/Rec.cpp)
target_include_directories(test_set_order PRIVATE ${SET_ORDER_GEN_DIR})
target_link_libraries(test_set_order PRIVATE asn1cpp_runtime)
add_test(NAME set_order COMMAND test_set_order)
set_tests_properties(set_order PROPERTIES TIMEOUT 30)

# ---- Wide INTEGER ranges in PER (X.691 §11.5.6, §11.8) ----------------------
# per_int64_bounds_test.asn1: 2^64-value ranges (0..2^64-1, -2^63..2^63-1),
# a 2^33-value range and an unconstrained INTEGER (see per/test_per_int64_bounds.cpp).
set(INT64B_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_per_int64_bounds_test)
add_custom_command(
    OUTPUT  ${INT64B_GEN_DIR}/U64Rec.cpp ${INT64B_GEN_DIR}/S64Rec.cpp
            ${INT64B_GEN_DIR}/S33Rec.cpp ${INT64B_GEN_DIR}/UncRec.cpp
    COMMAND ${CMAKE_COMMAND} -E make_directory ${INT64B_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp>
            ${CMAKE_CURRENT_SOURCE_DIR}/asn1/per_int64_bounds_test.asn1
            -o ${INT64B_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/per_int64_bounds_test.asn1
    COMMENT "Generating C++ from per_int64_bounds_test.asn1"
)
add_executable(test_per_int64_bounds per/test_per_int64_bounds.cpp
               ${INT64B_GEN_DIR}/U64Rec.cpp ${INT64B_GEN_DIR}/S64Rec.cpp
               ${INT64B_GEN_DIR}/S33Rec.cpp ${INT64B_GEN_DIR}/UncRec.cpp)
target_include_directories(test_per_int64_bounds PRIVATE ${INT64B_GEN_DIR})
target_link_libraries(test_per_int64_bounds PRIVATE asn1cpp_runtime)
add_test(NAME per_int64_bounds COMMAND test_per_int64_bounds)
set_tests_properties(per_int64_bounds PROPERTIES TIMEOUT 30)

# ---- INT64_MIN in generated C++ ---------------------------------------------
# int64_min_literal_test.asn1: -2^63 as a value-range bound, DEFAULT, ENUMERATED
# value and named number (see per/test_int64_min_literal.cpp). The generated
# files are also compiled with clang when it is installed: gcc accepts the bare
# token -9223372036854775808 with a warning, clang rejects it as narrowing.
set(INT64MIN_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_int64_min_literal_test)
set(INT64MIN_GEN_SRCS ${INT64MIN_GEN_DIR}/LowRange.cpp ${INT64MIN_GEN_DIR}/Named.cpp
                      ${INT64MIN_GEN_DIR}/MinEnum.cpp ${INT64MIN_GEN_DIR}/MinRec.cpp)
add_custom_command(
    OUTPUT  ${INT64MIN_GEN_SRCS}
    COMMAND ${CMAKE_COMMAND} -E make_directory ${INT64MIN_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp>
            ${CMAKE_CURRENT_SOURCE_DIR}/asn1/int64_min_literal_test.asn1
            -o ${INT64MIN_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/int64_min_literal_test.asn1
    COMMENT "Generating C++ from int64_min_literal_test.asn1"
)
add_executable(test_int64_min_literal per/test_int64_min_literal.cpp ${INT64MIN_GEN_SRCS})
target_include_directories(test_int64_min_literal PRIVATE ${INT64MIN_GEN_DIR})
target_link_libraries(test_int64_min_literal PRIVATE asn1cpp_runtime)
add_test(NAME int64_min_literal COMMAND test_int64_min_literal)
set_tests_properties(int64_min_literal PROPERTIES TIMEOUT 30)

find_program(CLANGXX_EXECUTABLE NAMES clang++)
if(CLANGXX_EXECUTABLE)
    add_test(NAME int64_min_literal_clang
             COMMAND ${CLANGXX_EXECUTABLE} -std=c++20 -fsyntax-only
                     -Werror=ambiguous-reversed-operator
                     -I${CMAKE_SOURCE_DIR}/runtime/include -I${INT64MIN_GEN_DIR}
                     ${INT64MIN_GEN_SRCS} ${CMAKE_CURRENT_SOURCE_DIR}/per/test_int64_min_literal.cpp)
    set_tests_properties(int64_min_literal_clang PROPERTIES TIMEOUT 120)
endif()

# ---- BIT STRING with a NamedBitList in PER (X.691 §15.2, §15.3) -------------
# per_named_bits_test.asn1: trailing 0 bits removed, padded to the SIZE lower
# bound, for inline members, named types and an alias (see per/test_per_named_bits.cpp).
set(NAMEDBITS_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_per_named_bits_test)
add_custom_command(
    OUTPUT  ${NAMEDBITS_GEN_DIR}/NamedBitsRec.cpp ${NAMEDBITS_GEN_DIR}/Flags.cpp
            ${NAMEDBITS_GEN_DIR}/SizedFlags.cpp
    COMMAND ${CMAKE_COMMAND} -E make_directory ${NAMEDBITS_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp>
            ${CMAKE_CURRENT_SOURCE_DIR}/asn1/per_named_bits_test.asn1
            -o ${NAMEDBITS_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/per_named_bits_test.asn1
    COMMENT "Generating C++ from per_named_bits_test.asn1"
)
add_executable(test_per_named_bits per/test_per_named_bits.cpp
               ${NAMEDBITS_GEN_DIR}/NamedBitsRec.cpp ${NAMEDBITS_GEN_DIR}/Flags.cpp
               ${NAMEDBITS_GEN_DIR}/SizedFlags.cpp)
target_include_directories(test_per_named_bits PRIVATE ${NAMEDBITS_GEN_DIR})
target_link_libraries(test_per_named_bits PRIVATE asn1cpp_runtime)
add_test(NAME per_named_bits COMMAND test_per_named_bits)
set_tests_properties(per_named_bits PROPERTIES TIMEOUT 30)

# ---- SIZE on non-known-multiplier strings in PER (X.691 §10.3.18, §30.6) -----
# per_nkm_size_test.asn1 generated once per --per-nkm-size mode: strict
# (default), visible, and strict with per_nkm_size sidecar overrides (mixed).
# See per/test_per_nkm_size.cpp; Rust leg: rust/per_nkm_size.
set(_nkm_opts_strict "")
set(_nkm_opts_visible "--per-nkm-size=visible")
set(_nkm_opts_mixed "--container-config=${CMAKE_CURRENT_SOURCE_DIR}/asn1/per_nkm_size_mixed.json")
foreach(_nkm strict visible mixed)
    set(_nkm_dir ${CMAKE_CURRENT_BINARY_DIR}/gen_per_nkm_size_${_nkm})
    add_custom_command(
        OUTPUT  ${_nkm_dir}/Rec.cpp ${_nkm_dir}/Name.cpp
        COMMAND ${CMAKE_COMMAND} -E make_directory ${_nkm_dir}
        COMMAND $<TARGET_FILE:asn1cpp> ${_nkm_opts_${_nkm}}
                ${CMAKE_CURRENT_SOURCE_DIR}/asn1/per_nkm_size_test.asn1
                -o ${_nkm_dir}
        DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/per_nkm_size_test.asn1
                ${CMAKE_CURRENT_SOURCE_DIR}/asn1/per_nkm_size_mixed.json
        COMMENT "Generating C++ from per_nkm_size_test.asn1 (${_nkm})"
    )
    string(TOUPPER ${_nkm} _nkm_up)
    add_executable(test_per_nkm_size_${_nkm} per/test_per_nkm_size.cpp
                   ${_nkm_dir}/Rec.cpp ${_nkm_dir}/Name.cpp)
    target_compile_definitions(test_per_nkm_size_${_nkm} PRIVATE NKM_MODE_${_nkm_up})
    target_include_directories(test_per_nkm_size_${_nkm} PRIVATE ${_nkm_dir})
    target_link_libraries(test_per_nkm_size_${_nkm} PRIVATE asn1cpp_runtime)
    add_test(NAME per_nkm_size_${_nkm} COMMAND test_per_nkm_size_${_nkm})
    set_tests_properties(per_nkm_size_${_nkm} PROPERTIES TIMEOUT 30)
endforeach()

# ---- CHOICE extension alternative unknown to the receiver (X.691 §23.8) ------
set(CUE_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_choice_unknown_ext_test)
add_custom_command(
    OUTPUT  ${CUE_GEN_DIR}/.stamp
    COMMAND ${CMAKE_COMMAND} -E make_directory ${CUE_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp>
            ${CMAKE_CURRENT_SOURCE_DIR}/asn1/per_choice_unknown_ext_test.asn1
            -o ${CUE_GEN_DIR}
    COMMAND ${CMAKE_COMMAND} -E touch ${CUE_GEN_DIR}/.stamp
    BYPRODUCTS ${CUE_GEN_DIR}/MsgV1.hpp ${CUE_GEN_DIR}/MsgV1.cpp ${CUE_GEN_DIR}/MsgV2.hpp ${CUE_GEN_DIR}/MsgV2.cpp
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/per_choice_unknown_ext_test.asn1
    COMMENT "Generating C++ from per_choice_unknown_ext_test.asn1"
)
add_custom_target(gen_choice_unknown_ext_test DEPENDS ${CUE_GEN_DIR}/.stamp)
add_executable(test_choice_unknown_ext seq/test_choice_unknown_ext.cpp
               ${CUE_GEN_DIR}/MsgV1.cpp ${CUE_GEN_DIR}/MsgV2.cpp)
target_include_directories(test_choice_unknown_ext PRIVATE ${CUE_GEN_DIR})
target_link_libraries(test_choice_unknown_ext PRIVATE asn1cpp_runtime)
add_dependencies(test_choice_unknown_ext gen_choice_unknown_ext_test)
add_test(NAME choice_unknown_ext COMMAND test_choice_unknown_ext)
set_tests_properties(choice_unknown_ext PROPERTIES TIMEOUT 30)

# ---- Encode/decode failure reporting (no abort, every codec) ------------------
add_executable(test_encode_failure seq/test_encode_failure.cpp ${CUE_GEN_DIR}/MsgV1.cpp)
target_include_directories(test_encode_failure PRIVATE ${CUE_GEN_DIR})
target_link_libraries(test_encode_failure PRIVATE asn1cpp_runtime)
add_dependencies(test_encode_failure gen_choice_unknown_ext_test)
add_test(NAME encode_failure COMMAND test_encode_failure)
set_tests_properties(encode_failure PROPERTIES TIMEOUT 30)

# ---- SEQUENCE extension addition group (X.691 §18.9) ------------------------
set(EXTGRP_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_ext_group_test)
add_custom_command(
    OUTPUT  ${EXTGRP_GEN_DIR}/Rec.hpp ${EXTGRP_GEN_DIR}/Rec.cpp
    COMMAND ${CMAKE_COMMAND} -E make_directory ${EXTGRP_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp>
            ${CMAKE_CURRENT_SOURCE_DIR}/asn1/per_ext_group_test.asn1
            -o ${EXTGRP_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/per_ext_group_test.asn1
    COMMENT "Generating C++ from per_ext_group_test.asn1"
)
add_executable(test_ext_group seq/test_ext_group.cpp ${EXTGRP_GEN_DIR}/Rec.cpp)
target_include_directories(test_ext_group PRIVATE ${EXTGRP_GEN_DIR})
target_link_libraries(test_ext_group PRIVATE asn1cpp_runtime)
add_test(NAME ext_group COMMAND test_ext_group)
set_tests_properties(ext_group PROPERTIES TIMEOUT 30)

# ---- -fprefix namespace test (issue #16) ------------------------------------
# Verifies that -fprefix=<name> wraps generated types in namespace <name>.
# Uses per_ext_test.asn1 (already available) regenerated with -fprefix=testns.
# test_fprefix.cpp accesses types as testns::SeqWithExt to confirm the wrapper.
set(FPREFIX_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_fprefix_test)
set(FPREFIX_TYPES SeqWithExt ChoiceWithExt InnerSeq SeqDeepExt SeqDeepExtRootOnly)
set(_fp_outputs)
foreach(t IN LISTS FPREFIX_TYPES)
    list(APPEND _fp_outputs ${FPREFIX_GEN_DIR}/${t}.hpp ${FPREFIX_GEN_DIR}/${t}.cpp)
endforeach()
add_custom_command(
    OUTPUT  ${_fp_outputs}
    COMMAND ${CMAKE_COMMAND} -E make_directory ${FPREFIX_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp>
            ${CMAKE_CURRENT_SOURCE_DIR}/asn1/per_ext_test.asn1
            -fprefix=testns -o ${FPREFIX_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/per_ext_test.asn1
    COMMENT "Generating C++ from per_ext_test.asn1 with -fprefix=testns"
)
set(_fp_cpps)
foreach(t IN LISTS FPREFIX_TYPES)
    list(APPEND _fp_cpps ${FPREFIX_GEN_DIR}/${t}.cpp)
endforeach()
add_executable(test_fprefix seq/test_fprefix.cpp ${_fp_cpps})
target_include_directories(test_fprefix PRIVATE ${FPREFIX_GEN_DIR})
target_link_libraries(test_fprefix PRIVATE asn1cpp_runtime)
add_test(NAME fprefix COMMAND test_fprefix)
set_tests_properties(fprefix PROPERTIES TIMEOUT 30)

# ---- ns_recursive_seqof: self-referential SeqOf in namespace mode (issue #109) ---
# Regression for the bug where post-class deferred includes landed before the
# `namespace X {` opener instead of after `} // namespace X`.
set(NS_RECURSIVE_SEQOF_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_ns_recursive_seqof)
add_custom_command(
    OUTPUT  ${NS_RECURSIVE_SEQOF_GEN_DIR}/Tree.hpp
            ${NS_RECURSIVE_SEQOF_GEN_DIR}/Tree.cpp
            ${NS_RECURSIVE_SEQOF_GEN_DIR}/TreeChildren.hpp
            ${NS_RECURSIVE_SEQOF_GEN_DIR}/TreeChildren.cpp
    COMMAND ${CMAKE_COMMAND} -E make_directory ${NS_RECURSIVE_SEQOF_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp>
            ${CMAKE_CURRENT_SOURCE_DIR}/asn1/ns_recursive_seqof_test.asn1
            -fprefix=testns -o ${NS_RECURSIVE_SEQOF_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/ns_recursive_seqof_test.asn1
    COMMENT "Generating C++ from ns_recursive_seqof_test.asn1 with -fprefix=testns"
)
add_executable(test_ns_recursive_seqof
    seq/test_ns_recursive_seqof.cpp
    ${NS_RECURSIVE_SEQOF_GEN_DIR}/Tree.cpp
    ${NS_RECURSIVE_SEQOF_GEN_DIR}/TreeChildren.cpp
)
target_include_directories(test_ns_recursive_seqof PRIVATE ${NS_RECURSIVE_SEQOF_GEN_DIR})
target_link_libraries(test_ns_recursive_seqof PRIVATE asn1cpp_runtime)
add_test(NAME ns_recursive_seqof COMMAND test_ns_recursive_seqof)
set_tests_properties(ns_recursive_seqof PROPERTIES TIMEOUT 30)

# ---- BER fuzz (in-tree) ---------------------------------------------------
# Wire-level corruption sweep using BerCorruptor against the asn1cpp BER
# decoder. Self-contained — no asn1c dependency, no etsitools/ binaries.
set(FUZZ_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_fuzz_test)
set(FUZZ_TYPES Inner Pick Color Mode Bag BagItems)
set(_fuzz_outputs)
foreach(t IN LISTS FUZZ_TYPES)
    list(APPEND _fuzz_outputs
        ${FUZZ_GEN_DIR}/${t}.hpp
        ${FUZZ_GEN_DIR}/${t}.cpp)
endforeach()
add_custom_command(
    OUTPUT  ${_fuzz_outputs}
    COMMAND ${CMAKE_COMMAND} -E make_directory ${FUZZ_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/fuzz_test.asn1
                                   -o ${FUZZ_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/fuzz_test.asn1
    COMMENT "Generating C++ from fuzz_test.asn1"
)
set(_fuzz_cpps)
foreach(t IN LISTS FUZZ_TYPES)
    list(APPEND _fuzz_cpps ${FUZZ_GEN_DIR}/${t}.cpp)
endforeach()
add_executable(test_fuzz_ber
    seq/test_fuzz_ber.cpp
    ${_fuzz_cpps}
)
target_include_directories(test_fuzz_ber PRIVATE ${FUZZ_GEN_DIR})
target_link_libraries(test_fuzz_ber PRIVATE asn1cpp_runtime)
add_test(NAME fuzz_ber COMMAND test_fuzz_ber)
set_tests_properties(fuzz_ber PROPERTIES TIMEOUT 60)

# ---- BER/XER gap coverage tests -------------------------------------------
set(BER_GAPS_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_ber_gaps_test)
set(BER_GAPS_TYPES HasDefault HasOptChoice OuterChoice LeafChoice
                   HasExtChoice ExtChoice HasEnum SimpleEnum HasSeqOf HasSeqOfItems)
set(_bg_outputs)
foreach(t IN LISTS BER_GAPS_TYPES)
    list(APPEND _bg_outputs ${BER_GAPS_GEN_DIR}/${t}.hpp ${BER_GAPS_GEN_DIR}/${t}.cpp)
endforeach()
add_custom_command(
    OUTPUT  ${_bg_outputs}
    COMMAND ${CMAKE_COMMAND} -E make_directory ${BER_GAPS_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/ber_gaps_test.asn1
                                   -o ${BER_GAPS_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/ber_gaps_test.asn1
    COMMENT "Generating C++ from ber_gaps_test.asn1"
)
set(_bg_cpps)
foreach(t IN LISTS BER_GAPS_TYPES)
    list(APPEND _bg_cpps ${BER_GAPS_GEN_DIR}/${t}.cpp)
endforeach()
add_executable(test_ber_gaps
    seq/test_ber_gaps.cpp
    ${_bg_cpps}
)
target_include_directories(test_ber_gaps PRIVATE ${BER_GAPS_GEN_DIR})
target_link_libraries(test_ber_gaps PRIVATE asn1cpp_runtime)
add_test(NAME ber_gaps COMMAND test_ber_gaps)
set_tests_properties(ber_gaps PROPERTIES TIMEOUT 30)

# test_per_size_range — UPER SIZE range constraint rejection (issue #114)
set(PER_SIZE_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_per_size_range)
set(PER_SIZE_TYPES HasFixed HasRange14 HasRange8b HasRange1b HasFromSize HasFromSizeExt
                   MyFixed3 MyRange14 MyRange0_180 MyRange180_181 MyFromSize MyFromSizeExt)
set(_ps_outputs)
foreach(t IN LISTS PER_SIZE_TYPES)
    list(APPEND _ps_outputs ${PER_SIZE_GEN_DIR}/${t}.hpp ${PER_SIZE_GEN_DIR}/${t}.cpp)
endforeach()
add_custom_command(
    OUTPUT  ${_ps_outputs}
    COMMAND ${CMAKE_COMMAND} -E make_directory ${PER_SIZE_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/size_string_test.asn1
                                   -o ${PER_SIZE_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/size_string_test.asn1
    COMMENT "Generating C++ from size_string_test.asn1"
)
set(_ps_cpps)
foreach(t IN LISTS PER_SIZE_TYPES)
    list(APPEND _ps_cpps ${PER_SIZE_GEN_DIR}/${t}.cpp)
endforeach()
add_executable(test_per_size_range
    seq/test_per_size_range.cpp
    ${_ps_cpps}
)
target_include_directories(test_per_size_range PRIVATE ${PER_SIZE_GEN_DIR})
target_link_libraries(test_per_size_range PRIVATE asn1cpp_runtime)
add_test(NAME per_size_range COMMAND test_per_size_range)
set_tests_properties(per_size_range PROPERTIES TIMEOUT 30)

# test_set — SET and SET OF BER/XER round-trip (issue #23)
set(SET_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_set_test)
set(SET_TYPES Point Config IntSet Pair PairSet ExtPoint)
set(_st_outputs)
foreach(t IN LISTS SET_TYPES)
    list(APPEND _st_outputs ${SET_GEN_DIR}/${t}.hpp ${SET_GEN_DIR}/${t}.cpp)
endforeach()
add_custom_command(
    OUTPUT  ${_st_outputs}
    COMMAND ${CMAKE_COMMAND} -E make_directory ${SET_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/set_test.asn1
                                   -o ${SET_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/set_test.asn1
    COMMENT "Generating C++ from set_test.asn1"
)
set(_st_cpps)
foreach(t IN LISTS SET_TYPES)
    list(APPEND _st_cpps ${SET_GEN_DIR}/${t}.cpp)
endforeach()
add_executable(test_set
    seq/test_set.cpp
    ${_st_cpps}
)
target_include_directories(test_set PRIVATE ${SET_GEN_DIR})
target_link_libraries(test_set PRIVATE asn1cpp_runtime)
add_test(NAME set COMMAND test_set)
set_tests_properties(set PROPERTIES TIMEOUT 30)

# test_default — DEFAULT suppress/fill for INTEGER / BOOLEAN / ENUMERATED (issue #24)
set(DEFAULT_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_default_test)
set(DEFAULT_TYPES Primitive Config Mixed Level)
set(_df_outputs)
foreach(t IN LISTS DEFAULT_TYPES)
    list(APPEND _df_outputs ${DEFAULT_GEN_DIR}/${t}.hpp ${DEFAULT_GEN_DIR}/${t}.cpp)
endforeach()
add_custom_command(
    OUTPUT  ${_df_outputs}
    COMMAND ${CMAKE_COMMAND} -E make_directory ${DEFAULT_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/default_test.asn1
                                   -o ${DEFAULT_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/default_test.asn1
    COMMENT "Generating C++ from default_test.asn1"
)
set(_df_cpps)
foreach(t IN LISTS DEFAULT_TYPES)
    list(APPEND _df_cpps ${DEFAULT_GEN_DIR}/${t}.cpp)
endforeach()
add_executable(test_default
    seq/test_default.cpp
    ${_df_cpps}
)
target_include_directories(test_default PRIVATE ${DEFAULT_GEN_DIR})
target_link_libraries(test_default PRIVATE asn1cpp_runtime)
add_test(NAME default_values COMMAND test_default)
set_tests_properties(default_values PROPERTIES TIMEOUT 30)

# test_recursive — recursive type BER/XER round-trip (issue #25)
set(RECURSIVE_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_recursive_test)
set(RECURSIVE_TYPES Node Tree Even Odd)
set(_rt_outputs)
foreach(t IN LISTS RECURSIVE_TYPES)
    list(APPEND _rt_outputs ${RECURSIVE_GEN_DIR}/${t}.hpp ${RECURSIVE_GEN_DIR}/${t}.cpp)
endforeach()
add_custom_command(
    OUTPUT  ${_rt_outputs}
    COMMAND ${CMAKE_COMMAND} -E make_directory ${RECURSIVE_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/recursive_test.asn1
                                   -o ${RECURSIVE_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/recursive_test.asn1
    COMMENT "Generating C++ from recursive_test.asn1"
)
set(_rt_cpps)
foreach(t IN LISTS RECURSIVE_TYPES)
    list(APPEND _rt_cpps ${RECURSIVE_GEN_DIR}/${t}.cpp)
endforeach()
add_executable(test_recursive
    seq/test_recursive.cpp
    ${_rt_cpps}
)
target_include_directories(test_recursive PRIVATE ${RECURSIVE_GEN_DIR})
target_link_libraries(test_recursive PRIVATE asn1cpp_runtime)
add_test(NAME recursive COMMAND test_recursive)
set_tests_properties(recursive PROPERTIES TIMEOUT 30)

# test_cross_module_value — cross-module named-value constraint bounds resolved correctly (issue #89)
set(CROSS_MOD_VAL_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_cross_module_value_test)
set(CROSS_MOD_VAL_TYPES CountedField)
set(_cmv_outputs)
foreach(t IN LISTS CROSS_MOD_VAL_TYPES)
    list(APPEND _cmv_outputs ${CROSS_MOD_VAL_GEN_DIR}/${t}.hpp ${CROSS_MOD_VAL_GEN_DIR}/${t}.cpp)
endforeach()
add_custom_command(
    OUTPUT  ${_cmv_outputs}
    COMMAND ${CMAKE_COMMAND} -E make_directory ${CROSS_MOD_VAL_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/cross_module_value_test.asn1
                                   -o ${CROSS_MOD_VAL_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/cross_module_value_test.asn1
    COMMENT "Generating C++ from cross_module_value_test.asn1"
)
set(_cmv_cpps)
foreach(t IN LISTS CROSS_MOD_VAL_TYPES)
    list(APPEND _cmv_cpps ${CROSS_MOD_VAL_GEN_DIR}/${t}.cpp)
endforeach()
add_executable(test_cross_module_value
    seq/test_cross_module_value.cpp
    ${_cmv_cpps}
)
target_include_directories(test_cross_module_value PRIVATE ${CROSS_MOD_VAL_GEN_DIR})
target_link_libraries(test_cross_module_value PRIVATE asn1cpp_runtime)
add_test(NAME cross_module_value COMMAND test_cross_module_value)
set_tests_properties(cross_module_value PROPERTIES TIMEOUT 30)

# test_xer_encoding_instr — XER encoding instruction [BASE64] on OCTET STRING (issue #68),
# plus ENCODING-CONTROL XER block form, legacy and standard (gambas-asn1#438)
set(XER_ENC_INSTR_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_xer_encoding_instr_test)
set(XER_ENC_INSTR_TYPES InlineTest Base64Payload PayloadWrapper LegacyBase64 StandardBase64 NoInstruction Utf8Field)
set(_xei_outputs)
foreach(t IN LISTS XER_ENC_INSTR_TYPES)
    list(APPEND _xei_outputs ${XER_ENC_INSTR_GEN_DIR}/${t}.hpp ${XER_ENC_INSTR_GEN_DIR}/${t}.cpp)
endforeach()
add_custom_command(
    OUTPUT  ${_xei_outputs}
    COMMAND ${CMAKE_COMMAND} -E make_directory ${XER_ENC_INSTR_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/xer_encoding_instr_test.asn1
                                   -o ${XER_ENC_INSTR_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/xer_encoding_instr_test.asn1
    COMMENT "Generating C++ from xer_encoding_instr_test.asn1"
)
set(_xei_cpps)
foreach(t IN LISTS XER_ENC_INSTR_TYPES)
    list(APPEND _xei_cpps ${XER_ENC_INSTR_GEN_DIR}/${t}.cpp)
endforeach()
add_executable(test_xer_encoding_instr
    seq/test_xer_encoding_instr.cpp
    ${_xei_cpps}
)
target_include_directories(test_xer_encoding_instr PRIVATE ${XER_ENC_INSTR_GEN_DIR})
target_link_libraries(test_xer_encoding_instr PRIVATE asn1cpp_runtime)
add_test(NAME xer_encoding_instr COMMAND test_xer_encoding_instr)
set_tests_properties(xer_encoding_instr PROPERTIES TIMEOUT 30)

# test_recursive_choice — indirect recursive CHOICE via SEQUENCE OPTIONAL (issue #43)
set(REC_CHOICE_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_recursive_choice_test)
set(REC_CHOICE_TYPES Expr ExprSeq)
set(_rc_outputs)
foreach(t IN LISTS REC_CHOICE_TYPES)
    list(APPEND _rc_outputs ${REC_CHOICE_GEN_DIR}/${t}.hpp ${REC_CHOICE_GEN_DIR}/${t}.cpp)
endforeach()
add_custom_command(
    OUTPUT  ${_rc_outputs}
    COMMAND ${CMAKE_COMMAND} -E make_directory ${REC_CHOICE_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/recursive_choice_test.asn1
                                   -o ${REC_CHOICE_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/recursive_choice_test.asn1
    COMMENT "Generating C++ from recursive_choice_test.asn1"
)
set(_rc_cpps)
foreach(t IN LISTS REC_CHOICE_TYPES)
    list(APPEND _rc_cpps ${REC_CHOICE_GEN_DIR}/${t}.cpp)
endforeach()
add_executable(test_recursive_choice
    seq/test_recursive_choice.cpp
    ${_rc_cpps}
)
target_include_directories(test_recursive_choice PRIVATE ${REC_CHOICE_GEN_DIR})
target_link_libraries(test_recursive_choice PRIVATE asn1cpp_runtime)
add_test(NAME recursive_choice COMMAND test_recursive_choice)
set_tests_properties(recursive_choice PROPERTIES TIMEOUT 30)

# test_self_ref_choice — direct recursive CHOICE, alternative typed as the
# enclosing CHOICE itself, no OPTIONAL indirection to break the cycle (#436)
set(SELF_REF_CHOICE_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_self_ref_choice_test)
add_custom_command(
    OUTPUT  ${SELF_REF_CHOICE_GEN_DIR}/RecChoice.hpp ${SELF_REF_CHOICE_GEN_DIR}/RecChoice.cpp
            ${SELF_REF_CHOICE_GEN_DIR}/RecSeq.hpp ${SELF_REF_CHOICE_GEN_DIR}/RecSeq.cpp
    COMMAND ${CMAKE_COMMAND} -E make_directory ${SELF_REF_CHOICE_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/self_ref_choice_test.asn1
                                   -o ${SELF_REF_CHOICE_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/self_ref_choice_test.asn1
    COMMENT "Generating C++ from self_ref_choice_test.asn1"
)
add_executable(test_self_ref_choice
    seq/test_self_ref_choice.cpp
    ${SELF_REF_CHOICE_GEN_DIR}/RecChoice.cpp
    ${SELF_REF_CHOICE_GEN_DIR}/RecSeq.cpp
)
target_include_directories(test_self_ref_choice PRIVATE ${SELF_REF_CHOICE_GEN_DIR})
target_link_libraries(test_self_ref_choice PRIVATE asn1cpp_runtime)
add_test(NAME self_ref_choice COMMAND test_self_ref_choice)
set_tests_properties(self_ref_choice PROPERTIES TIMEOUT 30)

# test_nested_choice_201 — deeply nested anonymous CHOICE-in-CHOICE,
# AUTOMATIC TAGS collision on a promoted type (#450)
set(NESTED_CHOICE_201_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_nested_choice_201_test)
set(NESTED_CHOICE_201_TYPES HandoverCommand HandoverCommandCriticalExtensions
    HandoverCommandCriticalExtensionsR8 HandoverCommandCriticalExtensionsCriticalExtensions
    HandoverCommandCriticalExtensionsCriticalExtensionsR11
    HandoverCommandCriticalExtensionsCriticalExtensionsCriticalExtensions)
set(_nc201_outputs)
foreach(t IN LISTS NESTED_CHOICE_201_TYPES)
    list(APPEND _nc201_outputs ${NESTED_CHOICE_201_GEN_DIR}/${t}.hpp ${NESTED_CHOICE_201_GEN_DIR}/${t}.cpp)
endforeach()
add_custom_command(
    OUTPUT  ${_nc201_outputs}
    COMMAND ${CMAKE_COMMAND} -E make_directory ${NESTED_CHOICE_201_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/tests-asn1c-compiler/201-nested-choice-name-collision-OK.asn1
                                   -o ${NESTED_CHOICE_201_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/tests-asn1c-compiler/201-nested-choice-name-collision-OK.asn1
    COMMENT "Generating C++ from 201-nested-choice-name-collision-OK.asn1"
)
set(_nc201_cpps)
foreach(t IN LISTS NESTED_CHOICE_201_TYPES)
    list(APPEND _nc201_cpps ${NESTED_CHOICE_201_GEN_DIR}/${t}.cpp)
endforeach()
add_executable(test_nested_choice_201
    seq/test_nested_choice_201.cpp
    ${_nc201_cpps}
)
target_include_directories(test_nested_choice_201 PRIVATE ${NESTED_CHOICE_201_GEN_DIR})
target_link_libraries(test_nested_choice_201 PRIVATE asn1cpp_runtime)
add_test(NAME nested_choice_201 COMMAND test_nested_choice_201)
set_tests_properties(nested_choice_201 PROPERTIES TIMEOUT 30)

# test_self_ref_choice_203 — AUTOMATIC TAGS EXPLICIT/IMPLICIT for a CHOICE
# alternative referencing an already-tagged type (#448)
set(SELF_REF_CHOICE_203_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_self_ref_choice_203_test)
add_custom_command(
    OUTPUT  ${SELF_REF_CHOICE_203_GEN_DIR}/RecChoice.hpp ${SELF_REF_CHOICE_203_GEN_DIR}/RecChoice.cpp
    COMMAND ${CMAKE_COMMAND} -E make_directory ${SELF_REF_CHOICE_203_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/tests-asn1c-compiler/203-automatic-tags-OK.asn1
                                   -pdu=RecChoice -o ${SELF_REF_CHOICE_203_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/tests-asn1c-compiler/203-automatic-tags-OK.asn1
    COMMENT "Generating C++ from 203-automatic-tags-OK.asn1"
)
add_executable(test_self_ref_choice_203
    seq/test_self_ref_choice_203.cpp
    ${SELF_REF_CHOICE_203_GEN_DIR}/RecChoice.cpp
)
target_include_directories(test_self_ref_choice_203 PRIVATE ${SELF_REF_CHOICE_203_GEN_DIR})
target_link_libraries(test_self_ref_choice_203 PRIVATE asn1cpp_runtime)
add_test(NAME self_ref_choice_203 COMMAND test_self_ref_choice_203)
set_tests_properties(self_ref_choice_203 PROPERTIES TIMEOUT 30)

# test_random_roundtrip — randomised BER/XER round-trip for all primitive types (issue #29)
set(ROUNDTRIP_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_roundtrip_test)
set(ROUNDTRIP_TYPES Container ContainerItems Primitives Item PrimEnum)
set(_rrt_outputs)
foreach(t IN LISTS ROUNDTRIP_TYPES)
    list(APPEND _rrt_outputs ${ROUNDTRIP_GEN_DIR}/${t}.hpp ${ROUNDTRIP_GEN_DIR}/${t}.cpp)
endforeach()
add_custom_command(
    OUTPUT  ${_rrt_outputs}
    COMMAND ${CMAKE_COMMAND} -E make_directory ${ROUNDTRIP_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> ${CMAKE_CURRENT_SOURCE_DIR}/asn1/roundtrip_test.asn1
                                   -o ${ROUNDTRIP_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/roundtrip_test.asn1
    COMMENT "Generating C++ from roundtrip_test.asn1"
)
set(_rrt_cpps)
foreach(t IN LISTS ROUNDTRIP_TYPES)
    list(APPEND _rrt_cpps ${ROUNDTRIP_GEN_DIR}/${t}.cpp)
endforeach()
add_executable(test_random_roundtrip
    seq/test_random_roundtrip.cpp
    ${_rrt_cpps}
)
target_include_directories(test_random_roundtrip PRIVATE ${ROUNDTRIP_GEN_DIR})
target_link_libraries(test_random_roundtrip PRIVATE asn1cpp_runtime)
add_test(NAME random_roundtrip COMMAND test_random_roundtrip)
set_tests_properties(random_roundtrip PROPERTIES TIMEOUT 60)

# ---- BER fuzz harness / corpus-replay (data-62, issue #30) -----------------
# fuzz_ber_corpus_replay: standalone replay binary that feeds all data-62
# .ber files into the BER decoder and asserts no crash.  Always built.
#
# fuzz_ber_decode: libfuzzer target for continuous fuzzing.  Only built when
# LIBFUZZER_AVAILABLE=ON (requires clang with -fsanitize=fuzzer,address).
set(FUZZ_BER_SOURCES
    fuzz/fuzz_ber_decode.cpp
    ${_bv62_cpps}
)

add_executable(fuzz_ber_corpus_replay ${FUZZ_BER_SOURCES})
target_include_directories(fuzz_ber_corpus_replay PRIVATE ${BER_VEC_62_GEN_DIR})
target_link_libraries(fuzz_ber_corpus_replay PRIVATE asn1cpp_runtime)
add_dependencies(fuzz_ber_corpus_replay gen_ber_vectors_62)
add_test(NAME fuzz_ber_corpus_replay COMMAND fuzz_ber_corpus_replay
    ${CMAKE_CURRENT_SOURCE_DIR}/tests-c-compiler/data-62)
set_tests_properties(fuzz_ber_corpus_replay PROPERTIES TIMEOUT 30)

option(LIBFUZZER_AVAILABLE "Build libfuzzer fuzz targets (requires clang -fsanitize=fuzzer,address)" OFF)
if(LIBFUZZER_AVAILABLE)
    add_executable(fuzz_ber_decode ${FUZZ_BER_SOURCES})
    target_include_directories(fuzz_ber_decode PRIVATE ${BER_VEC_62_GEN_DIR})
    target_link_libraries(fuzz_ber_decode PRIVATE asn1cpp_runtime)
    add_dependencies(fuzz_ber_decode gen_ber_vectors_62)
    target_compile_definitions(fuzz_ber_decode PRIVATE FUZZ_DRIVER)
    target_compile_options(fuzz_ber_decode PRIVATE -fsanitize=fuzzer,address)
    target_link_options(fuzz_ber_decode PRIVATE -fsanitize=fuzzer,address)
endif()

# ---- XER fuzz harness / corpus-replay (data-70, issue #30) -----------------
set(FUZZ_XER_SOURCES
    fuzz/fuzz_xer_decode.cpp
    ${_xv70_cpps}
)

add_executable(fuzz_xer_corpus_replay ${FUZZ_XER_SOURCES})
target_include_directories(fuzz_xer_corpus_replay PRIVATE ${XER_VEC_70_GEN_DIR})
target_link_libraries(fuzz_xer_corpus_replay PRIVATE asn1cpp_runtime)
add_dependencies(fuzz_xer_corpus_replay gen_xer_vectors_70)
add_test(NAME fuzz_xer_corpus_replay COMMAND fuzz_xer_corpus_replay
    ${CMAKE_CURRENT_SOURCE_DIR}/tests-c-compiler/data-70)
set_tests_properties(fuzz_xer_corpus_replay PROPERTIES TIMEOUT 30)

if(LIBFUZZER_AVAILABLE)
    add_executable(fuzz_xer_decode ${FUZZ_XER_SOURCES})
    target_include_directories(fuzz_xer_decode PRIVATE ${XER_VEC_70_GEN_DIR})
    target_link_libraries(fuzz_xer_decode PRIVATE asn1cpp_runtime)
    add_dependencies(fuzz_xer_decode gen_xer_vectors_70)
    target_compile_definitions(fuzz_xer_decode PRIVATE FUZZ_DRIVER)
    target_compile_options(fuzz_xer_decode PRIVATE -fsanitize=fuzzer,address)
    target_link_options(fuzz_xer_decode PRIVATE -fsanitize=fuzzer,address)
endif()

# ---- -pdu= dependency filter test (issue #14) --------------------------------
# Generates from pdu_filter_test.asn1 with -pdu=RootType.
# Only RootType, Dep1, Dep2 should be generated; Unrelated should be absent.
# Two tests: (1) BER round-trip for generated types; (2) cmake check for absence.
set(PDU_FILTER_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_pdu_filter_test)
set(PDU_FILTER_TYPES RootType Dep1 Dep2)
set(_pf_outputs)
foreach(t IN LISTS PDU_FILTER_TYPES)
    list(APPEND _pf_outputs ${PDU_FILTER_GEN_DIR}/${t}.hpp ${PDU_FILTER_GEN_DIR}/${t}.cpp)
endforeach()
add_custom_command(
    OUTPUT  ${_pf_outputs}
    COMMAND ${CMAKE_COMMAND} -E make_directory ${PDU_FILTER_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp>
            ${CMAKE_CURRENT_SOURCE_DIR}/asn1/pdu_filter_test.asn1
            -pdu=RootType -o ${PDU_FILTER_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/pdu_filter_test.asn1
    COMMENT "Generating C++ from pdu_filter_test.asn1 with -pdu=RootType"
)
set(_pf_cpps)
foreach(t IN LISTS PDU_FILTER_TYPES)
    list(APPEND _pf_cpps ${PDU_FILTER_GEN_DIR}/${t}.cpp)
endforeach()
add_executable(test_pdu_filter seq/test_1001_pdu_filter.cpp ${_pf_cpps})
target_include_directories(test_pdu_filter PRIVATE ${PDU_FILTER_GEN_DIR})
target_link_libraries(test_pdu_filter PRIVATE asn1cpp_runtime)
add_test(NAME pdu_filter COMMAND test_pdu_filter)
set_tests_properties(pdu_filter PROPERTIES TIMEOUT 30)

# Verify Unrelated.hpp was NOT generated (must run after codegen step).
add_test(NAME pdu_filter_absent
    COMMAND ${CMAKE_COMMAND}
            -DFILE=${PDU_FILTER_GEN_DIR}/Unrelated.hpp
            -P ${CMAKE_CURRENT_SOURCE_DIR}/cmake/check_file_absent.cmake)
set_tests_properties(pdu_filter_absent PROPERTIES DEPENDS pdu_filter)

# Stale generated files: a module dropped between runs, or a layout switch,
# leaves no files behind with --remove-stale (Generator::update_manifest),
# and never removes a file no run generated.
add_test(NAME stale_files
    COMMAND ${CMAKE_COMMAND}
            -DCOMPILER=$<TARGET_FILE:asn1cpp>
            -DSRC=${CMAKE_CURRENT_SOURCE_DIR}/asn1/stale
            -DOUT=${CMAKE_CURRENT_BINARY_DIR}/stale_files_out
            -P ${CMAKE_CURRENT_SOURCE_DIR}/cmake/check_stale_files.cmake)
set_tests_properties(stale_files PROPERTIES TIMEOUT 60)

# ---- JER basic-type unit test (#156) ----------------------------------------
add_executable(test_jer_basic jer/test_jer_basic.cpp)
target_link_libraries(test_jer_basic PRIVATE asn1cpp_runtime)
add_test(NAME jer_basic COMMAND test_jer_basic)
set_tests_properties(jer_basic PROPERTIES TIMEOUT 30 LABELS "jer")

# ---- JER SEQUENCE / CHOICE test (#157) ----------------------------------------
add_executable(test_jer_composite
    jer/test_jer_composite.cpp
    ${CHOICE_GEN_DIR}/HasAlt2.cpp
    ${CHOICE_GEN_DIR}/HasAlt4.cpp
    ${CHOICE_GEN_DIR}/Alt2.cpp
    ${CHOICE_GEN_DIR}/Alt4.cpp
    ${CHOICE_GEN_DIR}/MyByte.cpp
    ${CHOICE_GEN_DIR}/MyStr.cpp
)
target_include_directories(test_jer_composite PRIVATE ${CHOICE_GEN_DIR})
target_link_libraries(test_jer_composite PRIVATE asn1cpp_runtime)
add_dependencies(test_jer_composite gen_choice_test)
add_test(NAME jer_composite COMMAND test_jer_composite)
set_tests_properties(jer_composite PROPERTIES TIMEOUT 30 LABELS "jer")

# ---- JER SEQUENCE OF test (#157/#158) -----------------------------------------
add_executable(test_jer_seqof
    jer/test_jer_seqof.cpp
    ${SEQ_OF_GEN_DIR}/ByteList.cpp
    ${SEQ_OF_GEN_DIR}/StrList.cpp
    ${SEQ_OF_GEN_DIR}/MyByte.cpp
    ${SEQ_OF_GEN_DIR}/MyStr.cpp
)
target_include_directories(test_jer_seqof PRIVATE ${SEQ_OF_GEN_DIR})
target_link_libraries(test_jer_seqof PRIVATE asn1cpp_runtime)
add_dependencies(test_jer_seqof gen_seq_of_test)
add_test(NAME jer_seqof COMMAND test_jer_seqof)
set_tests_properties(jer_seqof PROPERTIES TIMEOUT 30 LABELS "jer")

# ---- JER test harness (#154 / #155) ----------------------------------------
# #155: type-bundle round-trip (JER→XER vs asn1c XER fixture)
# Still WILL_FAIL — requires jer-to-xer tool (not yet built; needs generic schema compilation)
add_test(NAME jer_bundle_roundtrip
    COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/jer/run_jer_tests.py
            --verbose)
set_tests_properties(jer_bundle_roundtrip PROPERTIES
    WILL_FAIL TRUE
    TIMEOUT   60
    LABELS    "jer")

# #154 / #159: ETSI-LI JSON xval smoke test — was GREEN (#159) in local dev
# only. Removed from ctest (#292): compare_json.py lives at
# ${CMAKE_SOURCE_DIR}/../asn1cpp-validation-tools/, a sibling directory
# outside this repo that only exists in the local umbrella `etsi/` checkout
# — CI checks out gambas-asn1 alone, so this path never existed there and
# the test failed unconditionally in every CI run. #292 tracks re-adding it
# in a CI-compatible way (vendor the script, or check out the sibling repo
# in CI, or guard registration behind a path-exists check).

# ---- Backend naming interface: CppBackend vs RustBackend (#216/#217/#226/#234) --
add_executable(test_backend_naming
    codegen/test_backend_naming.cpp
    ${CMAKE_SOURCE_DIR}/compiler/src/codegen/CppBackend.cpp
    ${CMAKE_SOURCE_DIR}/compiler/src/codegen/RustBackend.cpp
    ${CMAKE_SOURCE_DIR}/compiler/src/codegen/JavaBackend.cpp)
target_include_directories(test_backend_naming PRIVATE
    ${CMAKE_SOURCE_DIR}/compiler/src
    ${CMAKE_SOURCE_DIR}/runtime/include)
target_compile_definitions(test_backend_naming PRIVATE
    ASN1CPP_VERSION="${PROJECT_VERSION}" ASN1CPP_HOMEPAGE_URL="${PROJECT_HOMEPAGE_URL}")
add_test(NAME backend_naming COMMAND test_backend_naming)

# ---- Contents constraint ENCODED BY classification (X.682 §11) -------------
add_executable(test_contents_encoding codegen/test_contents_encoding.cpp)
target_include_directories(test_contents_encoding PRIVATE ${CMAKE_SOURCE_DIR}/compiler/src)
add_test(NAME contents_encoding COMMAND test_contents_encoding)

# ---- --container-config sidecar: JSON reader + merge/validation -----------
add_executable(test_json codegen/test_json.cpp ${CMAKE_SOURCE_DIR}/compiler/src/config/Json.cpp)
target_include_directories(test_json PRIVATE ${CMAKE_SOURCE_DIR}/compiler/src)
add_test(NAME json_reader COMMAND test_json)
add_test(NAME contained_config
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/codegen/run_contained_config_tests.py
            --asn1cpp $<TARGET_FILE:asn1cpp>
            --tests-dir ${CMAKE_CURRENT_SOURCE_DIR})

# ---- RustBackend output compile-check (gambas-asn1#258) --------------------
if(WITH_RUST_COMPILE_CHECK)
    add_test(NAME rust_compile_check
        COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/rust/run_rust_tests.py
                --rustc ${RUSTC_EXECUTABLE})
    set_tests_properties(rust_compile_check PROPERTIES TIMEOUT 60 LABELS "rust")
endif()

# ---- rust-runtime/wire cargo test (gambas-asn1#218/#537/#539) --------------
#   asn1cpp-ber and asn1cpp-per merged into one asn1cpp-wire crate (#537),
#   which then absorbed their tests too once the shim crates were removed
#   (#539) — one test covers what used to be two (ber_runtime_cargo_test/
#   per_runtime_cargo_test).
if(WITH_BER_RUNTIME_TEST OR WITH_PER_RUNTIME_TEST)
    add_test(NAME wire_runtime_cargo_test
        COMMAND ${CARGO_EXECUTABLE} test --manifest-path
                ${CMAKE_SOURCE_DIR}/rust-runtime/wire/Cargo.toml)
    set_tests_properties(wire_runtime_cargo_test PROPERTIES TIMEOUT 120 LABELS "rust")
endif()

if(WITH_JAVA_RUNTIME_TEST)
    add_test(NAME java_runtime_test
        COMMAND ${CMAKE_SOURCE_DIR}/java-runtime/gradlew -p ${CMAKE_SOURCE_DIR}/java-runtime
                test --console=plain --quiet)
    set_tests_properties(java_runtime_test PROPERTIES TIMEOUT 600 LABELS "java"
        RESOURCE_LOCK java_runtime_build)
endif()

# Java legs of the codec tests — see tests/java/src/test/java/legs/. Each
# leg's schema is generated into package gen.<leg> under one source root;
# one Gradle run compiles and tests them all against java-runtime/. The
# -pdu roots leave out the predefined EXTERNAL/TYPE-IDENTIFIER types, whose
# constructs the Java backend does not emit yet.
set(JAVA_LEGS_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_java)
set(java_leg_builtin_alias_ber_PDUS
    Flag ImplicitFlag ExplicitFlag Hyphen-Flag Nothing ImplicitNothing ExplicitNothing
    Num Byte Named ImplicitNum ExplicitNum
    Color ExtColor NegColor ImplicitColor ExplicitColor
    Octets SizedOctets FixedOctets ImplicitOctets ExplicitOctets
    Bits SizedBits NamedBits ImplicitBits ExplicitBits
    Utf8 Numeric Printable Teletex T61 Videotex Ia5 Graphic
    Visible General Descriptor Bmp Universal ImplicitIa5 ExplicitUtf8
    Oid ImplicitOid ExplicitOid RelOid ImplicitRelOid ExplicitRelOid
    Utc ImplicitUtc GenTime ExplicitGenTime Real ImplicitReal ExplicitReal
    Counter Big ImplicitCounter Anything ExplicitAny)
set(java_leg_choice_ber_PDUS
    Plain Tagged Inner Nested Own HoldsOwn Typed Ext ExtRoot Auto Pick)
set(java_leg_sequence_ber_PDUS
    Point Plain Opt Tagged Refs Outer)
set(java_leg_seqof_ber_PDUS
    Ints IntSet Points Colors Names TaggedInts Holder)
set(java_leg_constraints_ber_PDUS
    Limits Pick Digits)
set(java_leg_set_ber_PDUS
    Rec Mixed)
set(java_leg_tagging_ber_PDUS
    ExpRec ImpRec AutoRec AutoSet AutoChoice)
set(java_leg_default_ber_PDUS
    Rec Unordered)
set(java_leg_ext_ber_PDUS
    V1 V2 Outer1 Outer2 S1 S2)
set(java_leg_recursion_ber_PDUS
    List Tree A B)
set(java_leg_recursion_choice_ber_PDUS
    Expr)
set(java_leg_containing_PDUS
    Inner Holder Pick Envelope)
set(java_leg_containing_FLAGS
    --container-config=${CMAKE_CURRENT_SOURCE_DIR}/asn1/containing_test.container.json)
set(java_leg_containing_DEPS ${CMAKE_CURRENT_SOURCE_DIR}/asn1/containing_test.container.json)
set(java_leg_xer_encoding_instr_PDUS
    InlineTest Base64Payload PayloadWrapper LegacyBase64 StandardBase64 NoInstruction Utf8Field)
set(java_leg_xer_alt_instruction_PDUS
    Holder)
set(java_leg_rust_seqof_base64_elem_PDUS
    Entries)
set(java_leg_xer_value_list_PDUS
    VlRec VlTopBool VlTopNull)
set(java_leg_real_jer_base_PDUS
    Bases)
set(java_leg_jer_escape_PDUS
    JeRec)
set(java_leg_jer_null_absent_PDUS
    JnRec)
set(java_leg_per_nkm_size_PDUS
    Rec)
set(java_leg_size_lower_bound_PDUS
    Probe Ub65535 Ub65536 Lb10Ub70k Lb10Max)
set(java_leg_promoted_name_clash_PDUS
    Rec Pick RecParties PickList)
set(java_leg_zero_width_items_PDUS
    Nulls Fives Flags Rows)
set(java_leg_constructed_strings_PDUS
    Tagged Plain Bits Name Wrapped Opt OptSet CtxChoice NestChoice MixChoice Num When Inner Holder)
set(java_leg_enum_unknown_PDUS
    ColorV1 ColorV2 FixedColor PaletteV1 PaletteV2 FixedPalette)
set(java_leg_choice_unknown_PDUS
    MsgV1 MsgV2 HolderV1 HolderV2 MandatoryV1 MandatoryV2 ListV1 ListV2 ExtHolderV1 ExtHolderV2
    GroupHolderV1 GroupHolderV2)
set(java_leg_outputs)
foreach(leg builtin_alias_ber choice_ber sequence_ber seqof_ber constraints_ber set_ber tagging_ber default_ber ext_ber recursion_ber recursion_choice_ber containing
        xer_encoding_instr xer_alt_instruction rust_seqof_base64_elem xer_value_list real_jer_base jer_escape jer_null_absent
        per_nkm_size size_lower_bound promoted_name_clash zero_width_items constructed_strings
        enum_unknown choice_unknown)
    set(gen_dir ${JAVA_LEGS_GEN_DIR}/gen/${leg})
    set(pdu_flags)
    foreach(pdu ${java_leg_${leg}_PDUS})
        list(APPEND pdu_flags -pdu=${pdu})
    endforeach()
    add_custom_command(
        OUTPUT  ${gen_dir}/.stamp
        COMMAND ${CMAKE_COMMAND} -E rm -rf ${gen_dir}
        COMMAND ${CMAKE_COMMAND} -E make_directory ${gen_dir}
        # One module per leg schema: its classes go straight into gen.<leg>.
        COMMAND $<TARGET_FILE:asn1cpp> --target=java --package=gen.${leg} --flat-package ${pdu_flags} ${java_leg_${leg}_FLAGS}
                ${CMAKE_CURRENT_SOURCE_DIR}/asn1/${leg}_test.asn1 -o ${gen_dir}
        COMMAND ${CMAKE_COMMAND} -E touch ${gen_dir}/.stamp
        DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/${leg}_test.asn1 ${java_leg_${leg}_DEPS}
        COMMENT "Generating Java from ${leg}_test.asn1"
    )
    list(APPEND java_leg_outputs ${gen_dir}/.stamp)
endforeach()
# Per-module layout probe: java_modules_test.asn1 holds several modules,
# generated without --flat-package into gen.modules.<Module>, so javac
# checks the names that only the package layout keeps apart.
set(java_modules_gen ${JAVA_LEGS_GEN_DIR}/gen/modules)
add_custom_command(
    OUTPUT  ${java_modules_gen}/.stamp
    COMMAND ${CMAKE_COMMAND} -E rm -rf ${java_modules_gen}
    COMMAND ${CMAKE_COMMAND} -E make_directory ${java_modules_gen}
    COMMAND $<TARGET_FILE:asn1cpp> --target=java --package=gen.modules
            ${CMAKE_CURRENT_SOURCE_DIR}/asn1/java_modules_test.asn1 -o ${java_modules_gen}
    COMMAND ${CMAKE_COMMAND} -E touch ${java_modules_gen}/.stamp
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/java_modules_test.asn1
    COMMENT "Generating Java from java_modules_test.asn1 (per-module layout)"
)
list(APPEND java_leg_outputs ${java_modules_gen}/.stamp)
# Real-schema build probe: the ETSI LI PS-PDU module set, generated whole
# (no -pdu filtering beyond the two message roots) into gen.etsi, one
# sub-package per ASN.1 module, so the java_legs Gradle run compiles it
# under -Xlint:all -Werror.
set(JAVA_ETSI_DIR ${CMAKE_SOURCE_DIR}/examples/sample.source.ETSI-LI-PS-PDU)
file(GLOB_RECURSE java_etsi_asn1 ${JAVA_ETSI_DIR}/asn1-files/*.asn ${JAVA_ETSI_DIR}/asn1-files/*.asn1)
list(SORT java_etsi_asn1)
set(java_etsi_gen ${JAVA_LEGS_GEN_DIR}/gen/etsi)
add_custom_command(
    OUTPUT  ${java_etsi_gen}/.stamp
    COMMAND ${CMAKE_COMMAND} -E rm -rf ${java_etsi_gen}
    COMMAND ${CMAKE_COMMAND} -E make_directory ${java_etsi_gen}
    COMMAND $<TARGET_FILE:asn1cpp> --target=java --package=gen.etsi -pdu=PS-PDU -pdu=EncryptedPayload
            -fallow-newer-modules --container-config=${JAVA_ETSI_DIR}/container_fields.json
            ${java_etsi_asn1} -o ${java_etsi_gen}
    COMMAND ${CMAKE_COMMAND} -E touch ${java_etsi_gen}/.stamp
    DEPENDS asn1cpp ${java_etsi_asn1} ${JAVA_ETSI_DIR}/container_fields.json
    COMMENT "Generating Java from the ETSI LI PS-PDU schemas"
)
list(APPEND java_leg_outputs ${java_etsi_gen}/.stamp)

# asn1c's data-119 PER string suite (119-per-strings-OK.asn1, mirrored under
# tests-asn1c-compiler) into gen.per_strings_119, for PerStrings119Test.
set(JAVA_119_ASN1 ${CMAKE_CURRENT_SOURCE_DIR}/tests-asn1c-compiler/119-per-strings-OK.asn1)
set(java_119_gen ${JAVA_LEGS_GEN_DIR}/gen/per_strings_119)
add_custom_command(
    OUTPUT  ${java_119_gen}/.stamp
    COMMAND ${CMAKE_COMMAND} -E rm -rf ${java_119_gen}
    COMMAND ${CMAKE_COMMAND} -E make_directory ${java_119_gen}
    COMMAND $<TARGET_FILE:asn1cpp> --target=java --package=gen.per_strings_119 --flat-package
            -pdu=PDU ${JAVA_119_ASN1} -o ${java_119_gen}
    COMMAND ${CMAKE_COMMAND} -E touch ${java_119_gen}/.stamp
    DEPENDS asn1cpp ${JAVA_119_ASN1}
    COMMENT "Generating Java from 119-per-strings-OK.asn1"
)
list(APPEND java_leg_outputs ${java_119_gen}/.stamp)

# One RRC message (3GPP TS 25.331) into gen.rrc, for the UPER bit-position
# test: an OCTET STRING value that starts and ends off a byte boundary.
set(JAVA_RRC_ASN1 ${CMAKE_SOURCE_DIR}/examples/sample.source.RRC/asn1-files/rrc-7.1.0.asn1)
set(java_rrc_gen ${JAVA_LEGS_GEN_DIR}/gen/rrc)
add_custom_command(
    OUTPUT  ${java_rrc_gen}/.stamp
    COMMAND ${CMAKE_COMMAND} -E rm -rf ${java_rrc_gen}
    COMMAND ${CMAKE_COMMAND} -E make_directory ${java_rrc_gen}
    COMMAND $<TARGET_FILE:asn1cpp> --target=java --package=gen.rrc --flat-package
            -pdu=DownlinkDirectTransfer ${JAVA_RRC_ASN1} -o ${java_rrc_gen}
    COMMAND ${CMAKE_COMMAND} -E touch ${java_rrc_gen}/.stamp
    DEPENDS asn1cpp ${JAVA_RRC_ASN1}
    COMMENT "Generating Java for the RRC DownlinkDirectTransfer message"
)
list(APPEND java_leg_outputs ${java_rrc_gen}/.stamp)
add_custom_target(gen_java_legs ALL DEPENDS ${java_leg_outputs})

if(WITH_JAVA_RUNTIME_TEST)
    add_test(NAME java_legs
        COMMAND ${CMAKE_SOURCE_DIR}/java-runtime/gradlew -p ${CMAKE_CURRENT_SOURCE_DIR}/java
                test --console=plain --quiet -Pasn1cppJavaGenDir=${JAVA_LEGS_GEN_DIR})
    set_tests_properties(java_legs PROPERTIES TIMEOUT 600 LABELS "java"
        RESOURCE_LOCK java_runtime_build)
endif()

# ---- codegen -> asn1cpp-ber roundtrip (gambas-asn1#219) --------------------
#   Real asn1cpp --target=rust output (Point, from simple_seq.asn1) compiled
#   and roundtrip-tested against the real asn1cpp-ber crate — not a hand-
#   written stand-in. Reuses the exact same generation pattern as
#   SIMPLE_SEQ_GEN_DIR/test_seq_simple above (add_custom_command running the
#   compiler, output consumed by an ALL target so `cmake --build` always
#   keeps it current) and the same cross-validated BER test vectors as
#   seq/test_seq_simple.cpp — same schema, same test data, both languages.
set(RUST_SIMPLE_SEQ_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_rust_simple_seq)
add_custom_command(
    OUTPUT  ${RUST_SIMPLE_SEQ_GEN_DIR}/Point.rs
    COMMAND ${CMAKE_COMMAND} -E make_directory ${RUST_SIMPLE_SEQ_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> --target=rust
                                   ${CMAKE_CURRENT_SOURCE_DIR}/asn1/simple_seq.asn1
                                   -o ${RUST_SIMPLE_SEQ_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/simple_seq.asn1
    COMMENT "Generating Rust from simple_seq.asn1"
)

# gambas-asn1#282: broaden Rust SEQUENCE codegen past INTEGER-only (Point) to
# a mixed-type flat SEQUENCE (bool/OCTET STRING/IA5String members). Own
# output directory, not RUST_SIMPLE_SEQ_GEN_DIR: each asn1cpp invocation
# writes its output directory's lib.rs and .asn1cpp-generated manifest
# for its own files only, so two invocations sharing one directory would
# overwrite each other's. build.rs (tests/rust/roundtrip) copies Point.rs
# from RUST_SIMPLE_SEQ_GEN_DIR and
# Widget.rs from this directory separately.
set(RUST_WIDE_TYPES_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_rust_wide_types)
add_custom_command(
    OUTPUT  ${RUST_WIDE_TYPES_GEN_DIR}/Widget.rs
    COMMAND ${CMAKE_COMMAND} -E make_directory ${RUST_WIDE_TYPES_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> --target=rust
                                   ${CMAKE_CURRENT_SOURCE_DIR}/asn1/rust_wide_types_test.asn1
                                   -o ${RUST_WIDE_TYPES_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/rust_wide_types_test.asn1
    COMMENT "Generating Rust from rust_wide_types_test.asn1"
)

# gambas-asn1#284: table-driven Rust CHOICE codegen. Own output directory,
# same reason as RUST_WIDE_TYPES_GEN_DIR above (separate compiler
# invocations can't share one out-dir).
set(RUST_CHOICE_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_rust_choice)
add_custom_command(
    OUTPUT  ${RUST_CHOICE_GEN_DIR}/Selector.rs
    COMMAND ${CMAKE_COMMAND} -E make_directory ${RUST_CHOICE_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> --target=rust
                                   ${CMAKE_CURRENT_SOURCE_DIR}/asn1/rust_choice_test.asn1
                                   -o ${RUST_CHOICE_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/rust_choice_test.asn1
    COMMENT "Generating Rust from rust_choice_test.asn1"
)

# gambas-asn1#463: MemberDescriptor::validate real-codegen coverage — an
# inline INTEGER value-range constraint. Own output directory, same reason
# as RUST_WIDE_TYPES_GEN_DIR above.
set(RUST_RANGE_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_rust_range)
add_custom_command(
    OUTPUT  ${RUST_RANGE_GEN_DIR}/Gauge.rs
    COMMAND ${CMAKE_COMMAND} -E make_directory ${RUST_RANGE_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> --target=rust
                                   ${CMAKE_CURRENT_SOURCE_DIR}/asn1/rust_range_test.asn1
                                   -o ${RUST_RANGE_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/rust_range_test.asn1
    COMMENT "Generating Rust from rust_range_test.asn1"
)

# gambas-asn1#464: MemberDescriptor::validate real-codegen coverage — an
# inline OCTET STRING / BIT STRING SIZE constraint. Own output directory,
# same reason as RUST_WIDE_TYPES_GEN_DIR above.
set(RUST_SIZE_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_rust_size)
add_custom_command(
    OUTPUT  ${RUST_SIZE_GEN_DIR}/Blob.rs
    COMMAND ${CMAKE_COMMAND} -E make_directory ${RUST_SIZE_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> --target=rust
                                   ${CMAKE_CURRENT_SOURCE_DIR}/asn1/rust_size_test.asn1
                                   -o ${RUST_SIZE_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/rust_size_test.asn1
    COMMENT "Generating Rust from rust_size_test.asn1"
)

# gambas-asn1#466: MemberDescriptor::validate real-codegen coverage — an
# inline FROM (PermittedAlphabet) constraint. Own output directory, same
# reason as RUST_WIDE_TYPES_GEN_DIR above.
set(RUST_ALPHABET_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_rust_alphabet)
add_custom_command(
    OUTPUT  ${RUST_ALPHABET_GEN_DIR}/Code.rs ${RUST_ALPHABET_GEN_DIR}/Natural.rs
    COMMAND ${CMAKE_COMMAND} -E make_directory ${RUST_ALPHABET_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> --target=rust
                                   ${CMAKE_CURRENT_SOURCE_DIR}/asn1/rust_alphabet_test.asn1
                                   -o ${RUST_ALPHABET_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/rust_alphabet_test.asn1
    COMMENT "Generating Rust from rust_alphabet_test.asn1"
)

add_custom_target(gen_rust_simple_seq ALL DEPENDS
    ${RUST_SIMPLE_SEQ_GEN_DIR}/Point.rs
    ${RUST_WIDE_TYPES_GEN_DIR}/Widget.rs
    ${RUST_CHOICE_GEN_DIR}/Selector.rs
    ${RUST_RANGE_GEN_DIR}/Gauge.rs
    ${RUST_SIZE_GEN_DIR}/Blob.rs
    ${RUST_ALPHABET_GEN_DIR}/Code.rs
    ${RUST_ALPHABET_GEN_DIR}/Natural.rs)

if(WITH_BER_RUNTIME_TEST)
    add_test(NAME rust_roundtrip_test
        COMMAND ${CARGO_EXECUTABLE} test --manifest-path
                ${CMAKE_CURRENT_SOURCE_DIR}/rust/roundtrip/Cargo.toml)
    set_tests_properties(rust_roundtrip_test PROPERTIES
        TIMEOUT 60 LABELS "rust"
        ENVIRONMENT "ASN1CPP_RUST_GEN_DIR=${RUST_SIMPLE_SEQ_GEN_DIR};ASN1CPP_RUST_WIDE_GEN_DIR=${RUST_WIDE_TYPES_GEN_DIR};ASN1CPP_RUST_CHOICE_GEN_DIR=${RUST_CHOICE_GEN_DIR};ASN1CPP_RUST_RANGE_GEN_DIR=${RUST_RANGE_GEN_DIR};ASN1CPP_RUST_SIZE_GEN_DIR=${RUST_SIZE_GEN_DIR};ASN1CPP_RUST_ALPHABET_GEN_DIR=${RUST_ALPHABET_GEN_DIR}")
endif()

# gambas-asn1#323: Rust leg of the real asn1c data-62 BER-vector fixture
# cross-validation — same schema (62-any-OK.asn1), same real ground-truth
# .ber files, same check-62.c pass/fail semantics as the C++
# ber_vectors_62 test above; see tests/rust/ber_vectors_62/src/main.rs for
# the full port. Own output directory, same reason as RUST_WIDE_TYPES_GEN_DIR
# above (a multi-type module can't share an out-dir with another compiler
# invocation) — BER_VEC_62_GEN_DIR (the C++ leg's own generated dir) is
# a different language's output entirely, not reusable here regardless.
set(RUST_BV62_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_rust_ber_vectors_62)
add_custom_command(
    OUTPUT  ${RUST_BV62_GEN_DIR}/lib.rs
    COMMAND ${CMAKE_COMMAND} -E make_directory ${RUST_BV62_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> --target=rust
                                   ${CMAKE_CURRENT_SOURCE_DIR}/tests-asn1c-compiler/62-any-OK.asn1
                                   -o ${RUST_BV62_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/tests-asn1c-compiler/62-any-OK.asn1
    COMMENT "Generating Rust from 62-any-OK.asn1"
)
add_custom_target(gen_rust_ber_vectors_62 ALL DEPENDS ${RUST_BV62_GEN_DIR}/lib.rs)

if(WITH_BER_RUNTIME_TEST)
    add_test(NAME rust_ber_vectors_62
        COMMAND ${CARGO_EXECUTABLE} run --quiet --manifest-path
                ${CMAKE_CURRENT_SOURCE_DIR}/rust/ber_vectors_62/Cargo.toml --
                ${CMAKE_CURRENT_SOURCE_DIR}/tests-c-compiler/data-62)
    set_tests_properties(rust_ber_vectors_62 PROPERTIES
        TIMEOUT 60 LABELS "rust"
        ENVIRONMENT "ASN1CPP_RUST_BV62_GEN_DIR=${RUST_BV62_GEN_DIR}")
endif()

# gambas-asn1#324: Rust leg of the real asn1c data-70 XER-vector fixture
# cross-validation — same schema (70-xer-test-OK.asn1), same real
# ground-truth .in files, same check-70.c pass/fail semantics as the C++
# xer_vectors_70 test above; see tests/rust/xer_vectors_70/src/main.rs for
# the full port. Own output directory, same reasoning as RUST_BV62_GEN_DIR
# above.
set(RUST_XV70_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_rust_xer_vectors_70)
add_custom_command(
    OUTPUT  ${RUST_XV70_GEN_DIR}/lib.rs
    COMMAND ${CMAKE_COMMAND} -E make_directory ${RUST_XV70_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> --target=rust
                                   ${CMAKE_CURRENT_SOURCE_DIR}/tests-asn1c-compiler/70-xer-test-OK.asn1
                                   -o ${RUST_XV70_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/tests-asn1c-compiler/70-xer-test-OK.asn1
    COMMENT "Generating Rust from 70-xer-test-OK.asn1"
)
add_custom_target(gen_rust_xer_vectors_70 ALL DEPENDS ${RUST_XV70_GEN_DIR}/lib.rs)

if(WITH_BER_RUNTIME_TEST)
    add_test(NAME rust_xer_vectors_70
        COMMAND ${CARGO_EXECUTABLE} run --quiet --manifest-path
                ${CMAKE_CURRENT_SOURCE_DIR}/rust/xer_vectors_70/Cargo.toml --
                ${CMAKE_CURRENT_SOURCE_DIR}/tests-c-compiler/data-70)
    set_tests_properties(rust_xer_vectors_70 PROPERTIES
        TIMEOUT 60 LABELS "rust"
        ENVIRONMENT "ASN1CPP_RUST_XV70_GEN_DIR=${RUST_XV70_GEN_DIR}")
endif()

# Rust leg of the constructed_strings test above: the same vectors
# (vectors/constructed_strings_test.vectors) and the same accepted and
# refused segment structures; see tests/rust/constructed_strings/src/main.rs.
set(RUST_CS_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_rust_constructed_strings)
add_custom_command(
    OUTPUT  ${RUST_CS_GEN_DIR}/lib.rs
    COMMAND ${CMAKE_COMMAND} -E make_directory ${RUST_CS_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> --target=rust
                                   ${CMAKE_CURRENT_SOURCE_DIR}/asn1/constructed_strings_test.asn1
                                   -o ${RUST_CS_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/constructed_strings_test.asn1
    COMMENT "Generating Rust from constructed_strings_test.asn1"
)
add_custom_target(gen_rust_constructed_strings ALL DEPENDS ${RUST_CS_GEN_DIR}/lib.rs)

if(WITH_BER_RUNTIME_TEST)
    add_test(NAME rust_constructed_strings
        COMMAND ${CARGO_EXECUTABLE} run --quiet --manifest-path
                ${CMAKE_CURRENT_SOURCE_DIR}/rust/constructed_strings/Cargo.toml --
                ${CMAKE_CURRENT_SOURCE_DIR}/vectors/constructed_strings_test.vectors)
    set_tests_properties(rust_constructed_strings PROPERTIES
        TIMEOUT 60 LABELS "rust"
        ENVIRONMENT "ASN1CPP_RUST_CS_GEN_DIR=${RUST_CS_GEN_DIR}")
endif()

# Rust leg of the real asn1c data-119 XER/UPER-vector fixture
# cross-validation — same schema (119-per-strings-OK.asn1), same real
# ground-truth .in fixtures, same check-119.c pass/fail semantics as the
# C++ xer_vectors_119 test above, including asn1c's UPER for every non -P
# input (vectors/per_strings_119.vectors); see
# tests/rust/xer_vectors_119/src/main.rs. Own output directory, same
# reasoning as RUST_XV70_GEN_DIR above.
set(RUST_XV119_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_rust_xer_vectors_119)
add_custom_command(
    OUTPUT  ${RUST_XV119_GEN_DIR}/lib.rs
    COMMAND ${CMAKE_COMMAND} -E make_directory ${RUST_XV119_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> --target=rust
                                   ${CMAKE_CURRENT_SOURCE_DIR}/tests-asn1c-compiler/119-per-strings-OK.asn1
                                   -o ${RUST_XV119_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/tests-asn1c-compiler/119-per-strings-OK.asn1
    COMMENT "Generating Rust from 119-per-strings-OK.asn1"
)
add_custom_target(gen_rust_xer_vectors_119 ALL DEPENDS ${RUST_XV119_GEN_DIR}/lib.rs)

if(WITH_BER_RUNTIME_TEST)
    add_test(NAME rust_xer_vectors_119
        COMMAND ${CARGO_EXECUTABLE} run --quiet --manifest-path
                ${CMAKE_CURRENT_SOURCE_DIR}/rust/xer_vectors_119/Cargo.toml --
                ${CMAKE_CURRENT_SOURCE_DIR}/tests-c-compiler/data-119
                ${CMAKE_CURRENT_SOURCE_DIR}/vectors/per_strings_119.vectors)
    set_tests_properties(rust_xer_vectors_119 PROPERTIES
        TIMEOUT 60 LABELS "rust"
        ENVIRONMENT "ASN1CPP_RUST_XV119_GEN_DIR=${RUST_XV119_GEN_DIR}")
endif()

# Rust leg of the real asn1c data-126 XER/UPER-vector fixture
# cross-validation — same schema (126-per-extensions-OK.asn1), same real
# ground-truth .in/.out fixtures, same check-126.-gen-UPER.c pass/fail
# semantics as the C++ xer_vectors_126 test above; see
# tests/rust/xer_vectors_126/src/main.rs for the full port. Own output directory, same reasoning as RUST_XV70_GEN_DIR
# above.
set(RUST_XV126_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_rust_xer_vectors_126)
add_custom_command(
    OUTPUT  ${RUST_XV126_GEN_DIR}/lib.rs
    COMMAND ${CMAKE_COMMAND} -E make_directory ${RUST_XV126_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> --target=rust
                                   ${CMAKE_CURRENT_SOURCE_DIR}/tests-asn1c-compiler/126-per-extensions-OK.asn1
                                   -o ${RUST_XV126_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/tests-asn1c-compiler/126-per-extensions-OK.asn1
    COMMENT "Generating Rust from 126-per-extensions-OK.asn1"
)
add_custom_target(gen_rust_xer_vectors_126 ALL DEPENDS ${RUST_XV126_GEN_DIR}/lib.rs)

if(WITH_BER_RUNTIME_TEST)
    add_test(NAME rust_xer_vectors_126
        COMMAND ${CARGO_EXECUTABLE} run --quiet --manifest-path
                ${CMAKE_CURRENT_SOURCE_DIR}/rust/xer_vectors_126/Cargo.toml --
                ${CMAKE_CURRENT_SOURCE_DIR}/tests-c-compiler/data-126)
    set_tests_properties(rust_xer_vectors_126 PROPERTIES
        TIMEOUT 60 LABELS "rust"
        ENVIRONMENT "ASN1CPP_RUST_XV126_GEN_DIR=${RUST_XV126_GEN_DIR}")
endif()

# Rust leg of the real asn1c data-202 XER-vector fixture cross-validation —
# same schema (202-XIOTCertificate-OK.asn1), same real ground-truth s1.xer
# fixture, same field-value/BER-round-trip assertions as the C++
# xer_vectors_202 test above; see tests/rust/xer_vectors_202/src/main.rs for
# the full port. Own output directory, same reasoning as RUST_XV70_GEN_DIR
# above.
set(RUST_XV202_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_rust_xer_vectors_202)
add_custom_command(
    OUTPUT  ${RUST_XV202_GEN_DIR}/lib.rs
    COMMAND ${CMAKE_COMMAND} -E make_directory ${RUST_XV202_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> --target=rust
                                   ${CMAKE_CURRENT_SOURCE_DIR}/tests-asn1c-compiler/202-XIOTCertificate-OK.asn1
                                   -o ${RUST_XV202_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/tests-asn1c-compiler/202-XIOTCertificate-OK.asn1
    COMMENT "Generating Rust from 202-XIOTCertificate-OK.asn1"
)
add_custom_target(gen_rust_xer_vectors_202 ALL DEPENDS ${RUST_XV202_GEN_DIR}/lib.rs)

if(WITH_BER_RUNTIME_TEST)
    add_test(NAME rust_xer_vectors_202
        COMMAND ${CARGO_EXECUTABLE} run --quiet --manifest-path
                ${CMAKE_CURRENT_SOURCE_DIR}/rust/xer_vectors_202/Cargo.toml --
                ${CMAKE_CURRENT_SOURCE_DIR}/tests-c-compiler/data-202)
    set_tests_properties(rust_xer_vectors_202 PROPERTIES
        TIMEOUT 60 LABELS "rust"
        ENVIRONMENT "ASN1CPP_RUST_XV202_GEN_DIR=${RUST_XV202_GEN_DIR}")
endif()

# Rust leg of the unknown CHOICE extension alternative test — see
# tests/rust/choice_unknown_ext/src/main.rs.
set(RUST_CUE_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_rust_choice_unknown_ext)
add_custom_command(
    OUTPUT  ${RUST_CUE_GEN_DIR}/lib.rs
    COMMAND ${CMAKE_COMMAND} -E make_directory ${RUST_CUE_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> --target=rust
                                   ${CMAKE_CURRENT_SOURCE_DIR}/asn1/per_choice_unknown_ext_test.asn1
                                   -o ${RUST_CUE_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/per_choice_unknown_ext_test.asn1
    COMMENT "Generating Rust from per_choice_unknown_ext_test.asn1"
)
add_custom_target(gen_rust_choice_unknown_ext ALL DEPENDS ${RUST_CUE_GEN_DIR}/lib.rs)

if(WITH_BER_RUNTIME_TEST)
    add_test(NAME rust_choice_unknown_ext
        COMMAND ${CARGO_EXECUTABLE} run --quiet --manifest-path
                ${CMAKE_CURRENT_SOURCE_DIR}/rust/choice_unknown_ext/Cargo.toml)
    set_tests_properties(rust_choice_unknown_ext PROPERTIES
        TIMEOUT 60 LABELS "rust"
        ENVIRONMENT "ASN1CPP_RUST_CUE_GEN_DIR=${RUST_CUE_GEN_DIR}")
endif()

# Rust leg of the items of a newer schema version (X.680 §52.1) — see
# tests/rust/unknown_items/src/main.rs (C++ legs: test_enum_unknown,
# test_choice_unknown).
set(RUST_UNK_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_rust_unknown_items)
add_custom_command(
    OUTPUT  ${RUST_UNK_GEN_DIR}/lib.rs
    COMMAND ${CMAKE_COMMAND} -E make_directory ${RUST_UNK_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> --target=rust
                                   ${CMAKE_CURRENT_SOURCE_DIR}/asn1/enum_unknown_test.asn1
                                   ${CMAKE_CURRENT_SOURCE_DIR}/asn1/choice_unknown_test.asn1
                                   -o ${RUST_UNK_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/enum_unknown_test.asn1
                    ${CMAKE_CURRENT_SOURCE_DIR}/asn1/choice_unknown_test.asn1
    COMMENT "Generating Rust from enum_unknown_test.asn1 + choice_unknown_test.asn1"
)
add_custom_target(gen_rust_unknown_items ALL DEPENDS ${RUST_UNK_GEN_DIR}/lib.rs)

if(WITH_BER_RUNTIME_TEST)
    add_test(NAME rust_unknown_items
        COMMAND ${CARGO_EXECUTABLE} run --quiet --manifest-path
                ${CMAKE_CURRENT_SOURCE_DIR}/rust/unknown_items/Cargo.toml)
    set_tests_properties(rust_unknown_items PROPERTIES
        TIMEOUT 60 LABELS "rust"
        ENVIRONMENT "ASN1CPP_RUST_UNK_GEN_DIR=${RUST_UNK_GEN_DIR}")
endif()

# Rust leg of the decode nesting limit test — see
# tests/rust/decode_depth/src/main.rs (C++ leg: test_self_ref_choice).
set(RUST_DEPTH_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_rust_decode_depth)
add_custom_command(
    OUTPUT  ${RUST_DEPTH_GEN_DIR}/lib.rs
    COMMAND ${CMAKE_COMMAND} -E make_directory ${RUST_DEPTH_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> --target=rust
                                   ${CMAKE_CURRENT_SOURCE_DIR}/asn1/self_ref_choice_test.asn1
                                   -o ${RUST_DEPTH_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/self_ref_choice_test.asn1
    COMMENT "Generating Rust from self_ref_choice_test.asn1"
)
add_custom_target(gen_rust_decode_depth ALL DEPENDS ${RUST_DEPTH_GEN_DIR}/lib.rs)

if(WITH_BER_RUNTIME_TEST)
    add_test(NAME rust_decode_depth
        COMMAND ${CARGO_EXECUTABLE} run --quiet --manifest-path
                ${CMAKE_CURRENT_SOURCE_DIR}/rust/decode_depth/Cargo.toml)
    set_tests_properties(rust_decode_depth PROPERTIES
        TIMEOUT 60 LABELS "rust"
        ENVIRONMENT "ASN1CPP_RUST_DEPTH_GEN_DIR=${RUST_DEPTH_GEN_DIR}")
endif()

# Rust leg of the REAL DEFAULT test — see tests/rust/real_default/src/main.rs
# (C++ leg: test_real_default).
set(RUST_REAL_DEFAULT_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_rust_real_default)
add_custom_command(
    OUTPUT  ${RUST_REAL_DEFAULT_GEN_DIR}/lib.rs
    COMMAND ${CMAKE_COMMAND} -E make_directory ${RUST_REAL_DEFAULT_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> --target=rust
            ${CMAKE_CURRENT_SOURCE_DIR}/asn1/real_default_test.asn1
            -o ${RUST_REAL_DEFAULT_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/real_default_test.asn1
    COMMENT "Generating Rust from real_default_test.asn1"
)
add_custom_target(gen_rust_real_default ALL DEPENDS ${RUST_REAL_DEFAULT_GEN_DIR}/lib.rs)

if(WITH_BER_RUNTIME_TEST)
    add_test(NAME rust_real_default
        COMMAND ${CARGO_EXECUTABLE} run --quiet --manifest-path
                ${CMAKE_CURRENT_SOURCE_DIR}/rust/real_default/Cargo.toml)
    set_tests_properties(rust_real_default PROPERTIES
        TIMEOUT 120 LABELS "rust"
        ENVIRONMENT "ASN1CPP_RUST_GEN_DIR=${RUST_REAL_DEFAULT_GEN_DIR}")
endif()

# Rust legs of the type-assignment tag, wrong-tag, XMLValueList and inline
# SEQUENCE OF ENUMERATED tests — see tests/rust/<name>/src/main.rs (C++
# legs: test_typedef_tag, test_wrong_tag, test_xer_value_list,
# test_inline_seqof_enum).
set(inline_seqof_enum_EXTRA_SCHEMAS ${CMAKE_CURRENT_SOURCE_DIR}/asn1/inline_seqof_deep_test.asn1)
foreach(leg typedef_tag wrong_tag xer_value_list inline_seqof_enum enum_item_names xer_layout)
    set(gen_dir ${CMAKE_CURRENT_BINARY_DIR}/gen_rust_${leg})
    add_custom_command(
        OUTPUT  ${gen_dir}/lib.rs
        COMMAND ${CMAKE_COMMAND} -E make_directory ${gen_dir}
        COMMAND $<TARGET_FILE:asn1cpp> --target=rust
                ${CMAKE_CURRENT_SOURCE_DIR}/asn1/${leg}_test.asn1 ${${leg}_EXTRA_SCHEMAS}
                -o ${gen_dir}
        DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/${leg}_test.asn1 ${${leg}_EXTRA_SCHEMAS}
        COMMENT "Generating Rust from ${leg}_test.asn1"
    )
    add_custom_target(gen_rust_${leg} ALL DEPENDS ${gen_dir}/lib.rs)

    if(WITH_BER_RUNTIME_TEST)
        add_test(NAME rust_${leg}
            COMMAND ${CARGO_EXECUTABLE} run --quiet --manifest-path
                    ${CMAKE_CURRENT_SOURCE_DIR}/rust/${leg}/Cargo.toml)
        set_tests_properties(rust_${leg} PROPERTIES
            TIMEOUT 120 LABELS "rust"
            ENVIRONMENT "ASN1CPP_RUST_GEN_DIR=${gen_dir}")
    endif()
endforeach()

# Rust leg of the REAL constraint test — see tests/rust/real_constraint/src/main.rs
# (C++ leg: test_real_constraint).
set(RUST_REAL_CONSTRAINT_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_rust_real_constraint)
add_custom_command(
    OUTPUT  ${RUST_REAL_CONSTRAINT_GEN_DIR}/lib.rs
    COMMAND ${CMAKE_COMMAND} -E make_directory ${RUST_REAL_CONSTRAINT_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> --target=rust
            ${CMAKE_CURRENT_SOURCE_DIR}/asn1/real_constraint_test.asn1
            -o ${RUST_REAL_CONSTRAINT_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/real_constraint_test.asn1
    COMMENT "Generating Rust from real_constraint_test.asn1"
)
add_custom_target(gen_rust_real_constraint ALL DEPENDS ${RUST_REAL_CONSTRAINT_GEN_DIR}/lib.rs)

if(WITH_BER_RUNTIME_TEST)
    add_test(NAME rust_real_constraint
        COMMAND ${CARGO_EXECUTABLE} run --quiet --manifest-path
                ${CMAKE_CURRENT_SOURCE_DIR}/rust/real_constraint/Cargo.toml)
    set_tests_properties(rust_real_constraint PROPERTIES
        TIMEOUT 120 LABELS "rust"
        ENVIRONMENT "ASN1CPP_RUST_GEN_DIR=${RUST_REAL_CONSTRAINT_GEN_DIR}")
endif()

# Rust leg of the constraint validation test — see tests/rust/validate/src/main.rs
# (C++ leg: test_validate).
set(RUST_VALIDATE_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_rust_validate)
add_custom_command(
    OUTPUT  ${RUST_VALIDATE_GEN_DIR}/lib.rs
    COMMAND ${CMAKE_COMMAND} -E make_directory ${RUST_VALIDATE_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> --target=rust
            ${CMAKE_CURRENT_SOURCE_DIR}/asn1/validate_test.asn1
            -o ${RUST_VALIDATE_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/validate_test.asn1
    COMMENT "Generating Rust from validate_test.asn1"
)
add_custom_target(gen_rust_validate ALL DEPENDS ${RUST_VALIDATE_GEN_DIR}/lib.rs)

if(WITH_BER_RUNTIME_TEST)
    add_test(NAME rust_validate
        COMMAND ${CARGO_EXECUTABLE} run --quiet --manifest-path
                ${CMAKE_CURRENT_SOURCE_DIR}/rust/validate/Cargo.toml)
    set_tests_properties(rust_validate PROPERTIES
        TIMEOUT 120 LABELS "rust"
        ENVIRONMENT "ASN1CPP_RUST_GEN_DIR=${RUST_VALIDATE_GEN_DIR}")
endif()

# Rust leg of the PER SIZE-violation test — see tests/rust/per_size_violation/src/main.rs
# (C++ leg: test_per_size_violation).
set(RUST_PER_SIZE_VIOL_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_rust_per_size_violation)
add_custom_command(
    OUTPUT  ${RUST_PER_SIZE_VIOL_GEN_DIR}/lib.rs
    COMMAND ${CMAKE_COMMAND} -E make_directory ${RUST_PER_SIZE_VIOL_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> --target=rust
            ${CMAKE_CURRENT_SOURCE_DIR}/asn1/per_size_violation_test.asn1
            -o ${RUST_PER_SIZE_VIOL_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/per_size_violation_test.asn1
    COMMENT "Generating Rust from per_size_violation_test.asn1"
)
add_custom_target(gen_rust_per_size_violation ALL DEPENDS ${RUST_PER_SIZE_VIOL_GEN_DIR}/lib.rs)

if(WITH_BER_RUNTIME_TEST)
    add_test(NAME rust_per_size_violation
        COMMAND ${CARGO_EXECUTABLE} run --quiet --manifest-path
                ${CMAKE_CURRENT_SOURCE_DIR}/rust/per_size_violation/Cargo.toml)
    set_tests_properties(rust_per_size_violation PROPERTIES
        TIMEOUT 120 LABELS "rust"
        ENVIRONMENT "ASN1CPP_RUST_GEN_DIR=${RUST_PER_SIZE_VIOL_GEN_DIR}")
endif()

# Rust leg of the PER SIZE-on-non-known-multiplier-strings test — see
# tests/rust/per_nkm_size/src/main.rs (C++ leg: test_per_nkm_size_*). One
# cargo target dir per mode, so the three runs don't rebuild each other.
foreach(_nkm strict visible mixed)
    set(_nkm_rdir ${CMAKE_CURRENT_BINARY_DIR}/gen_rust_per_nkm_size_${_nkm})
    add_custom_command(
        OUTPUT  ${_nkm_rdir}/lib.rs
        COMMAND ${CMAKE_COMMAND} -E make_directory ${_nkm_rdir}
        COMMAND $<TARGET_FILE:asn1cpp> --target=rust ${_nkm_opts_${_nkm}}
                ${CMAKE_CURRENT_SOURCE_DIR}/asn1/per_nkm_size_test.asn1
                -o ${_nkm_rdir}
        DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/per_nkm_size_test.asn1
                ${CMAKE_CURRENT_SOURCE_DIR}/asn1/per_nkm_size_mixed.json
        COMMENT "Generating Rust from per_nkm_size_test.asn1 (${_nkm})"
    )
    add_custom_target(gen_rust_per_nkm_size_${_nkm} ALL DEPENDS ${_nkm_rdir}/lib.rs)
    if(WITH_BER_RUNTIME_TEST)
        add_test(NAME rust_per_nkm_size_${_nkm}
            COMMAND ${CARGO_EXECUTABLE} run --quiet --manifest-path
                    ${CMAKE_CURRENT_SOURCE_DIR}/rust/per_nkm_size/Cargo.toml)
        set_tests_properties(rust_per_nkm_size_${_nkm} PROPERTIES
            TIMEOUT 120 LABELS "rust"
            ENVIRONMENT "ASN1CPP_RUST_GEN_DIR=${_nkm_rdir};NKM_MODE=${_nkm};CARGO_TARGET_DIR=${CMAKE_CURRENT_BINARY_DIR}/cargo_per_nkm_size_${_nkm}")
    endif()
endforeach()

# Rust leg of the SIZE(lb..MAX) / 64K-edge test — see tests/rust/size_lower_bound/src/main.rs
# (C++ leg: test_size_lower_bound).
set(RUST_SIZE_LB_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_rust_size_lower_bound)
add_custom_command(
    OUTPUT  ${RUST_SIZE_LB_GEN_DIR}/lib.rs
    COMMAND ${CMAKE_COMMAND} -E make_directory ${RUST_SIZE_LB_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> --target=rust
            ${CMAKE_CURRENT_SOURCE_DIR}/asn1/size_lower_bound_test.asn1
            -o ${RUST_SIZE_LB_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/size_lower_bound_test.asn1
    COMMENT "Generating Rust from size_lower_bound_test.asn1"
)
add_custom_target(gen_rust_size_lower_bound ALL DEPENDS ${RUST_SIZE_LB_GEN_DIR}/lib.rs)

if(WITH_BER_RUNTIME_TEST)
    add_test(NAME rust_size_lower_bound
        COMMAND ${CARGO_EXECUTABLE} run --quiet --manifest-path
                ${CMAKE_CURRENT_SOURCE_DIR}/rust/size_lower_bound/Cargo.toml)
    set_tests_properties(rust_size_lower_bound PROPERTIES
        TIMEOUT 120 LABELS "rust"
        ENVIRONMENT "ASN1CPP_RUST_GEN_DIR=${RUST_SIZE_LB_GEN_DIR}")
endif()

# Rust leg of the PER zero-width SEQUENCE OF items test — see
# tests/rust/zero_width_items/src/main.rs (C++ leg: test_zero_width_items).
set(RUST_ZW_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_rust_zero_width_items)
add_custom_command(
    OUTPUT  ${RUST_ZW_GEN_DIR}/lib.rs
    COMMAND ${CMAKE_COMMAND} -E make_directory ${RUST_ZW_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> --target=rust
            ${CMAKE_CURRENT_SOURCE_DIR}/asn1/zero_width_items_test.asn1
            -o ${RUST_ZW_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/zero_width_items_test.asn1
    COMMENT "Generating Rust from zero_width_items_test.asn1"
)
add_custom_target(gen_rust_zero_width_items ALL DEPENDS ${RUST_ZW_GEN_DIR}/lib.rs)

if(WITH_BER_RUNTIME_TEST)
    add_test(NAME rust_zero_width_items
        COMMAND ${CARGO_EXECUTABLE} run --quiet --manifest-path
                ${CMAKE_CURRENT_SOURCE_DIR}/rust/zero_width_items/Cargo.toml)
    set_tests_properties(rust_zero_width_items PROPERTIES
        TIMEOUT 120 LABELS "rust"
        ENVIRONMENT "ASN1CPP_RUST_GEN_DIR=${RUST_ZW_GEN_DIR}")
endif()

# The generated lib.rs asserts at compile time that asn1cpp-wire is the
# compiler's version: against a copy of the crate set to ASN1CPP_OTHER_VERSION it does not
# compile, with the assertion's message.
if(WITH_BER_RUNTIME_TEST)
    set(_dir ${CMAKE_CURRENT_BINARY_DIR}/rust_runtime_version_mismatch)
    add_test(NAME rust_runtime_version_mismatch
        COMMAND sh -c "set -e; rm -rf '${_dir}/gen' '${_dir}/wire' '${_dir}/Cargo.toml'; mkdir -p '${_dir}'; \
                       cp -r '${CMAKE_SOURCE_DIR}/rust-runtime/wire' '${_dir}/wire'; rm -rf '${_dir}/wire/target'; \
                       sed -i 's/^version = .*/version = \"${ASN1CPP_OTHER_VERSION}\"/' '${_dir}/wire/Cargo.toml'; \
                       '$<TARGET_FILE:asn1cpp>' --target=rust '${CMAKE_CURRENT_SOURCE_DIR}/asn1/simple_seq.asn1' \
                           -o '${_dir}/gen' >/dev/null; \
                       printf '[package]\\nname = \"version-mismatch\"\\nversion = \"0.0.0\"\\nedition = \"2021\"\\npublish = false\\n\\n[lib]\\npath = \"gen/lib.rs\"\\n\\n[dependencies]\\nasn1cpp-wire = { path = \"wire\" }\\n\\n[workspace]\\n' > '${_dir}/Cargo.toml'; \
                       ! '${CARGO_EXECUTABLE}' check --quiet --offline --manifest-path '${_dir}/Cargo.toml' 2>&1")
    set_tests_properties(rust_runtime_version_mismatch PROPERTIES TIMEOUT 300 LABELS "rust"
        PASS_REGULAR_EXPRESSION "generated by asn1cpp ${PROJECT_VERSION} for the asn1cpp-wire runtime of that version")
endif()

# Rust OPTIONAL untagged-CHOICE member test — see tests/rust/optional_untagged_choice/src/main.rs.
set(RUST_OPT_UNTAGGED_CHOICE_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_rust_optional_untagged_choice)
add_custom_command(
    OUTPUT  ${RUST_OPT_UNTAGGED_CHOICE_GEN_DIR}/lib.rs
    COMMAND ${CMAKE_COMMAND} -E make_directory ${RUST_OPT_UNTAGGED_CHOICE_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> --target=rust
            ${CMAKE_CURRENT_SOURCE_DIR}/asn1/fuzz_test.asn1
            -o ${RUST_OPT_UNTAGGED_CHOICE_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/fuzz_test.asn1
    COMMENT "Generating Rust from fuzz_test.asn1"
)
add_custom_target(gen_rust_optional_untagged_choice ALL DEPENDS ${RUST_OPT_UNTAGGED_CHOICE_GEN_DIR}/lib.rs)

if(WITH_BER_RUNTIME_TEST)
    add_test(NAME rust_optional_untagged_choice
        COMMAND ${CARGO_EXECUTABLE} run --quiet --manifest-path
                ${CMAKE_CURRENT_SOURCE_DIR}/rust/optional_untagged_choice/Cargo.toml)
    set_tests_properties(rust_optional_untagged_choice PROPERTIES
        TIMEOUT 120 LABELS "rust"
        ENVIRONMENT "ASN1CPP_RUST_GEN_DIR=${RUST_OPT_UNTAGGED_CHOICE_GEN_DIR}")
endif()

# Rust leg of the REAL JER base-constraint test — see tests/rust/real_jer_base/src/main.rs
# (C++ leg: test_real_jer_base).
set(RUST_REAL_JER_BASE_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_rust_real_jer_base)
add_custom_command(
    OUTPUT  ${RUST_REAL_JER_BASE_GEN_DIR}/lib.rs
    COMMAND ${CMAKE_COMMAND} -E make_directory ${RUST_REAL_JER_BASE_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> --target=rust
            ${CMAKE_CURRENT_SOURCE_DIR}/asn1/real_jer_base_test.asn1
            -o ${RUST_REAL_JER_BASE_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/real_jer_base_test.asn1
    COMMENT "Generating Rust from real_jer_base_test.asn1"
)
add_custom_target(gen_rust_real_jer_base ALL DEPENDS ${RUST_REAL_JER_BASE_GEN_DIR}/lib.rs)

if(WITH_BER_RUNTIME_TEST)
    add_test(NAME rust_real_jer_base
        COMMAND ${CARGO_EXECUTABLE} run --quiet --manifest-path
                ${CMAKE_CURRENT_SOURCE_DIR}/rust/real_jer_base/Cargo.toml)
    set_tests_properties(rust_real_jer_base PROPERTIES
        TIMEOUT 120 LABELS "rust"
        ENVIRONMENT "ASN1CPP_RUST_GEN_DIR=${RUST_REAL_JER_BASE_GEN_DIR}")
endif()

# Rust leg of the JER string-escape test — see tests/rust/jer_escape/src/main.rs
# (C++ leg: test_jer_escape).
set(RUST_JER_ESCAPE_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_rust_jer_escape)
add_custom_command(
    OUTPUT  ${RUST_JER_ESCAPE_GEN_DIR}/lib.rs
    COMMAND ${CMAKE_COMMAND} -E make_directory ${RUST_JER_ESCAPE_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> --target=rust
            ${CMAKE_CURRENT_SOURCE_DIR}/asn1/jer_escape_test.asn1
            -o ${RUST_JER_ESCAPE_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/jer_escape_test.asn1
    COMMENT "Generating Rust from jer_escape_test.asn1"
)
add_custom_target(gen_rust_jer_escape ALL DEPENDS ${RUST_JER_ESCAPE_GEN_DIR}/lib.rs)

if(WITH_BER_RUNTIME_TEST)
    add_test(NAME rust_jer_escape
        COMMAND ${CARGO_EXECUTABLE} run --quiet --manifest-path
                ${CMAKE_CURRENT_SOURCE_DIR}/rust/jer_escape/Cargo.toml)
    set_tests_properties(rust_jer_escape PROPERTIES
        TIMEOUT 120 LABELS "rust"
        ENVIRONMENT "ASN1CPP_RUST_GEN_DIR=${RUST_JER_ESCAPE_GEN_DIR}")
endif()

# Rust leg of the JER null-for-absent-member test — see
# tests/rust/jer_null_absent/src/main.rs (C++ leg: test_jer_null_absent).
set(RUST_JER_NULL_ABSENT_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_rust_jer_null_absent)
add_custom_command(
    OUTPUT  ${RUST_JER_NULL_ABSENT_GEN_DIR}/lib.rs
    COMMAND ${CMAKE_COMMAND} -E make_directory ${RUST_JER_NULL_ABSENT_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> --target=rust
            ${CMAKE_CURRENT_SOURCE_DIR}/asn1/jer_null_absent_test.asn1
            -o ${RUST_JER_NULL_ABSENT_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/jer_null_absent_test.asn1
    COMMENT "Generating Rust from jer_null_absent_test.asn1"
)
add_custom_target(gen_rust_jer_null_absent ALL DEPENDS ${RUST_JER_NULL_ABSENT_GEN_DIR}/lib.rs)

if(WITH_BER_RUNTIME_TEST)
    add_test(NAME rust_jer_null_absent
        COMMAND ${CARGO_EXECUTABLE} run --quiet --manifest-path
                ${CMAKE_CURRENT_SOURCE_DIR}/rust/jer_null_absent/Cargo.toml)
    set_tests_properties(rust_jer_null_absent PROPERTIES
        TIMEOUT 120 LABELS "rust"
        ENVIRONMENT "ASN1CPP_RUST_GEN_DIR=${RUST_JER_NULL_ABSENT_GEN_DIR}")
endif()

# Rust leg of the contained-values test — see tests/rust/containing/src/main.rs
# (C++ leg: test_containing).
set(RUST_CONTAINING_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_rust_containing)
add_custom_command(
    OUTPUT  ${RUST_CONTAINING_GEN_DIR}/lib.rs
    COMMAND ${CMAKE_COMMAND} -E make_directory ${RUST_CONTAINING_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> --target=rust
            ${CMAKE_CURRENT_SOURCE_DIR}/asn1/containing_test.asn1
            --container-config=${CMAKE_CURRENT_SOURCE_DIR}/asn1/containing_test.container.json
            -o ${RUST_CONTAINING_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/containing_test.asn1
            ${CMAKE_CURRENT_SOURCE_DIR}/asn1/containing_test.container.json
    COMMENT "Generating Rust from containing_test.asn1"
)
add_custom_target(gen_rust_containing ALL DEPENDS ${RUST_CONTAINING_GEN_DIR}/lib.rs)

if(WITH_BER_RUNTIME_TEST)
    add_test(NAME rust_containing
        COMMAND ${CARGO_EXECUTABLE} run --quiet --manifest-path
                ${CMAKE_CURRENT_SOURCE_DIR}/rust/containing/Cargo.toml)
    set_tests_properties(rust_containing PROPERTIES
        TIMEOUT 120 LABELS "rust"
        ENVIRONMENT "ASN1CPP_RUST_CONTAINING_GEN_DIR=${RUST_CONTAINING_GEN_DIR}")
endif()

# Fixed-seed fuzz smoke run for the Rust decoders — see
# tests/rust/fuzz_smoke/src/main.rs (C++ counterpart: fuzz_ber).
set(RUST_FUZZ_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_rust_fuzz_smoke)
add_custom_command(
    OUTPUT  ${RUST_FUZZ_GEN_DIR}/lib.rs
    COMMAND ${CMAKE_COMMAND} -E make_directory ${RUST_FUZZ_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> --target=rust
                                   ${CMAKE_CURRENT_SOURCE_DIR}/asn1/roundtrip_test.asn1
                                   -o ${RUST_FUZZ_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/roundtrip_test.asn1
    COMMENT "Generating Rust from roundtrip_test.asn1"
)
add_custom_target(gen_rust_fuzz_smoke ALL DEPENDS ${RUST_FUZZ_GEN_DIR}/lib.rs)

if(WITH_BER_RUNTIME_TEST)
    add_test(NAME rust_fuzz_smoke
        COMMAND ${CARGO_EXECUTABLE} run --quiet --manifest-path
                ${CMAKE_CURRENT_SOURCE_DIR}/rust/fuzz_smoke/Cargo.toml)
    set_tests_properties(rust_fuzz_smoke PROPERTIES
        TIMEOUT 60 LABELS "rust"
        ENVIRONMENT "ASN1CPP_RUST_FUZZ_GEN_DIR=${RUST_FUZZ_GEN_DIR}")
endif()

# Rust leg of the extension addition group test — see tests/rust/ext_group/src/main.rs.
set(RUST_EXTGRP_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_rust_ext_group)
add_custom_command(
    OUTPUT  ${RUST_EXTGRP_GEN_DIR}/lib.rs
    COMMAND ${CMAKE_COMMAND} -E make_directory ${RUST_EXTGRP_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> --target=rust
                                   ${CMAKE_CURRENT_SOURCE_DIR}/asn1/per_ext_group_test.asn1
                                   -o ${RUST_EXTGRP_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/per_ext_group_test.asn1
    COMMENT "Generating Rust from per_ext_group_test.asn1"
)
add_custom_target(gen_rust_ext_group ALL DEPENDS ${RUST_EXTGRP_GEN_DIR}/lib.rs)

if(WITH_BER_RUNTIME_TEST)
    add_test(NAME rust_ext_group
        COMMAND ${CARGO_EXECUTABLE} run --quiet --manifest-path
                ${CMAKE_CURRENT_SOURCE_DIR}/rust/ext_group/Cargo.toml)
    set_tests_properties(rust_ext_group PROPERTIES
        TIMEOUT 60 LABELS "rust"
        ENVIRONMENT "ASN1CPP_RUST_EXTGRP_GEN_DIR=${RUST_EXTGRP_GEN_DIR}")
endif()

# Rust leg of the SET component order test — see tests/rust/set_order/src/main.rs.
set(RUST_SETORD_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_rust_set_order)
add_custom_command(
    OUTPUT  ${RUST_SETORD_GEN_DIR}/lib.rs
    COMMAND ${CMAKE_COMMAND} -E make_directory ${RUST_SETORD_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> --target=rust
                                   ${CMAKE_CURRENT_SOURCE_DIR}/asn1/per_set_order_test.asn1
                                   -o ${RUST_SETORD_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/per_set_order_test.asn1
    COMMENT "Generating Rust from per_set_order_test.asn1"
)
add_custom_target(gen_rust_set_order ALL DEPENDS ${RUST_SETORD_GEN_DIR}/lib.rs)

if(WITH_BER_RUNTIME_TEST)
    add_test(NAME rust_set_order
        COMMAND ${CARGO_EXECUTABLE} run --quiet --manifest-path
                ${CMAKE_CURRENT_SOURCE_DIR}/rust/set_order/Cargo.toml)
    set_tests_properties(rust_set_order PROPERTIES
        TIMEOUT 60 LABELS "rust"
        ENVIRONMENT "ASN1CPP_RUST_SETORD_GEN_DIR=${RUST_SETORD_GEN_DIR}")
endif()

# Rust leg of the EXPLICIT-tagged CHOICE test — see tests/rust/explicit_tagged_choice/src/main.rs.
set(RUST_EXPTAGCH_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_rust_explicit_tagged_choice)
add_custom_command(
    OUTPUT  ${RUST_EXPTAGCH_GEN_DIR}/lib.rs
    COMMAND ${CMAKE_COMMAND} -E make_directory ${RUST_EXPTAGCH_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> --target=rust
                                   ${CMAKE_CURRENT_SOURCE_DIR}/asn1/explicit_tagged_choice_test.asn1
                                   -o ${RUST_EXPTAGCH_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/explicit_tagged_choice_test.asn1
    COMMENT "Generating Rust from explicit_tagged_choice_test.asn1"
)
add_custom_target(gen_rust_explicit_tagged_choice ALL DEPENDS ${RUST_EXPTAGCH_GEN_DIR}/lib.rs)

if(WITH_BER_RUNTIME_TEST)
    add_test(NAME rust_explicit_tagged_choice
        COMMAND ${CARGO_EXECUTABLE} run --quiet --manifest-path
                ${CMAKE_CURRENT_SOURCE_DIR}/rust/explicit_tagged_choice/Cargo.toml)
    set_tests_properties(rust_explicit_tagged_choice PROPERTIES
        TIMEOUT 60 LABELS "rust"
        ENVIRONMENT "ASN1CPP_RUST_EXPTAGCH_GEN_DIR=${RUST_EXPTAGCH_GEN_DIR}")
endif()

# Rust leg of per_int64_bounds_test.asn1 (tests/rust/per_int64_bounds).
set(RUST_INT64B_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_rust_per_int64_bounds)
add_custom_command(
    OUTPUT  ${RUST_INT64B_GEN_DIR}/lib.rs
    COMMAND ${CMAKE_COMMAND} -E make_directory ${RUST_INT64B_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> --target=rust
                                   ${CMAKE_CURRENT_SOURCE_DIR}/asn1/per_int64_bounds_test.asn1
                                   -o ${RUST_INT64B_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/per_int64_bounds_test.asn1
    COMMENT "Generating Rust from per_int64_bounds_test.asn1"
)
add_custom_target(gen_rust_per_int64_bounds ALL DEPENDS ${RUST_INT64B_GEN_DIR}/lib.rs)

if(WITH_BER_RUNTIME_TEST)
    add_test(NAME rust_per_int64_bounds
        COMMAND ${CARGO_EXECUTABLE} run --quiet --manifest-path
                ${CMAKE_CURRENT_SOURCE_DIR}/rust/per_int64_bounds/Cargo.toml)
    set_tests_properties(rust_per_int64_bounds PROPERTIES
        TIMEOUT 60 LABELS "rust"
        ENVIRONMENT "ASN1CPP_RUST_GEN_DIR=${RUST_INT64B_GEN_DIR}")
endif()

# Rust leg of per_named_bits_test.asn1 (tests/rust/per_named_bits).
set(RUST_NAMEDBITS_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_rust_per_named_bits)
add_custom_command(
    OUTPUT  ${RUST_NAMEDBITS_GEN_DIR}/lib.rs
    COMMAND ${CMAKE_COMMAND} -E make_directory ${RUST_NAMEDBITS_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> --target=rust
                                   ${CMAKE_CURRENT_SOURCE_DIR}/asn1/per_named_bits_test.asn1
                                   -o ${RUST_NAMEDBITS_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/asn1/per_named_bits_test.asn1
    COMMENT "Generating Rust from per_named_bits_test.asn1"
)
add_custom_target(gen_rust_per_named_bits ALL DEPENDS ${RUST_NAMEDBITS_GEN_DIR}/lib.rs)

if(WITH_BER_RUNTIME_TEST)
    add_test(NAME rust_per_named_bits
        COMMAND ${CARGO_EXECUTABLE} run --quiet --manifest-path
                ${CMAKE_CURRENT_SOURCE_DIR}/rust/per_named_bits/Cargo.toml)
    set_tests_properties(rust_per_named_bits PROPERTIES
        TIMEOUT 60 LABELS "rust"
        ENVIRONMENT "ASN1CPP_RUST_GEN_DIR=${RUST_NAMEDBITS_GEN_DIR}")
endif()

# Rust leg of the deeply nested anonymous CHOICE-in-CHOICE regression
# (201-nested-choice-name-collision-OK.asn1, #437) — see
# tests/rust/nested_choice_201/src/main.rs for the full rationale.
set(RUST_NC201_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_rust_nested_choice_201)
add_custom_command(
    OUTPUT  ${RUST_NC201_GEN_DIR}/lib.rs
    COMMAND ${CMAKE_COMMAND} -E make_directory ${RUST_NC201_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> --target=rust
                                   ${CMAKE_CURRENT_SOURCE_DIR}/tests-asn1c-compiler/201-nested-choice-name-collision-OK.asn1
                                   -o ${RUST_NC201_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/tests-asn1c-compiler/201-nested-choice-name-collision-OK.asn1
    COMMENT "Generating Rust from 201-nested-choice-name-collision-OK.asn1"
)
add_custom_target(gen_rust_nested_choice_201 ALL DEPENDS ${RUST_NC201_GEN_DIR}/lib.rs)

if(WITH_BER_RUNTIME_TEST)
    add_test(NAME rust_nested_choice_201
        COMMAND ${CARGO_EXECUTABLE} run --quiet --manifest-path
                ${CMAKE_CURRENT_SOURCE_DIR}/rust/nested_choice_201/Cargo.toml)
    set_tests_properties(rust_nested_choice_201 PROPERTIES
        TIMEOUT 60 LABELS "rust"
        ENVIRONMENT "ASN1CPP_RUST_NC201_GEN_DIR=${RUST_NC201_GEN_DIR}")
endif()

# Rust leg of the directly self-referential CHOICE regression
# (203-automatic-tags-OK.asn1's RecChoice, #447) — see
# tests/rust/self_ref_choice_203/src/main.rs for the full rationale.
set(RUST_SRC203_GEN_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen_rust_self_ref_choice_203)
add_custom_command(
    OUTPUT  ${RUST_SRC203_GEN_DIR}/lib.rs
    COMMAND ${CMAKE_COMMAND} -E make_directory ${RUST_SRC203_GEN_DIR}
    COMMAND $<TARGET_FILE:asn1cpp> --target=rust
                                   ${CMAKE_CURRENT_SOURCE_DIR}/tests-asn1c-compiler/203-automatic-tags-OK.asn1
                                   -o ${RUST_SRC203_GEN_DIR}
    DEPENDS asn1cpp ${CMAKE_CURRENT_SOURCE_DIR}/tests-asn1c-compiler/203-automatic-tags-OK.asn1
    COMMENT "Generating Rust from 203-automatic-tags-OK.asn1"
)
add_custom_target(gen_rust_self_ref_choice_203 ALL DEPENDS ${RUST_SRC203_GEN_DIR}/lib.rs)

if(WITH_BER_RUNTIME_TEST)
    add_test(NAME rust_self_ref_choice_203
        COMMAND ${CARGO_EXECUTABLE} run --quiet --manifest-path
                ${CMAKE_CURRENT_SOURCE_DIR}/rust/self_ref_choice_203/Cargo.toml)
    set_tests_properties(rust_self_ref_choice_203 PROPERTIES
        TIMEOUT 60 LABELS "rust"
        ENVIRONMENT "ASN1CPP_RUST_SRC203_GEN_DIR=${RUST_SRC203_GEN_DIR}")
endif()

# gambas-asn1#309: Rust-codegen sweep across tests/asn1/*.asn1 — the Rust
# equivalent of validate_parser.py's C++ parser-conformance sweep (that one
# lives outside this repo, asn1cpp-validation-tools/, because it also needs
# asn1c; this one only needs asn1cpp + cargo, so it's wired into this repo's
# own ctest like every other Rust check here). No requirement that every
# fixture passes — validate_rust_codegen.py itself only exits non-zero on a
# real codegen crash, never on a "construct not yet supported" compile
# failure, so this test stays green as coverage gaps get found and fixed
# incrementally rather than gating the build on 100% coverage.
if(WITH_BER_RUNTIME_TEST)
    add_test(NAME rust_codegen_sweep
        COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/rust/validate_rust_codegen.py
                --asn1cpp-bin $<TARGET_FILE:asn1cpp>
                --cargo ${CARGO_EXECUTABLE})
    set_tests_properties(rust_codegen_sweep PROPERTIES
        TIMEOUT 300 LABELS "rust")

    # Same sweep, ~3x the file count (tests-asn1c-compiler/'s ~207 files vs
    # tests/asn1/'s 68) — kept as its own ctest entry rather than folded
    # into --corpus=all above, so a slow/flaky run in the much bigger,
    # never-written-for-this-compiler corpus doesn't block the fast one on
    # every build. See validate_rust_codegen.py's own module doc for what
    # "codegen" (gating) vs "reject" (informational) means for this corpus
    # specifically, and tests/rust_codegen_known_crashes.txt for already-
    # filed, already-tracked hard crashes.
    add_test(NAME rust_codegen_sweep_asn1c_compiler
        COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/rust/validate_rust_codegen.py
                --asn1cpp-bin $<TARGET_FILE:asn1cpp>
                --cargo ${CARGO_EXECUTABLE}
                --corpus asn1c-compiler)
    set_tests_properties(rust_codegen_sweep_asn1c_compiler PROPERTIES
        TIMEOUT 300 LABELS "rust")
endif()

# Cross-language descriptor-table diff (validation-tools/table_diff,
# doc/backend-guide.md Appendix A): the C++ and Rust runtimes dump every
# generated type's tables and the dumps must match field by field. ctest
# takes the small tests/ schemas of the default target list
# (validation-tools/table_diff/targets.txt); CI's xval workers run the whole
# list, the large example schemas included, one shard per worker.
if(WITH_BER_RUNTIME_TEST)
    add_test(NAME table_diff_cpp_rust
        COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_SOURCE_DIR}/validation-tools/table_diff/table_diff.py
                --lang cpp,rust --target tests/ -j 2)
    # Both table diffs build the C++ leg of a schema in the same directory.
    set_tests_properties(table_diff_cpp_rust PROPERTIES
        TIMEOUT 600 LABELS "rust" RESOURCE_LOCK table_diff_testbuild)
endif()

# The same diff for the Java runtime, on the tests/ schemas the Java backend
# emits so far (validation-tools/table_diff/java_targets.txt); the ETSI LI
# schema of that list runs on the xval workers.
if(WITH_JAVA_RUNTIME_TEST)
    add_test(NAME table_diff_cpp_java
        COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_SOURCE_DIR}/validation-tools/table_diff/table_diff.py
                --lang cpp,java --target tests/ -j 2)
    set_tests_properties(table_diff_cpp_java PROPERTIES
        TIMEOUT 600 LABELS "java" RESOURCE_LOCK "java_runtime_build;table_diff_testbuild")
endif()

# Java examples: build with plain javac and diff their output against the
# C++ examples' committed expected output.
if(WITH_JAVA_RUNTIME_TEST)
    add_test(NAME java_example_contact_book
        COMMAND make -C ${CMAKE_SOURCE_DIR}/examples/contact-book/java test
                ASNCPP=$<TARGET_FILE:asn1cpp>)
    set_tests_properties(java_example_contact_book PROPERTIES TIMEOUT 300 LABELS "java")
    add_test(NAME java_example_nested_decoder
        COMMAND make -C ${CMAKE_SOURCE_DIR}/examples/sample.source.ETSI-LI-PS-PDU/java-nested-decoder test
                ASNCPP=$<TARGET_FILE:asn1cpp>)
    set_tests_properties(java_example_nested_decoder PROPERTIES TIMEOUT 600 LABELS "java")
    # Generated Java refers to the runtime's version marker class: without
    # it (a runtime of another version) the generated code does not compile.
    set(_dir ${CMAKE_CURRENT_BINARY_DIR}/runtime_version_mismatch)
    add_test(NAME java_runtime_version_mismatch
        COMMAND sh -c "set -e; rm -rf '${_dir}'; mkdir -p '${_dir}/classes'; \
                       '$<TARGET_FILE:asn1cpp>' --target=java --package=p \
                           '${CMAKE_CURRENT_SOURCE_DIR}/asn1/simple_seq.asn1' -o '${_dir}/gen' >/dev/null; \
                       find '${CMAKE_SOURCE_DIR}/java-runtime/src/main/java' -name '*.java' ! -name 'RuntimeVersion_*' > '${_dir}/srcs'; \
                       find '${_dir}/gen' -name '*.java' >> '${_dir}/srcs'; \
                       ! '${Java_JAVAC_EXECUTABLE}' -d '${_dir}/classes' @'${_dir}/srcs' 2>&1")
    set_tests_properties(java_runtime_version_mismatch PROPERTIES TIMEOUT 300 LABELS "java"
        PASS_REGULAR_EXPRESSION "cannot find symbol[^\n]*\n[^\n]*\n[^\n]*\n *symbol: *class RuntimeVersion_${PROJECT_VERSION_MAJOR}_${PROJECT_VERSION_MINOR}_${PROJECT_VERSION_PATCH}")
    # The published-artifact path: java-runtime as a Maven dependency
    # (gambasasn1-wire, from a private local repository) of a Maven build of
    # generated code. Needs mvn and, on first run, network for Maven's plugins.
    find_program(MVN_EXECUTABLE mvn)
    if(MVN_EXECUTABLE)
        add_test(NAME java_example_maven
            COMMAND make -C ${CMAKE_SOURCE_DIR}/examples/contact-book/maven test
                    ASNCPP=$<TARGET_FILE:asn1cpp> MVN=${MVN_EXECUTABLE})
        set_tests_properties(java_example_maven PROPERTIES TIMEOUT 600 LABELS "java"
            RESOURCE_LOCK java_runtime_build)
    endif()
endif()

# ---- Smoke matrix: 17 types × 4 flag combos (issue #27) --------------------
# Enable with: cmake -DWITH_SMOKE_MATRIX=ON  (default OFF; see Release Testing in doc/book.md)
if(WITH_SMOKE_MATRIX)
    add_test(NAME smoke_matrix
        COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/run_smoke_matrix.py
                --compiler $<TARGET_FILE:asn1cpp>
                --runtime-inc ${CMAKE_SOURCE_DIR}/runtime/include)
    set_tests_properties(smoke_matrix PROPERTIES TIMEOUT 300)
endif()
