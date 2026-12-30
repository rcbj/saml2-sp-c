cmake_minimum_required(VERSION 3.16)

# The version is VERSION's, so the library, the package and the release tag agree.
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/VERSION" IYA_SAML_VERSION)
string(STRIP "${IYA_SAML_VERSION}" IYA_SAML_VERSION)
project(saml2-sp-c VERSION ${IYA_SAML_VERSION} LANGUAGES C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# On when this is the top-level project (a checkout, the Docker test stage); a package
# build (a Conan recipe, add_subdirectory) turns them off and gets the library alone.
if(CMAKE_SOURCE_DIR STREQUAL PROJECT_SOURCE_DIR)
  set(IYA_SAML_TOP_LEVEL ON)
else()
  set(IYA_SAML_TOP_LEVEL OFF)
endif()
option(IYA_SAML_BUILD_TESTS "Build the tests" ${IYA_SAML_TOP_LEVEL})
option(IYA_SAML_BUILD_PROGRAMS "Build the demo and the command-line programs" ${IYA_SAML_TOP_LEVEL})
# The embedded iya-sts PEP (iya-pep-c, pinned below), as Rust's optional `pep`
# feature. OFF builds the library without it, and a configuration that carries
# a pep section is then refused at load.
option(IYA_SAML_PEP "Build the embedded iya-sts PEP (iya-pep-c)" ON)

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

# 3.5: ML-DSA, SLH-DSA and the message signature API (src/sigalg.cpp).
find_package(OpenSSL 3.5 REQUIRED)
find_package(Threads REQUIRED)
find_package(LibXml2 REQUIRED)
find_package(ZLIB REQUIRED)
# The standard cryptography libraries (src/crypto_table.cpp says which algorithm
# each one carries): libjwt for JWS, xmlsec1 with its OpenSSL backend for XML
# Signature and XML Encryption. Both are found through pkg-config; the Docker
# images build them from their release archives (see Dockerfile).
find_package(PkgConfig REQUIRED)
pkg_check_modules(IYA_LIBJWT REQUIRED IMPORTED_TARGET libjwt>=3.8.0)
pkg_check_modules(IYA_XMLSEC REQUIRED IMPORTED_TARGET xmlsec1-openssl>=1.3.14)

# The embedded PEP is iya-pep, fetched at this commit, never a branch. Its own
# suite stays off; this tree's pep tests run whenever IYA_SAML_PEP is on.
if(IYA_SAML_PEP)
  include(FetchContent)
  FetchContent_Declare(iya_pep
    GIT_REPOSITORY https://github.com/rcbj/iya-pep-c.git
    GIT_TAG 31cf567c38acb220a7768c2dda0df8b81fb196f7)
  set(IYA_PEP_BUILD_TESTS OFF CACHE BOOL "" FORCE)
  FetchContent_MakeAvailable(iya_pep)
  set(IYA_SAML_PEP_TARGET iya::pep)
else()
  set(IYA_SAML_PEP_TARGET)
endif()
# iya/saml_build.h tells a consumer (and the sources) whether the PEP is built in.
configure_file(cmake/saml_build.h.in ${CMAKE_CURRENT_BINARY_DIR}/include/iya/saml_build.h @ONLY)

# Static or shared as BUILD_SHARED_LIBS says (static when it is unset).
add_library(iya_saml
  src/failure.cpp
  src/json.cpp
  src/crypto.cpp
  src/signer.cpp
  src/xmlenc.cpp
  src/crypto_table.cpp
  src/jose_std.cpp
  src/xmlsec_std.cpp
  src/xml.cpp
  src/sigalg.cpp
  src/http.cpp
  src/protocol.cpp
  src/provider.cpp
  src/ssf.cpp
  src/token_cache.cpp
  src/token_safety.cpp
  src/pep.cpp
  src/c_api.cpp)
add_library(iya::saml ALIAS iya_saml)
target_include_directories(iya_saml
  PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
         $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}/include>
         $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
  PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(iya_saml PUBLIC OpenSSL::SSL OpenSSL::Crypto Threads::Threads LibXml2::LibXml2 ZLIB::ZLIB ${IYA_SAML_PEP_TARGET}
  PRIVATE PkgConfig::IYA_LIBJWT PkgConfig::IYA_XMLSEC)
# The C++ headers need C++17; a consumer gets that from the target.
target_compile_features(iya_saml PUBLIC cxx_std_17)
set_target_properties(iya_saml PROPERTIES
  EXPORT_NAME saml
  POSITION_INDEPENDENT_CODE ON
  VERSION ${PROJECT_VERSION}
  # 0.x: every minor version may break the ABI.
  SOVERSION ${PROJECT_VERSION_MAJOR}.${PROJECT_VERSION_MINOR}
  # libiya_pep is installed beside this library. Debian's DT_RUNPATH on a
  # consumer does not apply to a dependency of a dependency, so this library
  # has to name its own directory. BUILD_RPATH stays CMake's, so ctest finds
  # iya-pep under the FetchContent build tree.
  INSTALL_RPATH "$ORIGIN")

# The library, its public headers (include/ holds nothing else), and a CMake package:
#   find_package(iya_saml REQUIRED)
#   target_link_libraries(app PRIVATE iya::saml)
install(TARGETS iya_saml EXPORT iya_samlTargets
  ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
  LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
  RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
  INCLUDES DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(DIRECTORY include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/include/iya/saml_build.h DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/iya)
install(EXPORT iya_samlTargets NAMESPACE iya:: DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/iya_saml)
configure_package_config_file(cmake/iya_samlConfig.cmake.in
  ${CMAKE_CURRENT_BINARY_DIR}/iya_samlConfig.cmake
  INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/iya_saml)
write_basic_package_version_file(${CMAKE_CURRENT_BINARY_DIR}/iya_samlConfigVersion.cmake
  COMPATIBILITY SameMinorVersion)
install(FILES
  ${CMAKE_CURRENT_BINARY_DIR}/iya_samlConfig.cmake
  ${CMAKE_CURRENT_BINARY_DIR}/iya_samlConfigVersion.cmake
  DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/iya_saml)

if(IYA_SAML_BUILD_PROGRAMS OR IYA_SAML_BUILD_TESTS)
add_executable(saml2-sp src/cli_main.cpp)
target_include_directories(saml2-sp PRIVATE src)
target_link_libraries(saml2-sp PRIVATE iya_saml)
add_executable(saml-demo src/demo_main.cpp)
target_include_directories(saml-demo PRIVATE src)
target_link_libraries(saml-demo PRIVATE iya_saml)
endif()

if(IYA_SAML_BUILD_TESTS)
add_executable(saml_tests tests/saml_tests.c)
target_link_libraries(saml_tests PRIVATE iya_saml)
add_executable(saml_trust_tests tests/trust.c)
target_link_libraries(saml_trust_tests PRIVATE iya_saml OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
add_executable(cpp_api_test tests/cpp_api_test.cpp)
target_link_libraries(cpp_api_test PRIVATE iya_saml)
enable_testing()
set(SAML_CASES
  TestRefusesAConfigurationWithoutAKeyOrWithAnotherCertificate
  TestReadsTheIdentityProviderFromItsMetadata
  TestWritesMetadataWithASignedRequestsKeyAndTheAcsOnAllThreeBindings
  TestOmitsSignalsUnlessItIsFalse
  TestRecordsSignalsFalseAndStillResolvesTheSamlFields
  TestRefusesASignalsValueThatIsNotTrueOrFalse
  TestRedirectAuthnRequestIsDeflatedAndSigned
  TestPostAuthnRequestIsAnEnvelopedSignatureInAForm
  TestSubjectHintFollowsTheIssuerAndItsSignature
  TestRefusesARelayStateOver80Bytes
  TestSignedResponseAndSignedAssertion
  TestAcceptsASignedAssertionInAnUnsignedResponse
  TestRefusesAnUnsignedAssertionByDefault
  TestRefusesAResponseWithNothingSigned
  TestRefusesAnAssertionAlteredAfterItWasSigned
  TestRefusesASignatureByAnotherKey
  TestIsNotFooledBySignatureWrapping
  TestRefusesAResponseForAnotherAudienceAcsOrThatHasExpired
  TestRefusesAnAnswerToAnotherRequestAndAnUnsolicitedOne
  TestRefusesTheSameAssertionTwice
  TestReportsANonSuccessStatus
  TestRefusesADoctype
  TestDecryptsAnEncryptedAssertion
  TestRefusesAPlaintextAssertionWhenEncryptionIsRequired
  TestRefusesAnEncryptedAssertionWhoseCiphertextWasAltered
  TestDecryptsAnEncryptedAttribute
  TestRedirectResponseVerifiesTheQuerySignature
  TestRefusesAQuerySignatureByAnotherKeyAndAChangedRelayState
  TestResolvesTheArtifact
  TestAcceptsTheArtifactOnAPostAndFailsWhenAlreadyUsed
  TestRefusesAnArtifactFromAnotherIdentityProvider
  TestRefusesARequestWithNoSamlMessage
  TestParseXMLHelperStaysAvailable
  TestVerifiesASetAgainstTheJwks
  TestReadsComplexIssSubAndEmailSubjects
  TestNamesAllEightCaepAndFourteenRiscEventTypes
  TestSharedSignals
  TestSessionIndexOptions
  TestRefusesATransmitterWithoutPollDelivery
  TestStopWaitsForAnInFlightPoll
  TestConfigureScriptSignals
  TestLiveStatusReportsTheSignInWithoutTokens
  TestProtectedPagesAskThePep
  concurrency_users_sign_in
  concurrency_one_time_assertion
  concurrency_demo_users
  concurrency_demo_session_revoked)
foreach(name ${SAML_CASES})
  add_test(NAME ${name} COMMAND saml_tests ${name} $<TARGET_FILE:saml-demo>)
  set_tests_properties(${name} PROPERTIES WORKING_DIRECTORY ${CMAKE_SOURCE_DIR} TIMEOUT 180)
endforeach()
set(TRUST_CASES
  TestIdpCaChainIsTheTrustStore
  TestAForgedLeafBeforeTheRealCaIsRefused
  TestHostNameIsChecked
  TestConfigureWritesTheWholeChain)
foreach(name ${TRUST_CASES})
  add_test(NAME ${name} COMMAND saml_trust_tests ${name})
  set_tests_properties(${name} PROPERTIES WORKING_DIRECTORY ${CMAKE_SOURCE_DIR} TIMEOUT 180)
endforeach()
# The receiver and the session index under concurrency (tests/concurrency_tests.cpp),
# in either build; the Docker test stage runs them under ThreadSanitizer too.
add_executable(concurrency_tests tests/concurrency_tests.cpp)
target_include_directories(concurrency_tests PRIVATE src)
target_link_libraries(concurrency_tests PRIVATE iya_saml OpenSSL::Crypto Threads::Threads)
set(CONCURRENCY_CASES
  concurrency_ssf_subject_order
  concurrency_ssf_stop_during_start
  concurrency_ssf_poll_versus_stop
  concurrency_ssf_revoked_one_person
  concurrency_ssf_account_event_complex
  concurrency_session_index
  tc_envelope
  tc_replay_cache
  tc_index_lifetimes
  tc_redaction
  tc_hardening
  tc_concurrency_sealed_index
  ssf_repeated_member_refused
  ssf_late_set_keeps_later_sign_in
  ssf_unusable_poll_answer_is_logged)
foreach(name ${CONCURRENCY_CASES})
  add_test(NAME ${name} COMMAND concurrency_tests ${name})
  set_tests_properties(${name} PROPERTIES WORKING_DIRECTORY ${CMAKE_SOURCE_DIR} TIMEOUT 180)
endforeach()
add_test(NAME TestCppApiLinksTheSameLibrary COMMAND cpp_api_test)
# The signature interop vectors (tests/vectors, made by iya-sts's signer) through
# iya_saml_verify_jws and iya_saml_signature_verifies.
add_executable(sig_vectors tests/sig_vectors.cpp)
target_include_directories(sig_vectors PRIVATE src tests)
target_compile_definitions(sig_vectors PRIVATE SIG_VECTORS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors")
target_link_libraries(sig_vectors PRIVATE iya_saml OpenSSL::Crypto)
set(SIG_VECTOR_CASES
  TestEveryValidJwsVectorVerifies
  TestEveryInvalidJwsVectorIsRefused
  TestHmacVectorsAreRefusedAsSecurityEventTokens
  TestTheAlgorithmNamedEd25519Verifies
  TestEveryListedAlgorithmHasAPassingVector
  TestEdDSACurveComesFromTheKey
  TestAnAkpKeyMustNameItsAlgorithm
  TestEveryValidXmlVectorVerifies
  TestEveryInvalidXmlVectorIsRefused
  TestXmlEcdsaAcceptsDerAsWellAsRaw)
foreach(name ${SIG_VECTOR_CASES})
  add_test(NAME ${name} COMMAND sig_vectors ${name})
endforeach()
set_tests_properties(TestCppApiLinksTheSameLibrary PROPERTIES TIMEOUT 60)
# The HTTP-Redirect binding's query signature: the XML method set, each method
# bound to its own key type, RSA of 2048 bits or more (tests/redirect_sigalg.cpp).
add_executable(redirect_sigalg_tests tests/redirect_sigalg.cpp)
target_include_directories(redirect_sigalg_tests PRIVATE src)
target_link_libraries(redirect_sigalg_tests PRIVATE iya_saml OpenSSL::Crypto ZLIB::ZLIB)
set(REDIRECT_SIGALG_CASES
  TestRedirectVerifiesEveryXmlSignatureMethod
  TestRedirectRefusesAnRsaKeyUnder2048Bits
  TestRedirectRsaLabelNeverVerifiesWithAnEcKey
  TestRedirectRefusesAMethodWithAnotherKeyType
  TestRedirectRefusesSha1AndUnknownMethods)
foreach(name ${REDIRECT_SIGALG_CASES})
  add_test(NAME ${name} COMMAND redirect_sigalg_tests ${name})
  set_tests_properties(${name} PROPERTIES TIMEOUT 180)
endforeach()
# The algorithm table (src/crypto_table.cpp): a row for every algorithm, what
# each Iya row waits for, and both providers at once from a barrier.
add_executable(crypto_table_tests tests/crypto_table.cpp)
target_include_directories(crypto_table_tests PRIVATE src tests)
target_compile_definitions(crypto_table_tests PRIVATE SIG_VECTORS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors"
  OUTBOUND_VECTORS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/outbound")
target_link_libraries(crypto_table_tests PRIVATE iya_saml OpenSSL::Crypto Threads::Threads)
set(CRYPTO_TABLE_CASES
  TestEveryAlgorithmHasOneRow
  TestEveryIyaRowNamesWhatItWaitsFor
  TestStandardAndIyaRowsRunInParallel
  TestNonCanonicalBase64urlIsRefused
  TestPssSaltIsHashLength
  TestDuplicateMemberNameIsRefused
  TestDeepNestingIsRefused
  TestXmlProviderRefusesAKeyItCannotUse
  TestSignatureMethodWithAChildIsRefused)
foreach(name ${CRYPTO_TABLE_CASES})
  add_test(NAME ${name} COMMAND crypto_table_tests ${name})
  set_tests_properties(${name} PROPERTIES TIMEOUT 300)
endforeach()
# What the SP signs for iya-sts (every XML SignatureMethod, Redirect, POST and
# ArtifactResolve) and decrypts from it (tests/vectors/outbound/xmlenc, made by
# iya-sts's encryption code): tests/outbound.cpp.
add_executable(saml_outbound_tests tests/outbound.cpp)
target_include_directories(saml_outbound_tests PRIVATE src)
target_compile_definitions(saml_outbound_tests PRIVATE OUTBOUND_VECTORS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/outbound")
target_link_libraries(saml_outbound_tests PRIVATE iya_saml OpenSSL::Crypto ZLIB::ZLIB)
set(OUTBOUND_CASES
  TestEveryXmlencVectorDecrypts
  TestEveryXmlencVectorFailsWithTheOneError
  TestCbcNeedsTheOptInAndUsesXmlEncPadding
  TestEveryDecryptedAlgorithmHasAPassingCase
  TestEveryMethodSignsAndVerifies
  TestSignXmlLabelsTheKeysOwnMethod
  TestConfigurationKeyRules
  TestMetadataAdvertisesWhatIsAccepted
  TestKeyGenerationMakesEveryType
  TestAnMlKemEncryptionKeyIsTheDecryptionKey)
foreach(name ${OUTBOUND_CASES})
  add_test(NAME ${name} COMMAND saml_outbound_tests ${name})
  set_tests_properties(${name} PROPERTIES TIMEOUT 300)
endforeach()
# The C API's PEP calls in either build: with the PEP, without a section; without
# it, a pep section refused at load and every decision Unavailable.
add_executable(pep_build_test tests/pep_build_test.c)
target_link_libraries(pep_build_test PRIVATE iya_saml)
add_test(NAME TestThePepBuildOption COMMAND pep_build_test)
set_tests_properties(TestThePepBuildOption PROPERTIES WORKING_DIRECTORY ${CMAKE_SOURCE_DIR} TIMEOUT 60)
if(IYA_SAML_PEP)
add_executable(pep_tests tests/pep_tests.cpp)
target_include_directories(pep_tests PRIVATE src)
target_link_libraries(pep_tests PRIVATE iya_saml OpenSSL::Crypto)
add_test(NAME TestEmbeddedPep COMMAND pep_tests)
set_tests_properties(TestEmbeddedPep PROPERTIES WORKING_DIRECTORY ${CMAKE_SOURCE_DIR} TIMEOUT 300)
add_executable(saml_demo_flow_tests tests/demo_flow.cpp src/demo_main.cpp)
target_include_directories(saml_demo_flow_tests PRIVATE src)
target_compile_definitions(saml_demo_flow_tests PRIVATE IYA_SAML_DEMO_NO_MAIN IYA_SAML_DEMO_FLOW)
target_link_libraries(saml_demo_flow_tests PRIVATE iya_saml OpenSSL::Crypto Threads::Threads)
add_test(NAME demo_flow_matches_the_policy COMMAND saml_demo_flow_tests)
set_tests_properties(demo_flow_matches_the_policy PROPERTIES TIMEOUT 180)
endif()
endif()
