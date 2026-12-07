cmake_minimum_required(VERSION 3.21)
project(NitoPublicReaderTests LANGUAGES CXX)
enable_testing()
find_package(Qt6 REQUIRED COMPONENTS Core)
find_package(OpenSSL 3.2 REQUIRED COMPONENTS Crypto)
find_package(Threads REQUIRED)
find_package(Python3 REQUIRED COMPONENTS Interpreter)
set(format "${CMAKE_CURRENT_SOURCE_DIR}/../format")
add_executable(check_reader reader.cpp
    "${format}/src/file_format5.cpp" "${format}/src/format_crypto.cpp"
    "${format}/src/format_header.cpp" "${format}/src/format_reader.cpp"
    "${format}/src/format_rs.cpp" "${format}/src/format_bootstrap.cpp")
target_compile_features(check_reader PRIVATE cxx_std_20)
target_include_directories(check_reader PRIVATE "${format}/src" "../security")
target_link_libraries(check_reader PRIVATE Qt6::Core OpenSSL::Crypto Threads::Threads)
add_test(NAME frozen_inputs COMMAND "${Python3_EXECUTABLE}"
    "${format}/tests/reference_format5.py" --specification-only)
set_tests_properties(frozen_inputs PROPERTIES FIXTURES_SETUP inventory)
foreach(scenario IN ITEMS intact repair relock)
    add_test(NAME "backup_${scenario}" COMMAND check_reader "${scenario}" "${format}/tests/golden/v5")
    set_tests_properties("backup_${scenario}" PROPERTIES FIXTURES_REQUIRED inventory TIMEOUT 120)
endforeach()
