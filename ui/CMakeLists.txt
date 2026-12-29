cmake_minimum_required(VERSION 3.21)

project(vpslv-ui VERSION 0.1.0 LANGUAGES CXX)

set(VPSLV_UI_VERSION "${PROJECT_VERSION}-dev" CACHE STRING "UI version for bundle metadata and handshake")
if(NOT VPSLV_UI_VERSION MATCHES "^[0-9]+\\.[0-9]+\\.[0-9]+(-[0-9A-Za-z.-]+)?$")
    message(FATAL_ERROR "VPSLV_UI_VERSION must be semver, got '${VPSLV_UI_VERSION}'")
endif()

option(VPSLV_MACOS_BUNDLE "Build vpslv-ui as a macOS .app bundle" OFF)

if(APPLE AND NOT CMAKE_OSX_DEPLOYMENT_TARGET)
    set(CMAKE_OSX_DEPLOYMENT_TARGET "13.0" CACHE STRING "Minimum macOS version" FORCE)
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)

find_package(Qt6 REQUIRED COMPONENTS Widgets)

function(vpslv_set_warnings target)
    if(MSVC)
        target_compile_options(${target} PRIVATE /W4)
    else()
        target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic)
    endif()
endfunction()

add_library(vpslv-ui-lib STATIC
    CoreLocator.cpp
    CoreLocator.h
    MainWindow.cpp
    MainWindow.h
    Version.h
    rpc/JsonRpcClient.cpp
    rpc/JsonRpcClient.h
)
target_include_directories(vpslv-ui-lib PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_definitions(vpslv-ui-lib PUBLIC VPSLV_UI_VERSION="${VPSLV_UI_VERSION}")
target_link_libraries(vpslv-ui-lib PUBLIC Qt6::Widgets)
vpslv_set_warnings(vpslv-ui-lib)

if(APPLE AND VPSLV_MACOS_BUNDLE)
    add_executable(vpslv-ui MACOSX_BUNDLE main.cpp)
else()
    add_executable(vpslv-ui main.cpp)
endif()
target_link_libraries(vpslv-ui PRIVATE vpslv-ui-lib)
vpslv_set_warnings(vpslv-ui)

if(APPLE AND VPSLV_MACOS_BUNDLE)
    set_target_properties(vpslv-ui PROPERTIES
        MACOSX_BUNDLE_BUNDLE_NAME "vpslv-ui"
        MACOSX_BUNDLE_GUI_IDENTIFIER "io.github.vasilevnstas.vpslvui"
        MACOSX_BUNDLE_BUNDLE_VERSION "${VPSLV_UI_VERSION}"
        MACOSX_BUNDLE_SHORT_VERSION_STRING "${VPSLV_UI_VERSION}"
        MACOSX_BUNDLE_COPYRIGHT "Copyright (c) 2026 Vasilev Stas"
        MACOSX_BUNDLE_INFO_PLIST "${CMAKE_CURRENT_SOURCE_DIR}/packaging/Info.plist.in"
        INSTALL_RPATH "@executable_path/../Frameworks"
    )
    target_sources(vpslv-ui PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/../LICENSE"
        "${CMAKE_CURRENT_SOURCE_DIR}/../THIRD_PARTY_NOTICES.md"
        "${CMAKE_CURRENT_SOURCE_DIR}/../LICENSES/LGPL-3.0-only.txt"
    )
    set_source_files_properties(
        "${CMAKE_CURRENT_SOURCE_DIR}/../LICENSE"
        "${CMAKE_CURRENT_SOURCE_DIR}/../THIRD_PARTY_NOTICES.md"
        PROPERTIES MACOSX_PACKAGE_LOCATION "Resources"
    )
    set_source_files_properties(
        "${CMAKE_CURRENT_SOURCE_DIR}/../LICENSES/LGPL-3.0-only.txt"
        PROPERTIES MACOSX_PACKAGE_LOCATION "Resources/LICENSES"
    )
endif()

include(GNUInstallDirs)
if(APPLE AND VPSLV_MACOS_BUNDLE)
    install(TARGETS vpslv-ui BUNDLE DESTINATION .)
else()
    install(TARGETS vpslv-ui RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}")
endif()
install(FILES
    "${CMAKE_CURRENT_SOURCE_DIR}/../LICENSE"
    "${CMAKE_CURRENT_SOURCE_DIR}/../THIRD_PARTY_NOTICES.md"
    DESTINATION "${CMAKE_INSTALL_DATAROOTDIR}/doc/vpslv-ui"
)
install(DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/../LICENSES"
    DESTINATION "${CMAKE_INSTALL_DATAROOTDIR}/doc/vpslv-ui"
)

include(CTest)
if(BUILD_TESTING)
    find_package(Qt6 REQUIRED COMPONENTS Test)

    add_executable(vpslv-fake-core tests/fake_core.cpp)
    target_link_libraries(vpslv-fake-core PRIVATE Qt6::Core)
    vpslv_set_warnings(vpslv-fake-core)

    add_executable(tst_ui tests/tst_ui.cpp)
    target_link_libraries(tst_ui PRIVATE vpslv-ui-lib Qt6::Test)
    vpslv_set_warnings(tst_ui)

    add_test(NAME tst_ui COMMAND tst_ui)
    set_tests_properties(tst_ui PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=offscreen")

    add_executable(tst_real_core tests/tst_real_core.cpp)
    target_link_libraries(tst_real_core PRIVATE vpslv-ui-lib Qt6::Test)
    vpslv_set_warnings(tst_real_core)

    add_test(NAME tst_real_core COMMAND tst_real_core -o tst_real_core.txt,txt -o -,txt)
    set_tests_properties(tst_real_core PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen"
        WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
    )

    add_executable(vpslv-fake-rpc-edge tests/fake_rpc_edge.cpp)
    target_link_libraries(vpslv-fake-rpc-edge PRIVATE Qt6::Core)
    vpslv_set_warnings(vpslv-fake-rpc-edge)

    add_executable(tst_rpc tests/tst_rpc.cpp)
    target_link_libraries(tst_rpc PRIVATE vpslv-ui-lib Qt6::Test)
    vpslv_set_warnings(tst_rpc)

    add_test(NAME tst_rpc COMMAND tst_rpc -o tst_rpc.txt,txt -o -,txt)
    set_tests_properties(tst_rpc PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen"
        WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
    )
endif()
