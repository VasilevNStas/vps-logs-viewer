cmake_minimum_required(VERSION 3.21)

project(vpslv-ui VERSION 0.1.0 LANGUAGES CXX)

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
    rpc/JsonRpcClient.cpp
    rpc/JsonRpcClient.h
)
target_include_directories(vpslv-ui-lib PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(vpslv-ui-lib PUBLIC Qt6::Widgets)
vpslv_set_warnings(vpslv-ui-lib)

add_executable(vpslv-ui main.cpp)
target_link_libraries(vpslv-ui PRIVATE vpslv-ui-lib)
vpslv_set_warnings(vpslv-ui)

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
