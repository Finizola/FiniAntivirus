cmake_minimum_required(VERSION 3.16)
project(FiniSCANNER LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(FiniSCANNER
    main.cpp
    scanner.cpp
    heuristics.cpp
    process_manager.cpp
    network_scanner.cpp
)

# Unicode e entry point wmain
target_compile_definitions(FiniSCANNER PRIVATE UNICODE _UNICODE)

if(MSVC)
    target_compile_options(FiniSCANNER PRIVATE /W4)
    # wmain requer subsistema CONSOLE com flag de Unicode
    set_target_properties(FiniSCANNER PROPERTIES
        LINK_FLAGS "/SUBSYSTEM:CONSOLE /ENTRY:wmainCRTStartup"
    )
else()
    # MinGW / g++
    target_compile_options(FiniSCANNER PRIVATE -Wall -Wextra -municode)
    target_link_options(FiniSCANNER PRIVATE -municode)
endif()

# APIs do Windows necessárias
target_link_libraries(FiniSCANNER PRIVATE advapi32 kernel32 shell32 iphlpapi ws2_32)
