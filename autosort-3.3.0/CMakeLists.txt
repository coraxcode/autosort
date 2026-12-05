# autosort - CMake build for Linux and Windows (MinGW)
#
#   Linux:            cmake -B build && cmake --build build
#   Windows (MinGW):  cmake -B build -G "MinGW Makefiles" && cmake --build build
#   Cross (32-bit):   cmake -B build-win -DCMAKE_TOOLCHAIN_FILE=toolchain-mingw32.cmake
#                     cmake --build build-win

cmake_minimum_required(VERSION 3.13)
project(autosort VERSION 3.3.0 LANGUAGES C)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

add_executable(autosort autosort.c)

target_compile_options(autosort PRIVATE
    -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wformat=2
    -Wstrict-prototypes -Wcast-qual -Wwrite-strings -Wvla)

if(WIN32)
    # Static runtime, DEP, ASLR. The 32-bit build runs on Windows 7 to 11.
    target_link_libraries(autosort PRIVATE shell32)
    target_link_options(autosort PRIVATE
        -static -static-libgcc -Wl,--nxcompat -Wl,--dynamicbase)
else()
    # Fortified libc calls, stack canaries, PIE, read-only relocations.
    set_property(TARGET autosort PROPERTY POSITION_INDEPENDENT_CODE ON)
    target_compile_options(autosort PRIVATE
        -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2
        -fstack-protector-strong -fstack-clash-protection)
    target_link_options(autosort PRIVATE
        -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack)
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|i686|AMD64")
        target_compile_options(autosort PRIVATE -fcf-protection)
    endif()
endif()

enable_testing()
add_test(NAME self-test COMMAND autosort --self-test)

install(TARGETS autosort RUNTIME DESTINATION bin)
