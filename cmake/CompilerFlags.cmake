# BTCWit Wallet — Cross-platform compiler configuration & reproducible build flags

if(MSVC)
    string(REGEX REPLACE "/W[0-4]" "" CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS}")
    string(REGEX REPLACE "/W[0-4]" "" CMAKE_C_FLAGS "${CMAKE_C_FLAGS}")
    string(REPLACE "/EHsc" "" CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS}")
    add_compile_options(
        "$<$<COMPILE_LANGUAGE:C,CXX>:/utf-8>"
        "$<$<COMPILE_LANGUAGE:C,CXX>:/W4>"
        "$<$<COMPILE_LANGUAGE:C,CXX>:/WX>"
        "$<$<COMPILE_LANGUAGE:C,CXX>:/wd4996>"
        "$<$<COMPILE_LANGUAGE:C,CXX>:/wd4390>"
        "$<$<COMPILE_LANGUAGE:C,CXX>:/wd4100>"
        "$<$<COMPILE_LANGUAGE:C,CXX>:/wd4324>"
        "$<$<COMPILE_LANGUAGE:C,CXX>:/MP>"
        "$<$<COMPILE_LANGUAGE:C,CXX>:/bigobj>"
        "$<$<COMPILE_LANGUAGE:C,CXX>:/Gw>"
        "$<$<COMPILE_LANGUAGE:C,CXX>:/Brepro>"
    )
    add_compile_definitions(D_SOURCE_MODE)
    add_link_options(
        "$<$<CONFIG:Release>:/DEBUG>"
        "$<$<CONFIG:Release>:/OPT:REF>"
        "$<$<CONFIG:Release>:/OPT:ICF>"
        "/Brepro"
        "/PDBALTPATH:%_PDB%"
    )
    # Strip /RTC1 from Debug flags (freestanding no-CRT mode)
    foreach(_flagvar CMAKE_C_FLAGS_DEBUG CMAKE_CXX_FLAGS_DEBUG)
        string(REPLACE "/RTC1" "" ${_flagvar} "${${_flagvar}}")
    endforeach()
else()
    add_compile_options(
        -fsigned-char
        -finput-charset=UTF-8
        -Wall
        -Werror
        -Wno-missing-braces
        -ffunction-sections
        -fdata-sections
        "-ffile-prefix-map=${CMAKE_SOURCE_DIR}=."
        "-ffile-prefix-map=${CMAKE_BINARY_DIR}=build"
    )
    if(APPLE)
        add_compile_options(-Wno-error=non-pod-varargs)
        add_link_options(-Wl,-dead_strip)
    else()
        add_link_options(-Wl,--gc-sections)
    endif()
endif()

if(BTCWIT_SANITIZERS AND NOT MSVC)
    message(STATUS "BTCWit Wallet: ASan + UBSan ENABLED")
    add_compile_options(-O1 -g -fsanitize=address -fsanitize=undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer)
    add_link_options(-fsanitize=address -fsanitize=undefined)
endif()
