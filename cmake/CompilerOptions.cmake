option(FALCON_SANITIZE "Use AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(FALCON_WERROR "Treat compiler warnings as errors" ON)

function(falcon_options target)
    target_compile_features(${target} PUBLIC cxx_std_23)
    set_target_properties(${target} PROPERTIES
        CXX_EXTENSIONS OFF
        CXX_VISIBILITY_PRESET hidden
        VISIBILITY_INLINES_HIDDEN ON
        COMPILE_WARNING_AS_ERROR "${FALCON_WERROR}"
    )

    if(MSVC)
        target_compile_options(${target} PRIVATE
            /W4 /permissive- /Zc:__cplusplus /utf-8 /constexpr:steps3000000 /EHsc)
    else()
        target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic -Wformat=2)
    endif()

    if(FALCON_SANITIZE)
        if(MSVC OR FALCON_IDA)
            message(FATAL_ERROR "Sanitizers require GCC/Clang and FALCON_IDA=OFF")
        endif()
        target_compile_options(${target} PRIVATE
            -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all)
        target_link_options(${target} PRIVATE -fsanitize=address,undefined)
    endif()
endfunction()
