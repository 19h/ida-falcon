function(falcon_test_executable target file)
    add_executable(${target} ${file})
    target_link_libraries(${target} PRIVATE falcon_core)
    falcon_options(${target})
endfunction()

falcon_test_executable(falcon_tests architecture.cpp)
falcon_test_executable(falcon_probe probe.cpp)
add_test(NAME architecture COMMAND falcon_tests)
set_tests_properties(architecture PROPERTIES LABELS standalone)

find_package(Python3 3.10 COMPONENTS Interpreter)
if(Python3_FOUND)
    if(EXISTS "${FALCON_CORPUS}/index.csv")
        add_test(NAME images COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_SOURCE_DIR}/corpus.py" "$<TARGET_FILE:falcon_probe>" "${FALCON_CORPUS}")
        set_tests_properties(images PROPERTIES LABELS corpus)
    endif()

    if(EXISTS "${FALCON_REF}/disassemblers/envytools__envytools" AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_test(NAME envydis COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_SOURCE_DIR}/differential.py" "$<TARGET_FILE:falcon_probe>"
            "${FALCON_REF}" "${CMAKE_BINARY_DIR}/envy" "${FALCON_CORPUS}")
        set_tests_properties(envydis PROPERTIES LABELS differential)
    endif()

    if(FALCON_IDA AND IDA_RUNTIME)
        add_test(NAME ida COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/ida/run.py"
            "${IDA_RUNTIME}" "$<TARGET_FILE:falcon>" "${sdk_version}" "${FALCON_CORPUS}")
        set_tests_properties(ida PROPERTIES LABELS integration)
    endif()
endif()
