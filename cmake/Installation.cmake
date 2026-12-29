if(CMAKE_INSTALL_PREFIX_INITIALIZED_TO_DEFAULT)
    if(DEFINED ENV{IDAUSR} AND NOT "$ENV{IDAUSR}" STREQUAL "")
        cmake_path(CONVERT "$ENV{IDAUSR}" TO_CMAKE_PATH_LIST user_dirs NORMALIZE)
        list(GET user_dirs 0 user_dir)
    elseif(WIN32)
        set(user_dir "$ENV{APPDATA}/Hex-Rays/IDA Pro")
    else()
        set(user_dir "$ENV{HOME}/.idapro")
    endif()

    set(CMAKE_INSTALL_PREFIX "${user_dir}" CACHE PATH "IDA user directory" FORCE)
endif()

install(TARGETS falcon LIBRARY DESTINATION procs RUNTIME DESTINATION procs)
