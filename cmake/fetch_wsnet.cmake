if(NOT TARGET wsnet::wsnet)
    include(FetchContent)
    # Pinned to the exact commit of tag 1.5.43, because this fork patches it (see
    # cmake/wsnet-patches/README.md). A different wsnet needs the patches re-checked.
    #
    # core.autocrlf/core.eol: check out with LF line endings on every platform, so the patches (kept
    # with LF, see .gitattributes) apply on Windows too.
    FetchContent_Declare(wsnet
        GIT_REPOSITORY https://github.com/Windscribe/wsnet.git
        GIT_TAG        544a5365cf5123a73b344c69e7a393c81c8fb622 # 1.5.43
        GIT_CONFIG     core.autocrlf=false core.eol=lf
        UPDATE_DISCONNECTED TRUE
        PATCH_COMMAND  ${CMAKE_COMMAND}
                       -DPATCH_DIR=${CMAKE_CURRENT_LIST_DIR}/wsnet-patches
                       -P ${CMAKE_CURRENT_LIST_DIR}/apply_wsnet_patches.cmake
    )
    set(IS_BUILD_TESTS OFF)
    FetchContent_MakeAvailable(wsnet)
endif()
