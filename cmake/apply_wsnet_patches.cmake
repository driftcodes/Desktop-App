# Applies cmake/wsnet-patches/*.patch to the fetched wsnet source tree (the working directory), in
# file-name order. Idempotent: a patch that is already applied (it reverses cleanly) is skipped, so a
# re-run of the patch step does not fail. A patch that neither applies nor is applied stops the build.
#
# Usage: cmake -DPATCH_DIR=<dir> -P apply_wsnet_patches.cmake   (run inside the wsnet checkout)

find_package(Git REQUIRED)

if(NOT PATCH_DIR)
    message(FATAL_ERROR "apply_wsnet_patches: PATCH_DIR is not set")
endif()

file(GLOB WSNET_PATCHES "${PATCH_DIR}/*.patch")
list(SORT WSNET_PATCHES)
if(NOT WSNET_PATCHES)
    message(FATAL_ERROR "apply_wsnet_patches: no patches in ${PATCH_DIR}")
endif()

# A later patch may change lines of an earlier one, which then no longer reverses by itself. They are applied
# in order, so with the last one in place all are.
list(GET WSNET_PATCHES -1 last_patch)
execute_process(
    COMMAND "${GIT_EXECUTABLE}" apply --reverse --check "${last_patch}"
    RESULT_VARIABLE last_result OUTPUT_QUIET ERROR_QUIET)
if(last_result EQUAL 0)
    message(STATUS "wsnet patches already applied")
    return()
endif()

foreach(patch IN LISTS WSNET_PATCHES)
    get_filename_component(name "${patch}" NAME)
    execute_process(
        COMMAND "${GIT_EXECUTABLE}" apply --reverse --check "${patch}"
        RESULT_VARIABLE reverse_result OUTPUT_QUIET ERROR_QUIET)
    if(reverse_result EQUAL 0)
        message(STATUS "wsnet patch already applied: ${name}")
        continue()
    endif()
    execute_process(
        COMMAND "${GIT_EXECUTABLE}" apply --check "${patch}"
        RESULT_VARIABLE check_result ERROR_VARIABLE check_error)
    if(NOT check_result EQUAL 0)
        message(FATAL_ERROR "wsnet patch does not apply: ${name}\n${check_error}")
    endif()
    execute_process(
        COMMAND "${GIT_EXECUTABLE}" apply "${patch}"
        RESULT_VARIABLE apply_result ERROR_VARIABLE apply_error)
    if(NOT apply_result EQUAL 0)
        message(FATAL_ERROR "wsnet patch failed: ${name}\n${apply_error}")
    endif()
    message(STATUS "wsnet patch applied: ${name}")
endforeach()
