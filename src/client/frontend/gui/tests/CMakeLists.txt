#add_subdirectory(locationsmodel_visual_test)

if(IS_BUILD_TESTS AND WIN32)
    # The real windows, off screen: a login error while the preferences are open.
    find_package(Qt6 REQUIRED COMPONENTS Test)
    add_executable(loginpreferences.test
        loginpreferences.test.cpp
        loginpreferences.test.h
    )
    target_link_libraries(loginpreferences.test PRIVATE
        Qt6::Widgets Qt6::Svg Qt6::Network Qt6::Test gui frontend-common engine client-common wsnet::wsnet spdlog::spdlog ${OS_SPECIFIC_LIBRARIES})
    qt_import_plugins(loginpreferences.test INCLUDE Qt6::QOffscreenIntegrationPlugin)
    target_compile_definitions(loginpreferences.test PRIVATE WIN32_LEAN_AND_MEAN PIO_APC_ROUTINE_DEFINED)
    target_link_options(loginpreferences.test PRIVATE "/IGNORE:4099")
    target_include_directories(loginpreferences.test PRIVATE
        ${PROJECT_DIRECTORY}/engine
        ${PROJECT_DIRECTORY}/client-common
        ${PROJECT_DIRECTORY}/frontend/frontend-common
        ${PROJECT_DIRECTORY}/frontend/gui
    )
    set_target_properties(loginpreferences.test PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
    ws_add_test(loginpreferences)
    set_tests_properties(loginpreferences PROPERTIES TIMEOUT 240)
endif()
