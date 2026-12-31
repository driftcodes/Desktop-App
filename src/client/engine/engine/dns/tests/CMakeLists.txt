if(IS_BUILD_TESTS)
    add_executable(internaldns.test
        internaldns.test.cpp
        internaldns.test.h
    )
    target_link_libraries(internaldns.test PRIVATE
        Qt6::Network Qt6::Test engine client-common wsnet::wsnet spdlog::spdlog ${OS_SPECIFIC_LIBRARIES})
    target_include_directories(internaldns.test PRIVATE
        ${PROJECT_DIRECTORY}/engine
        ${PROJECT_DIRECTORY}/client-common
    )
    set_target_properties(internaldns.test PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
    ws_add_test(internaldns)
endif(IS_BUILD_TESTS)
