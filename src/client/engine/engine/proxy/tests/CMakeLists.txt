if(IS_BUILD_TESTS)
    # Pure proxy protocol logic (SOCKS5 handshake, OpenVPN proxy credential prompts, which proxy can
    # carry which protocol). Header-only; QtCore/QtNetwork for QString/QHostAddress.
    add_executable(proxyprotocols.test
        proxyprotocols.test.cpp
    )
    target_link_libraries(proxyprotocols.test PRIVATE Qt6::Core Qt6::Network)
    target_include_directories(proxyprotocols.test PRIVATE
        ${PROJECT_DIRECTORY}/engine
        ${PROJECT_DIRECTORY}/client-common
    )
    set_target_properties(proxyprotocols.test PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
    ws_add_test(proxyprotocols)
endif(IS_BUILD_TESTS)
