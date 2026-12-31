if(IS_BUILD_TESTS)
    add_executable(phantomwireguarddevices.test
        phantomwireguarddevices.test.cpp
        ../wireguard/phantom_wireguard_devices.cpp
    )
    target_link_libraries(phantomwireguarddevices.test PRIVATE
        Cfgmgr32
        Setupapi
        spdlog::spdlog
    )
    target_include_directories(phantomwireguarddevices.test PRIVATE
        ..
        ../../../client/client-common
        ${WINREG_INCLUDE_DIRS}
    )
    set_target_properties(phantomwireguarddevices.test PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
    ws_add_test(phantomwireguarddevices)
    # The test creates real devnodes, so it self-skips without elevation instead of failing.
    set_tests_properties(phantomwireguarddevices PROPERTIES SKIP_RETURN_CODE 77)

    # NUL-smuggling regression tests for the address validators. Compiles network_validation.cpp
    # directly rather than linking the helper, which has no library form.
    add_executable(networkvalidation.test
        networkvalidation.test.cpp
        ../network_validation.cpp
    )
    target_link_libraries(networkvalidation.test PRIVATE
        Ws2_32
        Dnsapi
        Ole32
        Ntdll
    )
    target_include_directories(networkvalidation.test PRIVATE
        ..
    )
    set_target_properties(networkvalidation.test PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
    ws_add_test(networkvalidation)

    add_executable(ovpnmsgparse.test
        ovpnmsgparse.test.cpp
        ../openvpn/ovpn_msg_parse.cpp
    )
    target_link_libraries(ovpnmsgparse.test PRIVATE
        Ws2_32
    )
    target_include_directories(ovpnmsgparse.test PRIVATE
        ..
        "${VCPKG_INSTALLED_DIR}/${VCPKG_TARGET_TRIPLET}/include"
    )
    set_target_properties(ovpnmsgparse.test PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
    ws_add_test(ovpnmsgparse)

    add_executable(wireguardconfigwriter.test
        wireguardconfigwriter.test.cpp
        ../wireguard/wireguardconfigwriter.cpp
        ../network_validation.cpp
    )
    target_link_libraries(wireguardconfigwriter.test PRIVATE
        Ws2_32
        Dnsapi
        Ole32
        Ntdll
        Boost::serialization
        spdlog::spdlog
    )
    target_include_directories(wireguardconfigwriter.test PRIVATE
        ..
        ../../../client/client-common
    )
    set_target_properties(wireguardconfigwriter.test PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
    ws_add_test(wireguardconfigwriter)

    # Program-scoped firewall rule plans: no unscoped permit when Windscribe's programs are unknown,
    # and a DNS block for every adapter resolver, private ones included.
    add_executable(scopedpermits.test
        scopedpermits.test.cpp
        ../../../client/client-common/types/ipaddress.cpp
    )
    target_link_libraries(scopedpermits.test PRIVATE
        Ws2_32
    )
    target_include_directories(scopedpermits.test PRIVATE
        ..
        ../../../client/client-common
    )
    set_target_properties(scopedpermits.test PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
    ws_add_test(scopedpermits)

    # Which TCP connections "Terminate Sockets" ends. Tables only.
    add_executable(tcpconnections.test
        tcpconnections.test.cpp
        ../../../client/client-common/types/ipaddress.cpp
    )
    target_link_libraries(tcpconnections.test PRIVATE
        Ws2_32
    )
    target_include_directories(tcpconnections.test PRIVATE
        ..
        ../../../client/client-common
    )
    set_target_properties(tcpconnections.test PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
    ws_add_test(tcpconnections)

    # The Always On setting survives a restart, whichever of the helper's registry keys is made first.
    # Uses the real registry, under a key of its own below HKEY_CURRENT_USER.
    add_executable(serviceregistry.test
        serviceregistry.test.cpp
        ../service_registry.cpp
    )
    target_link_libraries(serviceregistry.test PRIVATE
        Advapi32
        spdlog::spdlog
    )
    target_include_directories(serviceregistry.test PRIVATE
        ..
        ../../../client/client-common
    )
    set_target_properties(serviceregistry.test PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
    ws_add_test(serviceregistry)

    # The filters for the first seconds of Windows, written to and read from Windows itself in a transaction
    # that is always aborted: nothing stays. The test includes start_filters.cpp, to make its calls fail.
    add_executable(startfilters.test
        startfilters.test.cpp
        ../apps_ids.cpp
        ../../../client/client-common/types/ipaddress.cpp
    )
    target_link_libraries(startfilters.test PRIVATE
        Fwpuclnt
        Rpcrt4
        Ws2_32
        spdlog::spdlog
    )
    target_include_directories(startfilters.test PRIVATE
        ..
        ../../../client/client-common
    )
    set_target_properties(startfilters.test PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
    ws_add_test(startfilters)
    # Needs elevation; without it the test skips itself.
    set_tests_properties(startfilters PROPERTIES SKIP_RETURN_CODE 77)

    # The permits an earlier version left for every program, taken away at the start of the service: like the
    # test above, against Windows itself in a transaction that is always aborted, in a sublayer of its own.
    add_executable(rulesmigration.test
        rulesmigration.test.cpp
        ../../../client/client-common/types/ipaddress.cpp
    )
    target_link_libraries(rulesmigration.test PRIVATE
        Fwpuclnt
        Rpcrt4
        Ws2_32
        spdlog::spdlog
    )
    target_include_directories(rulesmigration.test PRIVATE
        ..
        ../../../client/client-common
    )
    set_target_properties(rulesmigration.test PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
    ws_add_test(rulesmigration)
    set_tests_properties(rulesmigration PROPERTIES SKIP_RETURN_CODE 77)

    # OpenVPN proxy arguments shared by the helpers: a proxy is refused, never dropped; SOCKS "stdin"
    # only with a username. Header-only and portable.
    add_executable(openvpnproxyargs.test
        openvpnproxyargs.test.cpp
    )
    set_target_properties(openvpnproxyargs.test PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
    ws_add_test(openvpnproxyargs)
endif(IS_BUILD_TESTS)
