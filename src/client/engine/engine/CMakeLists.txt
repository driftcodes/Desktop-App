target_sources(engine PRIVATE
    adaptergatewayinfo.cpp
    adaptergatewayinfo.h
    crossplatformobjectfactory.cpp
    crossplatformobjectfactory.h
    engine.cpp
    engine.h
    getdeviceid.cpp
    getdeviceid.h
    packetsizecontroller.cpp
    packetsizecontroller.h
    shutdownawarewait.h
    testvpntunnel.cpp
    testvpntunnel.h
)

if (WIN32)
    target_sources(engine PRIVATE
        adaptermetricscontroller_win.cpp
        adaptermetricscontroller_win.h
        adapterutils_win.cpp
        adapterutils_win.h
        dnsinfo_win.cpp
        dnsinfo_win.h
        measurementcpuusage.cpp
        measurementcpuusage.h
    )
endif()


add_subdirectory(apiresources)
add_subdirectory(bridgeapi)
add_subdirectory(autoupdater)
add_subdirectory(connectionmanager)
add_subdirectory(connectivitydiagnostic)
add_subdirectory(connectstatecontroller)
add_subdirectory(customconfigs)
add_subdirectory(dns)
add_subdirectory(firewall)
add_subdirectory(helper)
add_subdirectory(locationsmodel)
add_subdirectory(macaddresscontroller)
add_subdirectory(networkdetectionmanager)
add_subdirectory(ping)
add_subdirectory(proxy)
add_subdirectory(sleepevents)
add_subdirectory(splittunnelextension)
add_subdirectory(vpnshare)
add_subdirectory(wireguardconfig)

if(IS_BUILD_TESTS)
    # The hand-off Engine uses for wsnet's whitelist callback across cleanup. Pure, no Qt.
    add_executable(shutdownawarewait.test
        tests/shutdownawarewait.test.cpp
    )
    target_include_directories(shutdownawarewait.test PRIVATE
        ${PROJECT_DIRECTORY}/engine
    )
    find_package(Threads REQUIRED)
    target_link_libraries(shutdownawarewait.test PRIVATE Threads::Threads)
    set_target_properties(shutdownawarewait.test PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
    ws_add_test(shutdownawarewait)
    # Backstop: the test bounds every wait itself (and the whole run at 30 s).
    set_tests_properties(shutdownawarewait PROPERTIES TIMEOUT 60)
endif(IS_BUILD_TESTS)
