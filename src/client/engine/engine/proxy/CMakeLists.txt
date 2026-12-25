target_sources(engine PRIVATE
    proxycarriage.h
    proxyowner.h
    proxyudpexemption.h
    proxyservercontroller.cpp
    proxyservercontroller.h
    socks5handshake.h
)

if (WIN32)
    target_sources(engine PRIVATE
        autodetectproxy_win.cpp
        autodetectproxy_win.h
        proxyowner_win.cpp
        proxyowner_win.h
    )
elseif(APPLE)
    target_sources(engine PRIVATE
        autodetectproxy_mac.h
        autodetectproxy_mac.mm
        pmachelpers.h
        pmachelpers.mm
    )
elseif(UNIX)
    #todo linux
endif()

if(IS_BUILD_TESTS)
    add_subdirectory(tests)
endif(IS_BUILD_TESTS)
