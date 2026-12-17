set(PLATFORM_SOURCES 3rdparty/WinCommander.cpp src/sys/windows/guihelper.cpp src/sys/windows/MiniDump.cpp src/sys/windows/eventHandler.cpp src/sys/windows/WinVersion.cpp src/sys/windows/AutoRun.cpp src/sys/windows/UrlScheme.cpp)
set(PLATFORM_LIBRARIES wininet wsock32 ws2_32 user32 rasapi32 iphlpapi ntdll wbemuuid psapi shell32)

set(_win_ver_major 1)
set(_win_ver_minor 0)
set(_win_ver_patch 0)
set(_win_ver_rev 0)
if ("$ENV{INPUT_VERSION}" MATCHES "^[vV]?([0-9]+)\\.([0-9]+)\\.([0-9]+)(\\.([0-9]+))?")
    set(_win_ver_major "${CMAKE_MATCH_1}")
    set(_win_ver_minor "${CMAKE_MATCH_2}")
    set(_win_ver_patch "${CMAKE_MATCH_3}")
    if (CMAKE_MATCH_5)
        set(_win_ver_rev "${CMAKE_MATCH_5}")
    endif ()
endif ()
set(_win_ver_display "$ENV{INPUT_VERSION}")
if ("${_win_ver_display}" STREQUAL "")
    set(_win_ver_display "${_win_ver_major}.${_win_ver_minor}.${_win_ver_patch}")
endif ()

include(cmake/windows/generate_product_version.cmake)
generate_product_version(
        QV2RAY_RC
        ICON "${CMAKE_SOURCE_DIR}/res/Throne.ico"
        NAME "Throne"
        BUNDLE "Throne Next"
        VERSION_MAJOR ${_win_ver_major}
        VERSION_MINOR ${_win_ver_minor}
        VERSION_PATCH ${_win_ver_patch}
        VERSION_REVISION ${_win_ver_rev}
        COMPANY_NAME "Throne Next"
        COMPANY_COPYRIGHT "Throne Next"
        FILE_DESCRIPTION "Throne Next"
        COMMENTS "Throne Next v${_win_ver_display}"
)
add_definitions(-DUNICODE -D_UNICODE -DNOMINMAX)
set(GUI_TYPE WIN32)
if (MSVC)
    add_compile_options("/utf-8")
    add_definitions(-D_WIN32_WINNT=0x600 -D_SCL_SECURE_NO_WARNINGS -D_CRT_SECURE_NO_WARNINGS)
endif ()
