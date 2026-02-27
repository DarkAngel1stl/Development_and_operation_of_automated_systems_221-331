cmake_minimum_required(VERSION 3.19)
project(Lab1 LANGUAGES CXX)

set(OPENSSL_ROOT_DIR "C:/Program Files/OpenSSL-Win64")
set(OPENSSL_INCLUDE_DIR "${OPENSSL_ROOT_DIR}/include")
set(OPENSSL_LIBRARY_DIR "${OPENSSL_ROOT_DIR}/lib")

find_package(Qt6 6.5 REQUIRED COMPONENTS Core Widgets)
find_package(OpenSSL REQUIRED)

if(OPENSSL_FOUND)
    include_directories(${OPENSSL_INCLUDE_DIR})
    message(STATUS "OpenSSL found: ${OPENSSL_VERSION}")
    message(STATUS "OpenSSL libraries: ${OPENSSL_LIBRARIES}")
endif()

qt_standard_project_setup()

qt_add_executable(Lab1
    WIN32 MACOSX_BUNDLE
    main.cpp
    mainwindow.h    mainwindow.cpp
    mainwindow.ui
    credwidget.h    credwidget.cpp  credwidget.ui
)

target_link_libraries(Lab1
    PRIVATE
        Qt::Core
        Qt::Widgets
        OpenSSL::SSL
        OpenSSL::Crypto
)

include(GNUInstallDirs)

install(TARGETS Lab1
    BUNDLE  DESTINATION .
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
)

qt_generate_deploy_app_script(
    TARGET Lab1
    OUTPUT_SCRIPT deploy_script
    NO_UNSUPPORTED_PLATFORM_ERROR
)
install(SCRIPT ${deploy_script})

configure_file(creds.json creds.json COPYONLY)
add_compile_definitions(QT_MESSAGELOGCONTEXT)
