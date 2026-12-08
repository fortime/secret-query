cmake_minimum_required(VERSION 3.16)

project(secret-query VERSION 0.1.0 LANGUAGES C)

find_program(CARGO_EXECUTABLE cargo REQUIRED)

set(CARGO_TARGET_DIR "${CMAKE_CURRENT_BINARY_DIR}/cargo-target")
set(CARGO_RELEASE_DIR "${CARGO_TARGET_DIR}/release")

add_custom_target(secret-query-build ALL
    COMMAND "${CMAKE_COMMAND}" -E env
            "CARGO_TARGET_DIR=${CARGO_TARGET_DIR}"
            "${CARGO_EXECUTABLE}" build --release
            --manifest-path "${CMAKE_CURRENT_SOURCE_DIR}/Cargo.toml"
    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
    USES_TERMINAL
    VERBATIM
)

include(GNUInstallDirs)

install(PROGRAMS
    "${CARGO_RELEASE_DIR}/secret-query"
    "${CARGO_RELEASE_DIR}/secret-queryd"
    "${CARGO_RELEASE_DIR}/secret-queryd-gui"
    TYPE BIN
)

set(SECRET_QUERY_SYSTEMD_USER_DIR
    "${CMAKE_INSTALL_LIBDIR}/systemd/user"
    CACHE PATH "systemd user unit installation directory"
)

configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/pkg/lib/systemd/user/secret-queryd.service.in"
    "${CMAKE_CURRENT_BINARY_DIR}/secret-queryd.service"
    @ONLY
)

configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/pkg/lib/systemd/user/secret-queryd-gui.service.in"
    "${CMAKE_CURRENT_BINARY_DIR}/secret-queryd-gui.service"
    @ONLY
)

install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/secret-queryd.service"
    "${CMAKE_CURRENT_BINARY_DIR}/secret-queryd-gui.service"
    DESTINATION "${SECRET_QUERY_SYSTEMD_USER_DIR}"
)

configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/pkg/etc/secret-query/allow-client.d/default.in"
    "${CMAKE_CURRENT_BINARY_DIR}/etc/allow-client.d/default"
    @ONLY
)

install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/etc/allow-client.d/default"
    DESTINATION "/etc/secret-query/allow-client.d/"
    PERMISSIONS OWNER_READ GROUP_READ WORLD_READ
)

install(FILES
    "${CMAKE_CURRENT_SOURCE_DIR}/LICENSE"
    DESTINATION "${CMAKE_INSTALL_DATADIR}/doc/secret-query"
)
