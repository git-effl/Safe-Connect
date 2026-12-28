cmake_minimum_required(VERSION 3.10)

if(NOT DEFINED CMAKE_TOOLCHAIN_FILE)
  if(DEFINED ENV{VITASDK})
    set(CMAKE_TOOLCHAIN_FILE "$ENV{VITASDK}/share/vita.toolchain.cmake" CACHE PATH "toolchain file")
  else()
    message(FATAL_ERROR "Please define VITASDK environment variable to point to your VitaSDK root.")
  endif()
endif()

project(Safe-Connect-Companion C)
include("${VITASDK}/share/vita.cmake" REQUIRED)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wl,-q -Wall -O3")
set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -Wl,-z,max-page-size=0x10000 -Wl,-z,common-page-size=0x10000 -Wl,--defsym=__sce_headroom=0x10000")

set(TITLE_ID "SCNT00001")
set(APP_TITLE "Safe-Connect Companion")

# Build temporary scoped kernel helper (safeconnect_ushelper.skprx)
add_executable(safeconnect_ushelper helper/src/main.c)
set_target_properties(safeconnect_ushelper PROPERTIES
    C_STANDARD 99
    COMPILE_FLAGS "-Wall -O3 -std=gnu99"
    LINK_FLAGS "-Wl,-q -nostdlib -Wl,-z,max-page-size=0x10000 -Wl,-z,common-page-size=0x10000 -Wl,--defsym=__sce_headroom=0x10000"
)
target_link_libraries(safeconnect_ushelper
    taihenForKernel_stub
    SceSysclibForDriver_stub
    SceThreadmgrForDriver_stub
    SceSysmemForDriver_stub
    SceCpuForDriver_stub
    SceSblSmCommForKernel_stub
    SceSblACMgrForDriver_stub
)
vita_create_self(safeconnect_ushelper.skprx safeconnect_ushelper CONFIG ${CMAKE_SOURCE_DIR}/helper/exports.yml UNSAFE)

set(SOURCES
    src/main.c
    src/debug_screen.c
    src/storage.c
    src/downloader.c
    src/hw_crypto.c
    src/pup_extractor.c
    src/fs_extractor.c
)

add_executable(${PROJECT_NAME} ${SOURCES})
add_dependencies(${PROJECT_NAME} safeconnect_ushelper.skprx)
target_include_directories(${PROJECT_NAME} PRIVATE src)

target_link_libraries(${PROJECT_NAME}
    SceDisplay_stub
    SceNet_stub
    SceNetCtl_stub
    SceCtrl_stub
    ScePower_stub
    SceRtc_stub
    SceSysmodule_stub
    SceSysmem_stub
    taihen_stub
)

vita_create_self(eboot.bin ${PROJECT_NAME} UNSAFE)

vita_create_vpk(${PROJECT_NAME}.vpk ${TITLE_ID} eboot.bin
    VERSION "01.00"
    NAME ${APP_TITLE}
    FILE ${CMAKE_CURRENT_BINARY_DIR}/safeconnect_ushelper.skprx safeconnect_ushelper.skprx
    FILE sce_sys/icon0.png sce_sys/icon0.png
    FILE sce_sys/livearea/contents/bg.png sce_sys/livearea/contents/bg.png
    FILE sce_sys/livearea/contents/startup.png sce_sys/livearea/contents/startup.png
    FILE sce_sys/livearea/contents/template.xml sce_sys/livearea/contents/template.xml
)
