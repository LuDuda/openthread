#
#  Copyright (c) 2020, The OpenThread Authors.
#  All rights reserved.
#
#  Redistribution and use in source and binary forms, with or without
#  modification, are permitted provided that the following conditions are met:
#  1. Redistributions of source code must retain the above copyright
#     notice, this list of conditions and the following disclaimer.
#  2. Redistributions in binary form must reproduce the above copyright
#     notice, this list of conditions and the following disclaimer in the
#     documentation and/or other materials provided with the distribution.
#  3. Neither the name of the copyright holder nor the
#     names of its contributors may be used to endorse or promote products
#     derived from this software without specific prior written permission.
#
#  THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
#  AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
#  IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
#  ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
#  LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
#  CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
#  SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
#  INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
#  CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
#  ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
#  POSSIBILITY OF SUCH DAMAGE.
#

set(OT_MBEDTLS_DEFAULT_CONFIG_FILE \"openthread-mbedtls-config.h\")
set(OT_PSA_CRYPTO_DEFAULT_CONFIG_FILE \"openthread-psa-crypto-config.h\")

set(OT_MBEDTLS_CONFIG_FILE "" CACHE STRING "The mbedTLS config file")
set(OT_PSA_CRYPTO_CONFIG_FILE "" CACHE STRING "The PSA Crypto config file")

set(ENABLE_TESTING OFF CACHE BOOL "Disable mbedtls test" FORCE)
set(ENABLE_PROGRAMS OFF CACHE BOOL "Disable mbetls program" FORCE)

string(REPLACE "-Wconversion" "" CMAKE_C_FLAGS "${CMAKE_C_FLAGS}")
string(REPLACE "-Wconversion" "" CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS}")

set(MBEDTLS_FATAL_WARNINGS OFF CACHE BOOL "Compiler warnings treated as errors" FORCE)

add_subdirectory(repo)

configure_file(mbedtls-config.h openthread-mbedtls-config.h COPYONLY)
configure_file(psa-crypto-config.h openthread-psa-crypto-config.h COPYONLY)

function(ot_get_library_targets dir out)
    get_property(targets DIRECTORY ${dir} PROPERTY BUILDSYSTEM_TARGETS)
    get_property(subdirs DIRECTORY ${dir} PROPERTY SUBDIRECTORIES)

    set(libraries "")
    foreach(target ${targets})
        get_target_property(type ${target} TYPE)
        if(type STREQUAL "STATIC_LIBRARY" OR type STREQUAL "OBJECT_LIBRARY")
            list(APPEND libraries ${target})
        endif()
    endforeach()

    foreach(subdir ${subdirs})
        ot_get_library_targets(${subdir} subdir_libraries)
        list(APPEND libraries ${subdir_libraries})
    endforeach()

    set(${out} ${libraries} PARENT_SCOPE)
endfunction()

if(TARGET tfpsacrypto)
    # Mbed TLS 4.x: the crypto library is provided by TF-PSA-Crypto and is assembled from several object libraries,
    # whose names differ between releases, so all of them must get the OpenThread configuration.
    ot_get_library_targets(${CMAKE_CURRENT_SOURCE_DIR}/repo/tf-psa-crypto ot_mbedtls_crypto_targets)
    set(ot_psa_crypto_config_macro TF_PSA_CRYPTO_CONFIG_FILE)
    set(ot_mbedtls_public_includes
        ${CMAKE_CURRENT_SOURCE_DIR}/repo/include
        ${CMAKE_CURRENT_SOURCE_DIR}/repo/tf-psa-crypto/include
        ${CMAKE_CURRENT_SOURCE_DIR}/repo/tf-psa-crypto/drivers/builtin/include
    )
    add_library(mbedcrypto ALIAS tfpsacrypto)
else()
    set(ot_mbedtls_crypto_targets mbedcrypto)
    set(ot_psa_crypto_config_macro MBEDTLS_PSA_CRYPTO_CONFIG_FILE)
    set(ot_mbedtls_public_includes ${CMAKE_CURRENT_SOURCE_DIR}/repo/include)
endif()

target_include_directories(ot-config SYSTEM
    INTERFACE
        ${CMAKE_CURRENT_BINARY_DIR}
        ${ot_mbedtls_public_includes})

foreach(target mbedtls mbedx509 ${ot_mbedtls_crypto_targets})
    if(NOT TARGET ${target})
        continue()
    endif()

    target_compile_definitions(${target}
        PUBLIC
            "MBEDTLS_CONFIG_FILE=$<IF:$<BOOL:${OT_MBEDTLS_CONFIG_FILE}>,${OT_MBEDTLS_CONFIG_FILE},${OT_MBEDTLS_DEFAULT_CONFIG_FILE}>"
            "${ot_psa_crypto_config_macro}=$<IF:$<BOOL:${OT_PSA_CRYPTO_CONFIG_FILE}>,${OT_PSA_CRYPTO_CONFIG_FILE},${OT_PSA_CRYPTO_DEFAULT_CONFIG_FILE}>"
        PRIVATE
            $<TARGET_PROPERTY:ot-config,INTERFACE_COMPILE_DEFINITIONS>
    )
    target_include_directories(${target}
        PUBLIC
            $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/repo/include>
        PRIVATE
            ${OT_PUBLIC_INCLUDES}
            $<TARGET_PROPERTY:ot-config,INTERFACE_INCLUDE_DIRECTORIES>
    )
endforeach()

foreach(target ${ot_mbedtls_crypto_targets})
    if(TARGET ${target})
        target_include_directories(${target}
            PRIVATE
                $<$<STREQUAL:${OT_CRYPTO_LIB},PSA>:${PROJECT_SOURCE_DIR}/examples/platforms/utils/psa_its/include>
        )
    endif()
endforeach()
