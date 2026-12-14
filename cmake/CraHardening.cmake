# SPDX-FileCopyrightText: 2026 Pier Luigi Fiorini
# SPDX-License-Identifier: MIT

# Exploit-mitigation flags for shipped binaries (CRA Annex I, Part I: limit attack surface and
# reduce the impact of an exploited flaw).
#
# cra_enable_hardening(<target>) applies the flags PUBLIC/INTERFACE so they reach the JUCE
# module code compiled into the shared-code target and the per-format targets that link it.
# Every flag is probed first, so unsupported toolchains keep building.
# Stack protectors add a canary check only to functions with on-stack arrays or address-taken
# locals; FORTIFY_SOURCE adds bounds checks to libc string/memory calls. Neither changes DSP
# results.

include(CheckCXXCompilerFlag)
include(CheckLinkerFlag)

# Keywords by target type: an executable keeps its flags to itself, an INTERFACE library hands
# them to its consumers, and any other library applies them and hands them on.
function(_cra_hardening_keywords target compile_var link_var)
    get_target_property(type ${target} TYPE)
    if(type STREQUAL "EXECUTABLE")
        set(${compile_var} PRIVATE PARENT_SCOPE)
        set(${link_var} PRIVATE PARENT_SCOPE)
    elseif(type STREQUAL "INTERFACE_LIBRARY")
        set(${compile_var} INTERFACE PARENT_SCOPE)
        set(${link_var} INTERFACE PARENT_SCOPE)
    else()
        set(${compile_var} PUBLIC PARENT_SCOPE)
        set(${link_var} INTERFACE PARENT_SCOPE)
    endif()
endfunction()

function(_cra_add_compile_flag target flag)
    string(MAKE_C_IDENTIFIER "CRA_HAS_${flag}" var)
    check_cxx_compiler_flag("${flag}" ${var})
    if(${var})
        _cra_hardening_keywords(${target} compile_scope link_scope)
        target_compile_options(${target} ${compile_scope} "${flag}")
    endif()
endfunction()

function(_cra_add_link_flag target flag)
    string(MAKE_C_IDENTIFIER "CRA_HAS_LINK_${flag}" var)
    check_linker_flag(CXX "${flag}" ${var})
    if(${var})
        _cra_hardening_keywords(${target} compile_scope link_scope)
        target_link_options(${target} ${link_scope} "${flag}")
    endif()
endfunction()

function(cra_enable_hardening target)
    if(MSVC)
        # /GS, /DYNAMICBASE and /NXCOMPAT are on by default.
        _cra_add_compile_flag(${target} /guard:cf)
        _cra_add_link_flag(${target} /guard:cf)
        if(CMAKE_SIZEOF_VOID_P EQUAL 8 AND NOT CMAKE_SYSTEM_PROCESSOR MATCHES "ARM|arm")
            _cra_add_link_flag(${target} /CETCOMPAT)
        endif()
        return()
    endif()

    _cra_add_compile_flag(${target} -fstack-protector-strong)

    # FORTIFY_SOURCE needs optimisation; redefine it so a toolchain default does not clash.
    _cra_hardening_keywords(${target} compile_scope link_scope)
    target_compile_options(${target} ${compile_scope}
        "$<$<NOT:$<CONFIG:Debug>>:-U_FORTIFY_SOURCE;-D_FORTIFY_SOURCE=2>")

    if(CMAKE_SYSTEM_NAME MATCHES "Linux|BSD")
        _cra_add_compile_flag(${target} -fstack-clash-protection)
        if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64|i.86")
            _cra_add_compile_flag(${target} -fcf-protection=full)
        endif()
        _cra_add_link_flag(${target} "LINKER:-z,relro")
        _cra_add_link_flag(${target} "LINKER:-z,now")
        _cra_add_link_flag(${target} "LINKER:-z,noexecstack")
    endif()
    # macOS: PIE, NX stack and ASLR are the platform defaults; Hardened Runtime is enabled at
    # code-signing time.
endfunction()
