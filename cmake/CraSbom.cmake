# SPDX-FileCopyrightText: 2026 Pier Luigi Fiorini
# SPDX-License-Identifier: MIT

# SBOM support for the EU Cyber Resilience Act (CRA).
#
# cra_add_package() wraps CPMAddPackage(): it refuses anything not pinned to a full commit SHA
# and records the package for the SBOM. cra_write_sbom_manifest() writes
# ${CMAKE_BINARY_DIR}/sbom/manifest.json at configure time and adds an `sbom` target that runs
# scripts/generate_sbom.py. See docs/sbom.md in the toolkit.

# Adds a dependency through CPM and registers it for the SBOM.
#   SBOM_SCOPE   required: shipped in the product; excluded: build or test only
#   NAME, GITHUB_REPOSITORY, GIT_TAG (a 40-hex commit SHA), VERSION
#   LICENSE      SPDX expression of the licence you use it under (required packages other
#                than JUCE, whose licences come from its own SBOM)
# Other arguments go to CPMAddPackage(). This is a macro so that the variables CPMAddPackage()
# sets (for example JUCE_SOURCE_DIR) stay visible to the caller.
macro(cra_add_package)
    cmake_parse_arguments(_crapkg "" "SBOM_SCOPE;NAME;GIT_TAG;VERSION;GITHUB_REPOSITORY;LICENSE" "" ${ARGN})
    if(NOT _crapkg_SBOM_SCOPE MATCHES "^(required|excluded)$")
        message(FATAL_ERROR "cra_add_package(${_crapkg_NAME}): SBOM_SCOPE must be required or excluded")
    endif()
    string(LENGTH "${_crapkg_GIT_TAG}" _crapkg_len)
    if(NOT _crapkg_GIT_TAG MATCHES "^[0-9a-f]+$" OR NOT _crapkg_len EQUAL 40)
        message(FATAL_ERROR "cra_add_package(${_crapkg_NAME}): GIT_TAG must be a full 40-character commit SHA, got '${_crapkg_GIT_TAG}'")
    endif()
    if(NOT _crapkg_GITHUB_REPOSITORY)
        message(FATAL_ERROR "cra_add_package(${_crapkg_NAME}): GITHUB_REPOSITORY is required")
    endif()

    CPMAddPackage(
        NAME ${_crapkg_NAME}
        GITHUB_REPOSITORY ${_crapkg_GITHUB_REPOSITORY}
        GIT_TAG ${_crapkg_GIT_TAG}
        VERSION ${_crapkg_VERSION}
        ${_crapkg_UNPARSED_ARGUMENTS}
    )

    set_property(GLOBAL APPEND PROPERTY CRA_SBOM_PACKAGES ${_crapkg_NAME})
    set_property(GLOBAL PROPERTY CRA_SBOM_${_crapkg_NAME}_SCOPE "${_crapkg_SBOM_SCOPE}")
    set_property(GLOBAL PROPERTY CRA_SBOM_${_crapkg_NAME}_VERSION "${_crapkg_VERSION}")
    set_property(GLOBAL PROPERTY CRA_SBOM_${_crapkg_NAME}_GIT_SHA "${_crapkg_GIT_TAG}")
    set_property(GLOBAL PROPERTY CRA_SBOM_${_crapkg_NAME}_REPOSITORY "${_crapkg_GITHUB_REPOSITORY}")
    set_property(GLOBAL PROPERTY CRA_SBOM_${_crapkg_NAME}_LICENSE "${_crapkg_LICENSE}")
    set_property(GLOBAL PROPERTY CRA_SBOM_${_crapkg_NAME}_SOURCE_DIR "${${_crapkg_NAME}_SOURCE_DIR}")
endmacro()

# Short platform label used in SBOM file names, for example macos-arm64 or windows-AMD64.
function(_cra_sbom_platform out_var)
    if(APPLE)
        set(os macos)
    else()
        string(TOLOWER "${CMAKE_SYSTEM_NAME}" os)
    endif()
    if(APPLE AND CMAKE_OSX_ARCHITECTURES)
        list(LENGTH CMAKE_OSX_ARCHITECTURES arch_count)
        if(arch_count GREATER 1)
            set(arch universal)
        else()
            set(arch "${CMAKE_OSX_ARCHITECTURES}")
        endif()
    else()
        set(arch "${CMAKE_SYSTEM_PROCESSOR}")
    endif()
    set(${out_var} "${os}-${arch}" PARENT_SCOPE)
endfunction()

function(_cra_json_array out_var)
    set(json "[]")
    set(index 0)
    foreach(item IN LISTS ARGN)
        string(JSON json SET "${json}" ${index} "\"${item}\"")
        math(EXPR index "${index} + 1")
    endforeach()
    set(${out_var} "${json}" PARENT_SCOPE)
endfunction()

# Adds the "build", "packages" and "tools" sections that every manifest has.
function(_cra_manifest_common json_var)
    set(json "${${json_var}}")
    _cra_sbom_platform(platform)
    # Build
    set(build "{}")
    string(JSON build SET "${build}" platform "\"${platform}\"")
    string(JSON build SET "${build}" system "\"${CMAKE_SYSTEM_NAME}\"")
    string(JSON build SET "${build}" processor "\"${CMAKE_SYSTEM_PROCESSOR}\"")
    _cra_json_array(archs_json ${CMAKE_OSX_ARCHITECTURES})
    string(JSON build SET "${build}" osx_architectures "${archs_json}")
    string(JSON build SET "${build}" compiler "\"${CMAKE_CXX_COMPILER_ID} ${CMAKE_CXX_COMPILER_VERSION}\"")
    string(JSON build SET "${build}" build_type "\"${CMAKE_BUILD_TYPE}\"")
    string(JSON build SET "${build}" generator "\"${CMAKE_GENERATOR}\"")
    string(JSON build SET "${build}" source_dir "\"${CMAKE_SOURCE_DIR}\"")
    string(JSON build SET "${build}" binary_dir "\"${CMAKE_BINARY_DIR}\"")
    string(JSON json SET "${json}" build "${build}")

    # Packages added through cra_add_package().
    set(packages "[]")
    get_property(names GLOBAL PROPERTY CRA_SBOM_PACKAGES)
    set(index 0)
    foreach(name IN LISTS names)
        set(pkg "{}")
        string(JSON pkg SET "${pkg}" name "\"${name}\"")
        foreach(field SCOPE VERSION GIT_SHA REPOSITORY LICENSE SOURCE_DIR)
            get_property(value GLOBAL PROPERTY CRA_SBOM_${name}_${field})
            string(TOLOWER "${field}" key)
            string(JSON pkg SET "${pkg}" "${key}" "\"${value}\"")
        endforeach()
        string(JSON packages SET "${packages}" ${index} "${pkg}")
        math(EXPR index "${index} + 1")
    endforeach()
    string(JSON json SET "${json}" packages "${packages}")

    # Build tooling: CPM (hash-checked download) and this toolkit (pinned commit).
    set(tools "{}")
    if(DEFINED CPM_DOWNLOAD_VERSION)
        set(cpm "{}")
        string(JSON cpm SET "${cpm}" version "\"${CPM_DOWNLOAD_VERSION}\"")
        string(JSON cpm SET "${cpm}" sha256 "\"${CPM_HASH_SUM}\"")
        string(JSON tools SET "${tools}" cpm "${cpm}")
    endif()
    set(toolkit "{}")
    string(JSON toolkit SET "${toolkit}" version "\"${CRA_TOOLKIT_VERSION}\"")
    string(JSON toolkit SET "${toolkit}" git_sha "\"${CRA_TOOLKIT_GIT_SHA}\"")
    string(JSON toolkit SET "${toolkit}" source_dir "\"${CRA_TOOLKIT_DIR}\"")
    string(JSON tools SET "${tools}" cra_toolkit "${toolkit}")
    string(JSON json SET "${json}" tools "${tools}")

    set(${json_var} "${json}" PARENT_SCOPE)
endfunction()

# Writes ${CMAKE_BINARY_DIR}/sbom/manifest.json for a juce_add_plugin() target and adds the
# `sbom` target (cmake --build <dir> --target sbom).
#   TARGET        the juce_add_plugin() shared-code target
#   FORMATS       the plugin formats requested
#   PRODUCT_NAME, COMPANY_NAME, BUNDLE_ID
#   PRODUCT_INFO  path to cra/product.json (default: ${CMAKE_SOURCE_DIR}/cra/product.json)
function(cra_write_sbom_manifest)
    cmake_parse_arguments(arg "" "TARGET;PRODUCT_NAME;COMPANY_NAME;BUNDLE_ID;PRODUCT_INFO" "FORMATS" ${ARGN})
    if(NOT arg_PRODUCT_INFO)
        set(arg_PRODUCT_INFO "${CMAKE_SOURCE_DIR}/cra/product.json")
    endif()

    _cra_sbom_platform(platform)
    set(json "{}")
    string(JSON json SET "${json}" schema "1")

    # Product
    set(product "{}")
    string(JSON product SET "${product}" name "\"${PROJECT_NAME}\"")
    string(JSON product SET "${product}" version "\"${PROJECT_VERSION}\"")
    string(JSON product SET "${product}" product_name "\"${arg_PRODUCT_NAME}\"")
    string(JSON product SET "${product}" company "\"${arg_COMPANY_NAME}\"")
    string(JSON product SET "${product}" bundle_id "\"${arg_BUNDLE_ID}\"")
    _cra_json_array(formats_json ${arg_FORMATS})
    string(JSON product SET "${product}" formats "${formats_json}")
    # Some formats are not built by every generator (JUCE builds AUv3 only with Xcode).
    set(built_formats)
    foreach(format IN LISTS arg_FORMATS)
        if(TARGET ${arg_TARGET}_${format})
            list(APPEND built_formats ${format})
        endif()
    endforeach()
    _cra_json_array(built_formats_json ${built_formats})
    string(JSON product SET "${product}" built_formats "${built_formats_json}")
    string(JSON json SET "${json}" product "${product}")

    _cra_manifest_common(json)

    # JUCE modules linked by the plugin. juce_add_plugin() links juce_audio_plugin_client itself.
    get_target_property(link_libs ${arg_TARGET} LINK_LIBRARIES)
    set(modules juce_audio_plugin_client)
    foreach(lib IN LISTS link_libs)
        if(lib MATCHES "^juce::(juce_.+)$")
            set(module "${CMAKE_MATCH_1}")
            if(NOT module MATCHES "^juce_recommended_")
                list(APPEND modules "${module}")
            endif()
        endif()
    endforeach()
    list(REMOVE_DUPLICATES modules)
    list(SORT modules)
    _cra_json_array(modules_json ${modules})
    string(JSON json SET "${json}" juce_modules "${modules_json}")

    # JUCE_* compile definitions that decide which vendored code is compiled in.
    set(defs "{}")
    foreach(property COMPILE_DEFINITIONS INTERFACE_COMPILE_DEFINITIONS)
        get_target_property(values ${arg_TARGET} ${property})
        foreach(def IN LISTS values)
            if(def MATCHES "^(JUCE_[A-Za-z0-9_]+)(=(.*))?$")
                set(value "${CMAKE_MATCH_3}")
                if(NOT CMAKE_MATCH_2)
                    set(value 1)
                endif()
                string(JSON defs SET "${defs}" "${CMAKE_MATCH_1}" "\"${value}\"")
            endif()
        endforeach()
    endforeach()
    string(JSON json SET "${json}" juce_definitions "${defs}")

    set(manifest "${CMAKE_BINARY_DIR}/sbom/manifest.json")
    file(WRITE "${manifest}" "${json}\n")
    message(STATUS "SBOM manifest: ${manifest}")

    find_package(Python3 COMPONENTS Interpreter QUIET)
    set(artefact_args)
    set(format_targets)
    foreach(format IN LISTS built_formats)
        list(APPEND format_targets ${arg_TARGET}_${format})
        list(APPEND artefact_args --artefact "${format}=$<TARGET_FILE:${arg_TARGET}_${format}>")
    endforeach()
    string(TOLOWER "${PROJECT_NAME}-${PROJECT_VERSION}-${platform}.cdx.json" output_name)
    set(output "${CMAKE_BINARY_DIR}/sbom/${output_name}")
    if(Python3_Interpreter_FOUND)
        add_custom_target(sbom
            COMMAND "${Python3_EXECUTABLE}" -I "${CRA_TOOLKIT_DIR}/scripts/generate_sbom.py"
                    --manifest "${manifest}"
                    --compile-commands "${CMAKE_BINARY_DIR}/compile_commands.json"
                    --product-info "${arg_PRODUCT_INFO}"
                    ${artefact_args}
                    --output "${output}"
            WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
            COMMENT "Generating CycloneDX SBOM ${output}"
            VERBATIM
        )
        if(format_targets)
            add_dependencies(sbom ${format_targets})
        endif()
    else()
        add_custom_target(sbom
            COMMAND "${CMAKE_COMMAND}" -E echo "Python 3 is required to generate the SBOM"
            COMMAND "${CMAKE_COMMAND}" -E false
        )
    endif()
endfunction()

# Writes ${CMAKE_BINARY_DIR}/sbom/manifest.json for a library delivered as source and adds the
# `sbom` target (cmake --build <dir> --target sbom). The library target is usually a header-only
# INTERFACE target.
#   PRODUCT_NAME, COMPANY_NAME
#   REQUIRES      things the library needs from its consumer and does not ship (for example the
#                 JUCE modules of a JUCE module folder); recorded as cra:requires properties
#   PRODUCT_INFO  path to cra/product.json (default: ${CMAKE_SOURCE_DIR}/cra/product.json)
# When the library is built as a subproject of a product, the product's SBOM lists the library
# as one of its own cra_add_package() packages, and the packages the library adds are listed too.
function(cra_write_library_sbom_manifest)
    cmake_parse_arguments(arg "" "PRODUCT_NAME;COMPANY_NAME;PRODUCT_INFO" "REQUIRES" ${ARGN})
    if(NOT arg_PRODUCT_INFO)
        set(arg_PRODUCT_INFO "${CMAKE_SOURCE_DIR}/cra/product.json")
    endif()

    set(json "{}")
    string(JSON json SET "${json}" schema "1")

    set(product "{}")
    string(JSON product SET "${product}" kind "\"library\"")
    string(JSON product SET "${product}" name "\"${PROJECT_NAME}\"")
    string(JSON product SET "${product}" version "\"${PROJECT_VERSION}\"")
    string(JSON product SET "${product}" product_name "\"${arg_PRODUCT_NAME}\"")
    string(JSON product SET "${product}" company "\"${arg_COMPANY_NAME}\"")
    _cra_json_array(requires_json ${arg_REQUIRES})
    string(JSON product SET "${product}" requires "${requires_json}")
    string(JSON json SET "${json}" product "${product}")

    _cra_manifest_common(json)

    set(manifest "${CMAKE_BINARY_DIR}/sbom/manifest.json")
    file(WRITE "${manifest}" "${json}\n")
    message(STATUS "SBOM manifest: ${manifest}")

    _cra_sbom_platform(platform)
    string(TOLOWER "${PROJECT_NAME}-${PROJECT_VERSION}-${platform}.cdx.json" output_name)
    set(output "${CMAKE_BINARY_DIR}/sbom/${output_name}")
    find_package(Python3 COMPONENTS Interpreter QUIET)
    if(Python3_Interpreter_FOUND)
        add_custom_target(sbom
            COMMAND "${Python3_EXECUTABLE}" -I "${CRA_TOOLKIT_DIR}/scripts/generate_sbom.py"
                    --manifest "${manifest}"
                    --product-info "${arg_PRODUCT_INFO}"
                    --output "${output}"
            WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
            COMMENT "Generating CycloneDX SBOM ${output}"
            VERBATIM
        )
    else()
        add_custom_target(sbom
            COMMAND "${CMAKE_COMMAND}" -E echo "Python 3 is required to generate the SBOM"
            COMMAND "${CMAKE_COMMAND}" -E false
        )
    endif()
endfunction()
