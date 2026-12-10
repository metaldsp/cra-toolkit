# SPDX-FileCopyrightText: 2026 Pier Luigi Fiorini
# SPDX-License-Identifier: MIT

# Entry point of the MetalDSP CRA toolkit. Include it after fetching the toolkit with CPM:
#
#   set(CRA_TOOLKIT_GIT_SHA <40-hex commit>)
#   CPMAddPackage(NAME cra_toolkit GITHUB_REPOSITORY metaldsp/cra-toolkit
#                 GIT_TAG ${CRA_TOOLKIT_GIT_SHA} DOWNLOAD_ONLY YES)
#   include(${cra_toolkit_SOURCE_DIR}/cmake/CraToolkit.cmake)
#
# Provides cra_add_package(), cra_write_sbom_manifest() and cra_enable_hardening().
# See README.md in the toolkit.

include_guard(GLOBAL)

set(CRA_TOOLKIT_DIR "${CMAKE_CURRENT_LIST_DIR}/.." CACHE INTERNAL "")
get_filename_component(CRA_TOOLKIT_DIR "${CRA_TOOLKIT_DIR}" ABSOLUTE)
file(STRINGS "${CRA_TOOLKIT_DIR}/VERSION" CRA_TOOLKIT_VERSION LIMIT_COUNT 1)

if(NOT CRA_TOOLKIT_GIT_SHA)
    message(WARNING "CRA_TOOLKIT_GIT_SHA is not set: the SBOM cannot record which toolkit commit built it")
endif()

include("${CMAKE_CURRENT_LIST_DIR}/CraSbom.cmake")
include("${CMAKE_CURRENT_LIST_DIR}/CraHardening.cmake")
