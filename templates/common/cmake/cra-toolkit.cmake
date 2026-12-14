# SPDX-FileCopyrightText: {{COPYRIGHT}}
# SPDX-License-Identifier: {{BUILD_LICENSE}}

# Fetches the MetalDSP CRA toolkit (SBOM, vulnerability scan, compliance check, hardening),
# pinned by commit SHA like every other dependency. Include it after cmake/cpm.cmake.
#
# To develop the toolkit alongside this project, point CPM at a local checkout:
#   cmake --preset <preset> -DCPM_cra_toolkit_SOURCE=/path/to/cra-toolkit
# The SBOM then flags the toolkit as unpinned, and strict (release) mode refuses it.

# Bump with: git -C <toolkit> rev-parse HEAD
set(CRA_TOOLKIT_GIT_SHA {{TOOLKIT_SHA}})
set(CRA_TOOLKIT_REPOSITORY "https://github.com/metaldsp/cra-toolkit.git"
    CACHE STRING "Git URL of the CRA toolkit")

set(_cra_toolkit_location)
if(DEFINED LIB_DIR)
    set(_cra_toolkit_location SOURCE_DIR ${LIB_DIR}/cra-toolkit)
endif()

CPMAddPackage(
    NAME cra_toolkit
    GIT_REPOSITORY ${CRA_TOOLKIT_REPOSITORY}
    GIT_TAG ${CRA_TOOLKIT_GIT_SHA}
    DOWNLOAD_ONLY YES
    ${_cra_toolkit_location}
)

include(${cra_toolkit_SOURCE_DIR}/cmake/CraToolkit.cmake)
