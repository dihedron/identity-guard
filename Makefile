_APPLICATION_NAME := identity-guard
_APPLICATION_VERSION_MAJOR := 0
_APPLICATION_VERSION_MINOR := 0
_APPLICATION_VERSION_PATCH := 0
_APPLICATION_VERSION=$(_APPLICATION_VERSION_MAJOR).$(_APPLICATION_VERSION_MINOR).$(_APPLICATION_VERSION_PATCH)
_APPLICATION_DESCRIPTION := Lets only chosen users and verified programs reach chosen addresses, such as the metadata service of a cloud machine.
_APPLICATION_COPYRIGHT := 2027 © Andrea Funtò
_APPLICATION_LICENSE := AGPL-3.0-only
_APPLICATION_LICENSE_URL := https://www.gnu.org/licenses/agpl-3.0.html
_APPLICATION_MAINTAINER=dihedron.dev@gmail.com
_APPLICATION_VENDOR=dihedron.dev@gmail.com
_APPLICATION_PRODUCER_URL=https://github.com/dihedron/
_APPLICATION_DOWNLOAD_URL=$(_APPLICATION_PRODUCER_URL)identity-guard
_APPLICATION_METADATA_PACKAGE=$$(grep "module .*" go.mod | sed 's/module //gi')/pkg/metadata

include help.mk
include go.mk
include release.mk
-include custom.mk
