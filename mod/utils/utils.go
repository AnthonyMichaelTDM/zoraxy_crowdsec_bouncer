package utils

import (
	"strings"

	"golang.org/x/mod/semver"
)

func CheckZoraxyVersion(currentVersion string) bool {
	const requiredVersion = "v3.3.5" // this is the version that introduces `clientIp`
	if !strings.HasPrefix(currentVersion, "v") {
		currentVersion = "v" + currentVersion
	}
	return semver.IsValid(currentVersion) && semver.Compare(currentVersion, requiredVersion) >= 0
}
