package utils

import (
	"strings"
)

// Compares two semantic version strings and determines if the current version is compatible with the required version
func isVersionCompatible(currentVersion, requiredVersion string) bool {
	currentParts := strings.Split(currentVersion, ".")
	requiredParts := strings.Split(requiredVersion, ".")

	for i := 0; i < len(requiredParts); i++ {
		if i >= len(currentParts) {
			return false
		}
		if currentParts[i] > requiredParts[i] {
			return true
		} else if currentParts[i] < requiredParts[i] {
			return false
		}
	}
	return true
}

func CheckZoraxyVersion(currentVersion string) bool {
	const requiredVersion = "3.3.5" // this is the version that introduces `clientIp`
	return isVersionCompatible(currentVersion, requiredVersion)
}
