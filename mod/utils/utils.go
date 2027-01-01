package utils

import (
	"fmt"
	"strings"
)

// ExtractHeader extracts the values of a header from the request headers map
// If the header is not found, behavior depends on the searchIfNotFound flag:
//   - If true, will search all the keys in the headers map to find a case-insensitive match
//   - If false, will return an empty string
func ExtractHeader(headers map[string][]string, key string, searchIfNotFound bool) (string, error) {
	// first, try accessing the header directly
	if values, ok := headers[key]; ok {
		if concattenated := strings.Join(values, ", "); concattenated != "" {
			return concattenated, nil
		} else {
			return "", fmt.Errorf("header %s found but has no values", key)
		}
	}

	if searchIfNotFound {
		// If not found, search for a case-insensitive match
		for k, v := range headers {
			if strings.EqualFold(k, key) && len(v) > 0 {
				return strings.Join(v, ", "), nil
			}
		}
	}

	return "", fmt.Errorf("header %s not found", key)
}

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
