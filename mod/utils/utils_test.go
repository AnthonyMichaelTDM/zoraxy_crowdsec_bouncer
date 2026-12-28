package utils

import (
	"testing"
)

func TestCheckZoraxyVersion(t *testing.T) {
	tests := []struct {
		name    string
		version string
		want    bool
	}{
		{
			name:    "Compatible version",
			version: "3.3.5",
			want:    true,
		},
		{
			name:    "Older version",
			version: "3.3.4",
			want:    false,
		},
		{
			name:    "Old release candidate",
			version: "3.3.3-rc2",
			want:    false,
		},
		{
			name:    "Newer release candidate",
			version: "3.3.6-rc1",
			want:    true,
		},
		{
			name:    "Newer release",
			version: "3.3.6",
			want:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := CheckZoraxyVersion(tt.version); got != tt.want {
				t.Errorf("CheckZoraxyVersion() = %v, want %v", got, tt.want)
			}
		})
	}
}
