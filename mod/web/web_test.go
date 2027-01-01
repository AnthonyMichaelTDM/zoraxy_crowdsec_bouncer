package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/config"
)

func TestConfigStatusIncludesZoraxyVersion(t *testing.T) {
	previous := runtimeConfigStatus
	t.Cleanup(func() { runtimeConfigStatus = previous })

	for _, compatible := range []bool{false, true} {
		runtimeConfigStatus = ConfigStatusResponse{
			ZoraxyVersion:           "3.3.4",
			ZoraxyVersionCompatible: compatible,
		}
		recorder := httptest.NewRecorder()
		apiConfigStatusHandler(recorder, httptest.NewRequest(http.MethodGet, "/api/config-status", nil))

		var got struct {
			ZoraxyVersion           string `json:"zoraxyVersion"`
			ZoraxyVersionCompatible *bool  `json:"zoraxyVersionCompatible"`
		}
		if err := json.Unmarshal(recorder.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if recorder.Code != http.StatusOK || got.ZoraxyVersion != "3.3.4" ||
			got.ZoraxyVersionCompatible == nil || *got.ZoraxyVersionCompatible != compatible {
			t.Errorf("status = %d, response = %s", recorder.Code, recorder.Body.String())
		}
	}
}

func TestNewConfigStatus(t *testing.T) {
	tests := []struct {
		name       string
		apiKey     string
		version    string
		onboarding bool
		compatible bool
	}{
		{"configured and supported", "test-key", "3.3.5", false, true},
		{"onboarding and supported", "", "3.3.5", true, true},
		{"configured and unsupported", "test-key", "3.3.4", false, false},
		{"onboarding and unsupported", "", "3.3.4", true, false},
		{"unrecognized version", "test-key", "not-a-version", false, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &config.PluginConfig{APIKey: tt.apiKey, AgentUrl: "http://localhost:8080"}
			status := NewConfigStatus(cfg, tt.version)
			if status.Onboarding != tt.onboarding || status.BlockingEnabled == tt.onboarding {
				t.Errorf("onboarding = %v, blockingEnabled = %v; want %v, %v",
					status.Onboarding, status.BlockingEnabled, tt.onboarding, !tt.onboarding)
			}
			if status.ZoraxyVersion != tt.version || status.ZoraxyVersionCompatible != tt.compatible {
				t.Errorf("version = %q, compatible = %v; want %q, %v",
					status.ZoraxyVersion, status.ZoraxyVersionCompatible, tt.version, tt.compatible)
			}
			if tt.onboarding && (len(status.MissingFields) != 1 || status.MissingFields[0] != "api_key" || status.Message == "") {
				t.Errorf("missing onboarding details: %+v", status)
			}
		})
	}
}
