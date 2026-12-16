package version

import (
	"runtime/debug"
	"testing"
)

func TestDefaultVersionDuringTests(t *testing.T) {
	if Version != "dev" {
		t.Fatalf("expected Version == %q during go test, got %q", "dev", Version)
	}
}

func TestResolveVersion(t *testing.T) {
	tests := []struct {
		name          string
		current       string
		readBuildInfo func() (*debug.BuildInfo, bool)
		want          string
	}{
		{
			name:    "ldflags override preserved over build info",
			current: "v1.17.1-custom",
			readBuildInfo: func() (*debug.BuildInfo, bool) {
				return &debug.BuildInfo{Main: debug.Module{Version: "v1.17.0"}}, true
			},
			want: "v1.17.1-custom",
		},
		{
			name:    "go install module version used when dev",
			current: "dev",
			readBuildInfo: func() (*debug.BuildInfo, bool) {
				return &debug.BuildInfo{Main: debug.Module{Version: "v1.17.1"}}, true
			},
			want: "v1.17.1",
		},
		{
			name:    "devel build info keeps dev",
			current: "dev",
			readBuildInfo: func() (*debug.BuildInfo, bool) {
				return &debug.BuildInfo{Main: debug.Module{Version: "(devel)"}}, true
			},
			want: "dev",
		},
		{
			name:    "empty build info version keeps dev",
			current: "dev",
			readBuildInfo: func() (*debug.BuildInfo, bool) {
				return &debug.BuildInfo{Main: debug.Module{Version: ""}}, true
			},
			want: "dev",
		},
		{
			name:    "unavailable build info keeps dev",
			current: "dev",
			readBuildInfo: func() (*debug.BuildInfo, bool) {
				return nil, false
			},
			want: "dev",
		},
		{
			name:          "nil reader keeps dev",
			current:       "dev",
			readBuildInfo: nil,
			want:          "dev",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := resolveVersion(tc.current, tc.readBuildInfo)
			if got != tc.want {
				t.Fatalf("resolveVersion(%q, ...) = %q, want %q", tc.current, got, tc.want)
			}
		})
	}
}
