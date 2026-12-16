package version

import "runtime/debug"

// Version is set at build time via -ldflags:
//
//	go build -ldflags "-X github.com/guneet-xyz/obscuro/internal/version.Version=v1.0.0"
//
// Defaults to "dev" for local development builds. When installed via
// `go install github.com/guneet-xyz/obscuro@<version>` without -ldflags,
// init() populates Version from Go's embedded module build info.
var Version = "dev"

func init() {
	Version = resolveVersion(Version, debug.ReadBuildInfo)
}

func resolveVersion(current string, readBuildInfo func() (*debug.BuildInfo, bool)) string {
	if current != "dev" {
		return current
	}
	if readBuildInfo == nil {
		return current
	}
	info, ok := readBuildInfo()
	if !ok || info == nil {
		return current
	}
	if info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return current
}
