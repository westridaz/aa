// Command release-manifest writes manifest.json beside the built agent binaries.
// It is run in the image build with the same toolchain and module graph as the agents.
//
//	release-manifest -dir /out -version 0.6.0-rc1 -commit <sha> -tree <sha> -arch amd64,arm64,arm
package main

import (
	"flag"
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"adguard-admin/agent/internal/capabilities"
	"adguard-admin/agent/internal/relmanifest"
)

func main() {
	dir := flag.String("dir", "", "directory holding the binaries")
	version := flag.String("version", "", "explicit release version")
	commit := flag.String("commit", "", "build commit")
	tree := flag.String("tree", "", "git tree hash of agent/")
	arch := flag.String("arch", "amd64,arm64,arm", "comma-separated architectures")
	flag.Parse()
	m := &relmanifest.Manifest{
		Schema: relmanifest.Schema, Version: *version, Commit: *commit, SourceTree: *tree,
		GoVersion: runtime.Version(), Artifact: capabilities.Artifact(), Compat: relmanifest.Compat{MinManagerSchema: 1},
		GeneratedAt: time.Now().UTC().Truncate(time.Second),
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, d := range bi.Deps {
			m.Modules = append(m.Modules, relmanifest.Module{Path: d.Path, Version: d.Version, Sum: d.Sum})
		}
	}
	if len(m.Modules) == 0 {
		fail("no module information is embedded in this tool")
	}
	if err := relmanifest.Build(*dir, m, strings.Split(*arch, ",")); err != nil {
		fail(err.Error())
	}
	if err := m.Validate(); err != nil {
		fail(err.Error())
	}
	if err := relmanifest.Write(*dir, m); err != nil {
		fail(err.Error())
	}
	fmt.Printf("wrote %s/manifest.json for %s (%s)\n", *dir, m.Version, m.Commit)
}

func fail(msg string) {
	fmt.Fprintln(os.Stderr, "release-manifest:", msg)
	os.Exit(1)
}
