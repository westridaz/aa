// Command release-manifest writes manifest.json beside the built agent binaries.
// It is run in the image build with the same toolchain and module graph as the agents.
//
//	release-manifest -dir /out -version 0.6.0-rc1 -commit <sha> -tree <sha> -arch amd64,arm64,arm
package main

import (
	"debug/buildinfo"
	"flag"
	"fmt"
	"os"
	"path/filepath"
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
		Artifact: capabilities.Artifact(), Compat: relmanifest.Compat{MinManagerSchema: 1},
		GeneratedAt: time.Now().UTC().Truncate(time.Second),
	}
	// The toolchain and the modules are read from the built agent binaries themselves, not from
	// this tool: that is what the artifact was really linked from. Every architecture must agree.
	for _, a := range strings.Split(*arch, ",") {
		bi, err := buildinfo.ReadFile(filepath.Join(*dir, relmanifest.BinaryName(a)))
		if err != nil {
			fail(fmt.Sprintf("%s: %v", a, err))
		}
		var mods []relmanifest.Module
		for _, d := range bi.Deps {
			if d.Replace != nil {
				fail(fmt.Sprintf("%s: module %s is replaced; a release is built from unmodified modules", a, d.Path))
			}
			mods = append(mods, relmanifest.Module{Path: d.Path, Version: d.Version, Sum: d.Sum})
		}
		if m.GoVersion == "" {
			m.GoVersion, m.Modules = bi.GoVersion, mods
		} else if m.GoVersion != bi.GoVersion || !relmanifest.SameModules(m.Modules, mods) {
			fail(fmt.Sprintf("%s was built from a different toolchain or module set than the others", a))
		}
	}
	if len(m.Modules) == 0 {
		fail("the agent binaries embed no module information")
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
