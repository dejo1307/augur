package agents

import (
	"path/filepath"
	"testing"
)

func TestDiscoverFindsOmpFiles(t *testing.T) {
	r := roots(t)
	want := map[string][]string{
		r.Home: {
			".omp/agent/AGENTS.md",
			".omp/agent/skills/s/SKILL.md",
			".omp/agent/mcp.json",
			".omp/agent/extensions/e.ts",
			".omp/profiles/work/agent/RULES.md",
			".omp/plugins/cache/plugins/a___b___1/skills/s/SKILL.md",
			".omp/plugins/node_modules/pkg/commands/c.md",
			".omp/plugins/node_modules/@scope/pkg/hooks/pre/h.sh",
			".agents/skills/s/SKILL.md",
		},
		r.Project: {
			".omp/SYSTEM.md",
			".omp/hooks/post/h.ts",
			".agent/rules/r.mdc",
			"mcp.json",
		},
	}
	for root, files := range want {
		for _, f := range files {
			write(t, filepath.Join(root, filepath.FromSlash(f)))
		}
	}

	// An unscoped package's subdirectory is not a plugin of its own.
	write(t, filepath.Join(r.Home, ".omp", "plugins", "node_modules", "pkg", "internal", "tools", "x.go"))

	got := paths(Discover(r))
	if contains(got, "internal/tools/x.go") {
		t.Error("treated a package subdirectory as a scoped plugin")
	}
	for root, files := range want {
		for _, f := range files {
			if !contains(got, filepath.ToSlash(filepath.Join(filepath.Base(root), f))) {
				t.Errorf("did not find %s under %s", f, filepath.Base(root))
			}
		}
	}
}
