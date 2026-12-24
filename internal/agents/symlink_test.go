package agents

import (
	"os"
	"path/filepath"
	"testing"
)

func link(t *testing.T, target, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
}

// Dotfile managers link both single files and whole skill directories.
func TestDiscoverFollowsSymlinks(t *testing.T) {
	r := roots(t)
	store := filepath.Join(t.TempDir(), "dotfiles")
	write(t, filepath.Join(store, "global.md"))
	write(t, filepath.Join(store, "skill", "SKILL.md"))
	write(t, filepath.Join(store, "memory", "MEMORY.md"))

	// A literal path, a `**` walk, and a `*` directory segment.
	link(t, filepath.Join(store, "global.md"), filepath.Join(r.Home, ".claude", "CLAUDE.md"))
	link(t, filepath.Join(store, "skill"), filepath.Join(r.Home, ".claude", "skills", "linked"))
	link(t, store, filepath.Join(r.Home, ".claude", "projects", "p"))

	got := paths(Discover(r))
	for _, want := range []string{".claude/CLAUDE.md", "skills/linked/SKILL.md", "p/memory/MEMORY.md"} {
		if !contains(got, want) {
			t.Errorf("did not find %s in %v", want, got)
		}
	}
}

func TestDiscoverScansALinkedFileOnce(t *testing.T) {
	r := roots(t)
	claude := filepath.Join(r.Home, ".claude", "CLAUDE.md")
	write(t, claude)
	link(t, claude, filepath.Join(r.Home, ".codex", "AGENTS.md"))

	if got := paths(Discover(r)); len(got) != 1 {
		t.Errorf("expected one file, got %v", got)
	}
}

func TestGlobRefusesLinksToAncestorsAndSurvivesCycles(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "root")
	a, b := filepath.Join(base, "a"), filepath.Join(base, "b")
	write(t, filepath.Join(base, "outside", "SKILL.md"))
	write(t, filepath.Join(a, "SKILL.md"))
	write(t, filepath.Join(b, "SKILL.md"))

	link(t, base, filepath.Join(root, "up"))
	link(t, a, filepath.Join(root, "a"))
	// Two trees outside the root pointing at each other.
	link(t, b, filepath.Join(a, "b"))
	link(t, a, filepath.Join(b, "a"))

	if got := glob(root, "**/SKILL.md"); len(got) != 2 {
		t.Errorf("expected a's and b's SKILL.md only, got %v", got)
	}
}
