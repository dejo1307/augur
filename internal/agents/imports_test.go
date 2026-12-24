package agents

import (
	"os"
	"path/filepath"
	"testing"
)

func writeText(t *testing.T, path, text string) {
	t.Helper()
	write(t, path)
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestDiscoverFollowsImports(t *testing.T) {
	r := roots(t)
	shared := filepath.Join(r.Home, "shared")
	writeText(t, filepath.Join(r.Home, ".claude", "CLAUDE.md"),
		"@~/shared/a.md\nSee @../shared/rel.md.\n`@~/shared/span.md`\n```\n@~/shared/fenced.md\n```\n"+
			"mail x@~/shared/mail.md\n@~/shared/missing.md\n@~/shared/secret.env\n")
	// A chain: a, then 1..5. Hop six is past the limit. 1 also points back at a.
	writeText(t, filepath.Join(shared, "a.md"), "@1.md\n")
	writeText(t, filepath.Join(shared, "1.md"), "@a.md\n@2.md\n")
	writeText(t, filepath.Join(shared, "2.md"), "@3.md\n")
	writeText(t, filepath.Join(shared, "3.md"), "@4.md\n")
	writeText(t, filepath.Join(shared, "4.md"), "@5.md\n")
	for _, f := range []string{"5.md", "rel.md", "span.md", "fenced.md", "mail.md", "secret.env"} {
		write(t, filepath.Join(shared, f))
	}

	found := map[string]Kind{}
	total := 0
	for _, i := range Discover(r) {
		for _, f := range i.Files {
			found[filepath.Base(f.Path)] = f.Kind
			total++
		}
	}

	for _, want := range []string{"a.md", "rel.md", "1.md", "4.md"} {
		if found[want] != Instruction {
			t.Errorf("did not import %s: %v", want, found)
		}
	}
	for _, not := range []string{"5.md", "span.md", "fenced.md", "mail.md", "missing.md"} {
		if _, ok := found[not]; ok {
			t.Errorf("should not have imported %s", not)
		}
	}
	if found["secret.env"] != Config {
		t.Errorf("a non-prose import must not be quotable, got %q", found["secret.env"])
	}
	// CLAUDE.md, a, rel, secret.env and 1..4, each once.
	if total != 8 {
		t.Errorf("expected 8 files, got %d: %v", total, found)
	}
}
