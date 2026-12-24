package agents

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// maxImportHops is how far a chain of imports is followed, matching the limit
// the agents apply themselves.
const maxImportHops = 5

var (
	codeSpan = regexp.MustCompile("`+[^`]*`+")
	// An @ counts only at the start of a line or after a blank, so that email
	// addresses and git@host remotes are not imports.
	importToken = regexp.MustCompile(`(?:^|[ \t])@(\S+)`)
)

// followImports adds the files that instruction files pull in with `@path`.
// Their content reaches the model exactly as if it were written inline.
//
// It runs after every source has been globbed, so a file the catalogue names is
// attributed to its own agent rather than to whoever imports it.
func followImports(home string, installs []Install, seen map[string]bool) {
	for i := range installs {
		inst := &installs[i]
		from := inst.Files
		for hop := 0; hop < maxImportHops && len(from) > 0; hop++ {
			var next []Found
			for _, f := range from {
				if f.Kind != Instruction {
					continue
				}
				for _, p := range imports(home, f.Path) {
					if claim(seen, p) {
						next = append(next, Found{
							Agent: f.Agent, Scope: f.Scope, Kind: importKind(p), Path: p,
							Why: "imported by " + f.Path,
						})
					}
				}
			}
			inst.Files = append(inst.Files, next...)
			from = next
		}
	}
}

// importKind keeps anything that is not prose from being quoted in a report: an
// import can point at a file holding credentials, and Config is never quoted.
func importKind(path string) Kind {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".md", ".mdc", ".txt":
		return Instruction
	}
	return Config
}

// imports returns the existing files that path imports. A target that does not
// exist is ignored, because `@name` in prose is usually just a mention.
func imports(home, path string) []string {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil // the scan reports unreadable files
	}

	var out []string
	fence := ""
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if fence != "" {
			if strings.HasPrefix(trimmed, fence) {
				fence = ""
			}
			continue
		}
		if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
			fence = trimmed[:3]
			continue
		}
		for _, m := range importToken.FindAllStringSubmatch(codeSpan.ReplaceAllString(trimmed, " "), -1) {
			target := strings.TrimRight(m[1], `.,;:!?)]}"'`)
			switch {
			case target == "~" || strings.HasPrefix(target, "~/"):
				target = filepath.Join(home, target[1:])
			case !filepath.IsAbs(target):
				target = filepath.Join(filepath.Dir(path), target)
			}
			if isFile(target) {
				out = append(out, filepath.Clean(target))
			}
		}
	}
	return out
}
