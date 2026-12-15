package secret

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// Each Expose method and the only files allowed to call it.
var allowedExposures = map[string][]string{
	"ExposeForAge":         {"cmd/age-plugin-clankerkeys/main.go"},
	"ExposeForHeader":      {"internal/api/client.go"},
	"ExposeForRequestBody": {"internal/api/client.go"},
	"ExposeForStorage":     {"internal/session/session.go"},
	"ExposeSeedForStorage": {"internal/session/session.go"},
}

func TestExposeCallSites(t *testing.T) {
	root := "../.."
	var offenders []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == "server" || d.Name() == "e2e" || strings.HasPrefix(d.Name(), ".")) && path != root {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if rel == "internal/secret/secret.go" || rel == "internal/protocol/protocol.go" {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			allowed, watched := allowedExposures[sel.Sel.Name]
			if !watched {
				return true
			}
			for _, a := range allowed {
				if a == rel {
					return true
				}
			}
			offenders = append(offenders, rel+": "+sel.Sel.Name)
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(offenders) > 0 {
		t.Errorf("secret values exposed outside their allowed files:\n%s", strings.Join(offenders, "\n"))
	}
}
