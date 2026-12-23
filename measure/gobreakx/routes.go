package gobreakx

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// readRoutes lists the patterns that the source of gobreakx registers: the keys of its
// table of policies, and the first argument of each call of Handle. That is what the
// application would hand over itself.
//
// The routes of the identity provider are left out, because none is configured.
func readRoutes(source string) ([]string, error) {
	var out []string
	add := func(e ast.Expr) {
		lit, ok := e.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return
		}
		if s, err := strconv.Unquote(lit.Value); err == nil && strings.Contains(s, "/") && !strings.Contains(s, " /auth/oidc/") {
			out = append(out, s)
		}
	}
	err := filepath.WalkDir(filepath.Join(source, "internal"), func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		ast.Inspect(file, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CallExpr:
				if f, ok := n.Fun.(*ast.SelectorExpr); ok && f.Sel.Name == "Handle" && len(n.Args) == 3 {
					add(n.Args[0])
				}
			case *ast.ValueSpec:
				if len(n.Names) == 1 && n.Names[0].Name == "policies" && len(n.Values) == 1 {
					if table, ok := n.Values[0].(*ast.CompositeLit); ok {
						for _, e := range table.Elts {
							if kv, ok := e.(*ast.KeyValueExpr); ok {
								add(kv.Key)
							}
						}
					}
				}
			}
			return true
		})
		return nil
	})
	slices.Sort(out)
	return slices.Compact(out), err
}
