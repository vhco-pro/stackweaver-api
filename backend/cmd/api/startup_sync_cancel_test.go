// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The sync sequence upgrade step (#1166, Upgrade; AC-17) runs right after the migrations, before the
// runner monitor is built or the routes serve, and a failure stops startup. The step revokes each
// canceled sync's job tokens in the transaction that cancels it, through the same repository call the
// job token service uses, so it needs no service built later in startup.

package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

func TestMain_CancelsLegacySyncsBeforeServing(t *testing.T) {
	checkStartupStep(t, "ansible.CancelLegacySyncs")
}

func TestMain_RewritesStoredSyncWarningsBeforeServing(t *testing.T) {
	checkStartupStep(t, "ansible.RewriteStoredSyncWarnings")
}

// checkStartupStep checks that main calls step after the migrations, before it builds the runner
// monitor or serves, and stops startup when the step fails.
func checkStartupStep(t *testing.T, stepName string) {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "main.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var mainFn *ast.FuncDecl
	for _, d := range f.Decls {
		if fn, ok := d.(*ast.FuncDecl); ok && fn.Name.Name == "main" {
			mainFn = fn
		}
	}
	if mainFn == nil {
		t.Fatal("main.go has no main function")
	}
	first := map[string]token.Pos{}
	ast.Inspect(mainFn, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if pkg, ok := sel.X.(*ast.Ident); ok {
			name := pkg.Name + "." + sel.Sel.Name
			if _, seen := first[name]; !seen {
				first[name] = call.Pos()
			}
		}
		return true
	})
	step, ok := first[stepName]
	if !ok {
		t.Fatalf("main does not call %s", stepName)
	}
	for _, before := range []string{"models.AutoMigrate"} {
		if pos, ok := first[before]; !ok || pos > step {
			t.Errorf("%s runs before %s", stepName, before)
		}
	}
	for _, after := range []string{"runner.NewMonitorService", "routes.SetupRoutes"} {
		if pos, ok := first[after]; !ok || pos < step {
			t.Errorf("%s runs before %s, or is missing", after, stepName)
		}
	}

	// The step's error stops startup: it is the condition of an if whose body calls logger.Fatalf.
	fatal := false
	ast.Inspect(mainFn, func(n ast.Node) bool {
		ifs, ok := n.(*ast.IfStmt)
		if !ok || ifs.Init == nil || ifs.Init.Pos() > step || ifs.Init.End() < step {
			return true
		}
		ast.Inspect(ifs.Body, func(m ast.Node) bool {
			if call, ok := m.(*ast.CallExpr); ok {
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Fatalf" {
					fatal = true
				}
			}
			return true
		})
		return false
	})
	if !fatal {
		t.Errorf("a failure of %s does not stop startup", stepName)
	}
}
