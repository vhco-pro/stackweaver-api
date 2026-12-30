// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// The migration (#1119, AC-21) runs before the runner monitor is built or the routes serve, and a
// failure stops startup. The upgrade steps it carries, such as the sync sequence step (#1166, AC-17)
// and the stored sync warning rewrite, are ordered inside schema.Migrate, whose own guard checks them.
//
// main builds its routes through newAPIServer and buildRouter (platform TLS, D2), which waits for Redis and is the
// only caller of routes.SetupRoutes in this package.

package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

// packageSources reads this package's non-test Go files.
func packageSources(t *testing.T) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	srcs := map[string]string{}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		b, err := os.ReadFile(name) //nolint:gosec // G304: a file of this package's directory listing
		if err != nil {
			t.Fatal(err)
		}
		srcs[name] = string(b)
	}
	return srcs
}

// mutated is srcs with old replaced by repl in file, which must contain it.
func mutated(t *testing.T, srcs map[string]string, file, old, repl string) map[string]string {
	t.Helper()
	if !strings.Contains(srcs[file], old) {
		t.Fatalf("%s no longer contains %q; update the variant", file, old)
	}
	out := map[string]string{}
	for k, v := range srcs {
		out[k] = v
	}
	out[file] = strings.Replace(srcs[file], old, repl, 1)
	return out
}

func parseSources(t *testing.T, srcs map[string]string) map[string]*ast.File {
	t.Helper()
	fset := token.NewFileSet()
	files := map[string]*ast.File{}
	for name, src := range srcs {
		f, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatalf("parsing %s: %v", name, err)
		}
		files[name] = f
	}
	return files
}

func funcDecl(files map[string]*ast.File, name string) *ast.FuncDecl {
	for _, f := range files {
		for _, d := range f.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Name.Name == name {
				return fn
			}
		}
	}
	return nil
}

// migrateStep is the startup call every later step waits for.
const migrateStep = "migrateDatabase"

// firstCalls maps each pkg.Func and bare Func that fn calls to the position of its first call.
func firstCalls(fn *ast.FuncDecl) map[string]token.Pos {
	first := map[string]token.Pos{}
	ast.Inspect(fn, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		name := ""
		switch f := call.Fun.(type) {
		case *ast.SelectorExpr:
			if pkg, ok := f.X.(*ast.Ident); ok {
				name = pkg.Name + "." + f.Sel.Name
			}
		case *ast.Ident:
			name = f.Name
		}
		if _, seen := first[name]; name != "" && !seen {
			first[name] = call.Pos()
		}
		return true
	})
	return first
}

// startupOrderProblems checks that main migrates before it probes the audit trail, seals plan
// outputs, builds the runner monitor or calls newAPIServer, the API's router and server assembly (audit feature 1a), that a migration failure
// stops startup, that migrateDatabase calls schema.Migrate, that newAPIServer builds the router
// through buildRouter, and that buildRouter is the only function in the package that calls
// routes.SetupRoutes.
func startupOrderProblems(files map[string]*ast.File) []string {
	var problems []string
	mainFn := funcDecl(files, "main")
	if mainFn == nil {
		return []string{"main.go has no main function"}
	}
	first := firstCalls(mainFn)
	step, ok := first[migrateStep]
	if !ok {
		return []string{"main does not call " + migrateStep}
	}
	for _, after := range []string{"probeAuditAccess", "startPlanOutputSealing", "runner.NewMonitorService", "newAPIServer"} {
		if pos, ok := first[after]; !ok || pos < step {
			problems = append(problems, after+" runs before "+migrateStep+", or is missing")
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
		problems = append(problems, "a failure of "+migrateStep+" does not stop startup")
	}

	for _, f := range files {
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok {
				continue
			}
			if _, calls := firstCalls(fn)["routes.SetupRoutes"]; calls && fn.Name.Name != "buildRouter" {
				problems = append(problems, fn.Name.Name+" calls routes.SetupRoutes; only buildRouter may")
			}
		}
	}
	if fn := funcDecl(files, migrateStep); fn == nil {
		problems = append(problems, "the package has no "+migrateStep)
	} else if _, calls := firstCalls(fn)["schema.Migrate"]; !calls {
		problems = append(problems, migrateStep+" does not call schema.Migrate")
	}
	if fn := funcDecl(files, "newAPIServer"); fn == nil {
		problems = append(problems, "the package has no newAPIServer")
	} else if _, calls := firstCalls(fn)["buildRouter"]; !calls {
		problems = append(problems, "newAPIServer does not call buildRouter")
	}
	if fn := funcDecl(files, "buildRouter"); fn == nil {
		problems = append(problems, "the package has no buildRouter")
	} else if _, calls := firstCalls(fn)["routes.SetupRoutes"]; !calls {
		problems = append(problems, "buildRouter does not call routes.SetupRoutes")
	} else {
		calls := firstCalls(fn)
		open := calls["openStartupStorage"]
		if calls["waitForRedis"] == 0 || open <= calls["waitForRedis"] || open >= calls["routes.SetupRoutes"] {
			problems = append(problems, "buildRouter must open storage after the Redis wait and before registering routes")
		}
	}
	return problems
}

func TestMain_MigratesBeforeServing(t *testing.T) {
	for _, p := range startupOrderProblems(parseSources(t, packageSources(t))) {
		t.Error(p)
	}
}

// TestStartupOrderGuardCatchesVariants: the guard fails a main that builds its router before it
// migrates, and a package where another function calls routes.SetupRoutes.
func TestStartupOrderGuardCatchesVariants(t *testing.T) {
	srcs := packageSources(t)
	early := mutated(t, srcs, "main.go",
		"	// Migrate the database under the global migration lock",
		"	_, _, _, _ = newAPIServer(ctx, config, db, nil, redisStartup, routeServices{})\n	// Migrate the database under the global migration lock")
	if len(startupOrderProblems(parseSources(t, early))) == 0 {
		t.Error("the guard passed a main that calls newAPIServer before " + migrateStep)
	}
	second := mutated(t, srcs, "redis_startup.go",
		"// waitForRedis is the startup wait",
		"func otherRouter() { routes.SetupRoutes(nil, nil, nil, queue.Prepared{}, nil, nil, nil, nil, nil, nil, nil, nil) }\n\n// waitForRedis is the startup wait")
	if len(startupOrderProblems(parseSources(t, second))) == 0 {
		t.Error("the guard passed a second caller of routes.SetupRoutes")
	}
	noStorage := mutated(t, srcs, "redis_startup.go", "openStartupStorage(ctx,", "skipStartupStorage(ctx,")
	if len(startupOrderProblems(parseSources(t, noStorage))) == 0 {
		t.Error("the guard passed a buildRouter that skips the storage startup check")
	}
}

// signalContextProblems checks that main hands newAPIServer, as its first argument, the context
// signal.NotifyContext gave it, and that newAPIServer hands its own context parameter to buildRouter,
// so a stop signal ends the Redis startup work (R-25 F-05).
func signalContextProblems(files map[string]*ast.File) []string {
	mainFn := funcDecl(files, "main")
	if mainFn == nil {
		return []string{"main.go has no main function"}
	}
	fromSignal, passed := false, false
	ast.Inspect(mainFn, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.AssignStmt:
			if call, ok := n.Rhs[0].(*ast.CallExpr); ok && isSelector(call.Fun, "signal", "NotifyContext") {
				if id, ok := n.Lhs[0].(*ast.Ident); ok && id.Name == "ctx" {
					fromSignal = true
				}
			}
		case *ast.CallExpr:
			if id, ok := n.Fun.(*ast.Ident); ok && id.Name == "newAPIServer" && len(n.Args) > 0 {
				if arg, ok := n.Args[0].(*ast.Ident); ok && arg.Name == "ctx" {
					passed = true
				}
			}
		}
		return true
	})
	if !fromSignal || !passed {
		return []string{"main must pass the ctx from signal.NotifyContext to newAPIServer"}
	}
	server := funcDecl(files, "newAPIServer")
	if server == nil || len(server.Type.Params.List) == 0 || len(server.Type.Params.List[0].Names) == 0 {
		return []string{"newAPIServer must take a context as its first parameter"}
	}
	param := server.Type.Params.List[0].Names[0].Name
	forwarded := false
	ast.Inspect(server, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "buildRouter" && len(call.Args) > 0 {
				if arg, ok := call.Args[0].(*ast.Ident); ok && arg.Name == param {
					forwarded = true
				}
			}
		}
		return true
	})
	if !forwarded {
		return []string{"newAPIServer must pass its context parameter to buildRouter"}
	}
	return nil
}

func TestMainPassesItsSignalContextToTheRouter(t *testing.T) {
	for _, p := range signalContextProblems(parseSources(t, packageSources(t))) {
		t.Error(p)
	}
}

// TestSignalContextGuardCatchesVariants: the guard fails a main that hands newAPIServer another
// context, and a newAPIServer that hands buildRouter another context than its own.
func TestSignalContextGuardCatchesVariants(t *testing.T) {
	srcs := packageSources(t)
	other := mutated(t, srcs, "main.go", "newAPIServer(ctx, config,", "newAPIServer(context.Background(), config,")
	if len(signalContextProblems(parseSources(t, other))) == 0 {
		t.Error("the guard passed a main that gives newAPIServer a context other than its signal context")
	}
	inner := mutated(t, srcs, "main.go", "buildRouter(ctx, db, ", "buildRouter(context.Background(), db, ")
	if len(signalContextProblems(parseSources(t, inner))) == 0 {
		t.Error("the guard passed a newAPIServer that gives buildRouter a context other than its own")
	}
}
