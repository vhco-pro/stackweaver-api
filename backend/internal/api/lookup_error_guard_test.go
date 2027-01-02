// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package api_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestHandlersDistinguishLookupErrorsFromAbsence(t *testing.T) {
	files := token.NewFileSet()
	for _, root := range []string{"handlers", "v2/handlers"} {
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			file, err := parser.ParseFile(files, path, nil, 0)
			if err != nil {
				return err
			}
			for _, pos := range unclassifiedNotFound(path, file) {
				t.Errorf("%s: unconditional 404 for an error, distinguish a missing record from a lookup failure", files.Position(pos))
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestLookupErrorGuardControlFlow(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       int
	}{
		{"nested fallback", `if err != nil {
			if !writeRefusal(err) { write(http.StatusNotFound) }
			return
		}`, 1},
		{"success fallthrough", `if err == nil && belongsToOrg {
			if allowed { return }
			write(http.StatusForbidden)
			return
		}
		write(http.StatusNotFound)`, 1},
		{"nested classified absence", `if err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) { write(http.StatusNotFound) }
			return
		}`, 0},
		{"classified error before absence", `if err == nil { return }
		if errors.Is(err, gorm.ErrRecordNotFound) { write(http.StatusNotFound) }`, 0},
		{"switch default", `if err != nil {
			switch {
			case errors.Is(err, vcs.ErrFileNotFound): write(http.StatusNotFound)
			default: write(http.StatusNotFound)
			}
			return
		}`, 1},
		{"classified switch", `if err != nil {
			switch {
			case errors.Is(err, vcs.ErrFileNotFound): write(http.StatusNotFound)
			default: write(http.StatusServiceUnavailable)
			}
			return
		}`, 0},
		{"success and absence both fall through", `if err == nil { recordSuccess() }
		write(http.StatusNotFound)`, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file, err := parser.ParseFile(token.NewFileSet(), "handler.go", "package handlers; func get() {"+tc.body+"}", 0)
			if err != nil {
				t.Fatal(err)
			}
			if got := len(unclassifiedNotFound("handler.go", file)); got != tc.want {
				t.Errorf("guard reported %d sites, want %d", got, tc.want)
			}
		})
	}
}

func unclassifiedNotFound(path string, file *ast.File) []token.Pos {
	var positions []token.Pos
	// A parse failure is an invalid ID. Find those branches from their assignment
	// so a new lookup alongside an ID parser still has to classify its error.
	classified := map[*ast.IfStmt]bool{}
	ast.Inspect(file, func(node ast.Node) bool {
		var statements []ast.Stmt
		switch block := node.(type) {
		case *ast.BlockStmt:
			statements = block.List
		case *ast.CaseClause:
			statements = block.Body
		}
		for i, stmt := range statements {
			branch, ok := stmt.(*ast.IfStmt)
			if !ok {
				continue
			}
			if i > 0 && branch.Init == nil {
				previous := statements[i-1]
				classified[branch] = parsesUUID(previous) || handlesOtherLookupErrors(previous, branch.Cond)
			}
			if i+1 < len(statements) && branch.Else == nil && testsLookupSuccess(branch.Cond) &&
				writesOrReturnsNotFound(statements[i+1]) {
				positions = append(positions, statements[i+1].Pos())
			}
		}
		return true
	})
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}
		ast.Inspect(fn.Body, func(node ast.Node) bool {
			branch, ok := node.(*ast.IfStmt)
			if !ok || !testsUnclassifiedError(branch.Cond) || classified[branch] || parsesUUID(branch.Init) ||
				concealsVisibility(path, fn.Name.Name, branch.Cond) {
				return true
			}
			selected := map[*ast.CaseClause]bool{}
			ast.Inspect(branch.Body, func(node ast.Node) bool {
				switch nested := node.(type) {
				case *ast.FuncLit:
					return false
				case *ast.SwitchStmt:
					for _, stmt := range nested.Body.List {
						if clause, ok := stmt.(*ast.CaseClause); ok {
							selected[clause] = selectsError(nested.Tag, clause)
						}
					}
				case *ast.TypeSwitchStmt:
					for _, stmt := range nested.Body.List {
						if clause, ok := stmt.(*ast.CaseClause); ok {
							selected[clause] = clause.List != nil
						}
					}
				case *ast.CaseClause:
					if selected[nested] {
						return false
					}
				case *ast.IfStmt:
					if classifiesError(nested.Cond) || testsUnclassifiedError(nested.Cond) {
						return false
					}
				}
				if stmt, ok := node.(ast.Stmt); ok && writesOrReturnsNotFound(stmt) {
					positions = append(positions, stmt.Pos())
				}
				return true
			})
			return true
		})
	}
	return positions
}

// A case of a tagless switch selects an error when each of its conditions does, and a case of any other
// switch by its value. The default takes every error that is left.
func selectsError(tag ast.Expr, clause *ast.CaseClause) bool {
	if clause.List == nil {
		return false
	}
	return tag != nil || !slices.ContainsFunc(clause.List, func(condition ast.Expr) bool { return !classifiesError(condition) })
}

// A success branch can let an error fall through to a missing response.
func testsLookupSuccess(condition ast.Expr) bool {
	switch expr := condition.(type) {
	case *ast.ParenExpr:
		return testsLookupSuccess(expr.X)
	case *ast.BinaryExpr:
		switch expr.Op { //nolint:exhaustive // only these operators join conditions
		case token.LAND:
			return testsLookupSuccess(expr.X) || testsLookupSuccess(expr.Y)
		case token.EQL:
			return testsUnclassifiedError(&ast.BinaryExpr{X: expr.X, Op: token.NEQ, Y: expr.Y})
		}
	}
	return false
}

// A nested classifier selects a specific error before writing the 404.
func classifiesError(condition ast.Expr) bool {
	switch expr := condition.(type) {
	case *ast.ParenExpr:
		return classifiesError(expr.X)
	case *ast.BinaryExpr:
		switch expr.Op { //nolint:exhaustive // only these operators join conditions
		case token.LAND:
			return classifiesError(expr.X) || classifiesError(expr.Y)
		case token.LOR:
			return classifiesError(expr.X) && classifiesError(expr.Y)
		case token.EQL:
			sentinel, ok := expr.Y.(*ast.SelectorExpr)
			return ok && strings.HasPrefix(sentinel.Sel.Name, "Err")
		}
	case *ast.CallExpr:
		fn, ok := expr.Fun.(*ast.SelectorExpr)
		if !ok {
			return false
		}
		pkg, ok := fn.X.(*ast.Ident)
		return ok && (pkg.Name == "errors" && (fn.Sel.Name == "Is" || fn.Sel.Name == "As" || fn.Sel.Name == "AsType") ||
			pkg.Name == "jsonapi" && fn.Sel.Name == "LookupNamesNoRecord" ||
			pkg.Name == "strings" && fn.Sel.Name == "Contains" && comparesErrorText(expr))
	}
	return false
}

func comparesErrorText(expr *ast.CallExpr) bool {
	if len(expr.Args) != 2 {
		return false
	}
	switch text := expr.Args[0].(type) {
	case *ast.Ident:
		return text.Name == "errStr"
	case *ast.CallExpr:
		method, ok := text.Fun.(*ast.SelectorExpr)
		if !ok || method.Sel.Name != "Error" {
			return false
		}
		err, ok := method.X.(*ast.Ident)
		return ok && err.Name == "err"
	}
	return false
}

func parsesUUID(stmt ast.Stmt) bool {
	assignment, ok := stmt.(*ast.AssignStmt)
	if !ok || len(assignment.Rhs) != 1 {
		return false
	}
	call, ok := assignment.Rhs[0].(*ast.CallExpr)
	if !ok {
		return false
	}
	fn, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || fn.Sel.Name != "Parse" {
		return false
	}
	pkg, ok := fn.X.(*ast.Ident)
	return ok && pkg.Name == "uuid"
}

// The previous branch may have returned for every error except record not found.
func handlesOtherLookupErrors(previous ast.Stmt, condition ast.Expr) bool {
	guard, ok := previous.(*ast.IfStmt)
	if !ok || len(guard.Body.List) == 0 {
		return false
	}
	if _, returns := guard.Body.List[len(guard.Body.List)-1].(*ast.ReturnStmt); !returns {
		return false
	}
	and, ok := guard.Cond.(*ast.BinaryExpr)
	if !ok || and.Op != token.LAND || !testsUnclassifiedError(and.X) {
		return false
	}
	exclusion, ok := and.Y.(*ast.UnaryExpr)
	if !ok || exclusion.Op != token.NOT {
		return false
	}
	call, ok := exclusion.X.(*ast.CallExpr)
	if !ok || len(call.Args) != 2 {
		return false
	}
	check, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || check.Sel.Name != "Is" {
		return false
	}
	pkg, ok := check.X.(*ast.Ident)
	if !ok || pkg.Name != "errors" {
		return false
	}
	first, ok := and.X.(*ast.BinaryExpr)
	if !ok {
		return false
	}
	errName, ok := first.X.(*ast.Ident)
	checked, sameKind := call.Args[0].(*ast.Ident)
	if !ok || !sameKind || errName.Name != checked.Name {
		return false
	}
	branch, ok := condition.(*ast.BinaryExpr)
	for ok && branch.Op == token.LOR {
		branch, ok = branch.X.(*ast.BinaryExpr)
	}
	if !ok || branch.Op != token.NEQ {
		return false
	}
	tested, ok := branch.X.(*ast.Ident)
	return ok && tested.Name == errName.Name
}

// These authorization checks deliberately conceal records when visibility is
// unknown. Only their visibility condition is exempt, not lookups in the same function.
func concealsVisibility(path, function string, cond ast.Expr) bool {
	expr, ok := cond.(*ast.BinaryExpr)
	if !ok || expr.Op != token.LOR {
		return false
	}
	switch path + ":" + function {
	case "v2/handlers/team_access_visibility.go:teamViewerForCaller",
		"v2/handlers/activities.go:requireOrgMembership",
		"v2/handlers/team_members.go:ListOrganizationMemberships",
		"v2/handlers/terraform/notification_configurations.go:authTeamAs",
		"v2/handlers/registry_protocol_authz.go:authorizeRegistryRead":
		return true
	}
	return false
}

// A conjunction may narrow the error with errors.Is. A disjunction can still
// take its error branch independently of any classification in the other arm.
func testsUnclassifiedError(condition ast.Expr) bool {
	switch expr := condition.(type) {
	case *ast.ParenExpr:
		return testsUnclassifiedError(expr.X)
	case *ast.BinaryExpr:
		switch expr.Op { //nolint:exhaustive // only these operators join conditions
		case token.LOR:
			return testsUnclassifiedError(expr.X) || testsUnclassifiedError(expr.Y)
		case token.NEQ:
			nilValue, isIdent := expr.Y.(*ast.Ident)
			if !isIdent || nilValue.Name != "nil" {
				return false
			}
			switch value := expr.X.(type) {
			case *ast.Ident:
				name := strings.ToLower(value.Name)
				return strings.HasPrefix(name, "err") || strings.HasSuffix(name, "err")
			case *ast.SelectorExpr:
				return value.Sel.Name == "Error"
			}
		}
	}
	return false
}

func writesOrReturnsNotFound(statement ast.Stmt) bool {
	var values []ast.Expr
	switch stmt := statement.(type) {
	case *ast.ExprStmt:
		call, ok := stmt.X.(*ast.CallExpr)
		if !ok {
			return false
		}
		switch name := call.Fun.(type) {
		case *ast.SelectorExpr:
			if name.Sel.Name == "ResourceNotFound" {
				return true
			}
		case *ast.Ident:
			switch name.Name {
			case "writeRegistryMissing":
				return true
			case "taskDownloadError":
				return false // This writer classifies its error before using the supplied status.
			}
		}
		values = call.Args
	case *ast.ReturnStmt:
		values = stmt.Results
	}
	for _, value := range values {
		switch expr := value.(type) {
		case *ast.SelectorExpr:
			if pkg, ok := expr.X.(*ast.Ident); ok && pkg.Name == "http" && expr.Sel.Name == "StatusNotFound" {
				return true
			}
		case *ast.BasicLit:
			if expr.Kind == token.INT && expr.Value == "404" {
				return true
			}
		}
	}
	return false
}
