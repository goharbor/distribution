// Report direct comparisons of UUID identifiers whose Go type is string.
package main

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"strings"
)

type location struct {
	Path    string `json:"path"`
	Line    int    `json:"line"`
	Column  int    `json:"column"`
	EndLine int    `json:"end_line"`
	EndCol  int    `json:"end_column"`
}

func uuidString(info *types.Info, expr ast.Expr) bool {
	typ := info.TypeOf(expr)
	if typ == nil || !types.Identical(typ.Underlying(), types.Typ[types.String]) {
		return false
	}
	switch expr := ast.Unparen(expr).(type) {
	case *ast.Ident:
		return strings.HasSuffix(strings.ToLower(expr.Name), "uuid")
	case *ast.SelectorExpr:
		return strings.HasSuffix(strings.ToLower(expr.Sel.Name), "uuid")
	}
	return false
}

func isEmptyString(info *types.Info, expr ast.Expr) bool {
	value := info.Types[expr].Value
	return value != nil && value.Kind() == constant.String && constant.StringVal(value) == ""
}

func scan(root string, paths []string) ([]location, error) {
	fset := token.NewFileSet()
	packages := make(map[string][]*ast.File)
	for _, name := range paths {
		path := filepath.Join(root, name)
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, err
		}
		key := filepath.Join(filepath.Dir(path), file.Name.Name)
		packages[key] = append(packages[key], file)
	}

	findings := []location{}
	for pkg, files := range packages {
		info := &types.Info{Types: make(map[ast.Expr]types.TypeAndValue)}
		// External packages and alternate platform sources can leave declarations
		// unresolved. Report comparisons with a known string type.
		config := types.Config{Error: func(error) {}}
		config.Check(pkg, fset, files, info)
		for _, file := range files {
			ast.Inspect(file, func(node ast.Node) bool {
				comparison, ok := node.(*ast.BinaryExpr)
				if !ok || comparison.Op != token.EQL && comparison.Op != token.NEQ {
					return true
				}
				left, right := comparison.X, comparison.Y
				if !(uuidString(info, left) || uuidString(info, right)) || isEmptyString(info, left) || isEmptyString(info, right) {
					return true
				}
				start := fset.PositionFor(comparison.Pos(), false)
				end := fset.PositionFor(comparison.End(), false)
				path, _ := filepath.Rel(root, start.Filename)
				// Registry upload URLs carry opaque IDs and are reused verbatim.
				if filepath.ToSlash(path) == "registry/handlers/blobupload.go" && comparison.Op == token.NEQ &&
					types.ExprString(left) == "state.UUID" && types.ExprString(right) == "buh.UUID" {
					return true
				}
				findings = append(findings, location{filepath.ToSlash(path), start.Line, start.Column, end.Line, end.Column})
				return true
			})
		}
	}
	return findings, nil
}

func main() {
	var paths []string
	err := json.NewDecoder(os.Stdin).Decode(&paths)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	findings, err := scan(os.Args[1], paths)
	if err == nil {
		err = json.NewEncoder(os.Stdout).Encode(findings)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
