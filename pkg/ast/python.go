package ast

import (
	"fmt"
	"os"
	"strings"
)

type Function struct {
	Name       string   `json:"name"`
	Line       int      `json:"line"`
	Body       string   `json:"body"`
	Params     []string `json:"params"`
	Decorators []string `json:"decorators"`
}

type Import struct {
	Module string `json:"module"`
	Alias  string `json:"alias,omitempty"`
	Line   int    `json:"line"`
}

type APIRoute struct {
	Method   string `json:"method"`
	Path     string `json:"path"`
	Function string `json:"function"`
	Line     int    `json:"line"`
}

type PythonContext struct {
	Functions []Function `json:"functions"`
	Imports   []Import   `json:"imports"`
	Routes    []APIRoute `json:"routes"`
}

func ParsePythonFile(filePath string) (interface{}, error) {
	// For now, return a mock implementation
	// TODO: Implement actual tree-sitter parsing once dependencies are resolved
	content, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("failed to read file: %w", err)
	}

	// Simple regex-based parsing for demonstration
	lines := strings.Split(string(content), "\n")
	context := PythonContext{
		Functions: []Function{},
		Imports:   []Import{},
		Routes:    []APIRoute{},
	}

	for i, line := range lines {
		trimmed := strings.TrimSpace(line)

		// Simple function detection
		if strings.HasPrefix(trimmed, "def ") {
			funcName := strings.Fields(trimmed)[1]
			if idx := strings.Index(funcName, "("); idx != -1 {
				funcName = funcName[:idx]
			}

			context.Functions = append(context.Functions, Function{
				Name:       funcName,
				Line:       i + 1,
				Body:       trimmed,
				Params:     []string{},
				Decorators: []string{},
			})
		}

		// Simple import detection
		if strings.HasPrefix(trimmed, "import ") {
			module := strings.TrimSpace(strings.TrimPrefix(trimmed, "import "))
			context.Imports = append(context.Imports, Import{
				Module: module,
				Line:   i + 1,
			})
		} else if strings.HasPrefix(trimmed, "from ") {
			if strings.Contains(trimmed, " import ") {
				parts := strings.Split(trimmed, " import ")
				module := strings.TrimSpace(strings.TrimPrefix(parts[0], "from "))
				context.Imports = append(context.Imports, Import{
					Module: module,
					Line:   i + 1,
				})
			}
		}
	}

	return context, nil
}

func ExtractPythonContext(treeInterface interface{}) (PythonContext, error) {
	// Handle the mock implementation
	if context, ok := treeInterface.(PythonContext); ok {
		return context, nil
	}

	// Fallback context
	return PythonContext{
		Functions: []Function{},
		Imports:   []Import{},
		Routes:    []APIRoute{},
	}, nil
}
