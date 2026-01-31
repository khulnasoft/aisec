#!/usr/bin/env python3
"""
Real Tree-sitter Integration - Production AST parsing with symbol resolution.
Replaces mock parsers with full AST traversal and cross-file symbol analysis.
"""

import os
import json
from typing import Dict, List, Any, Optional, Set, Tuple
from pathlib import Path
import re

from tree_sitter import Language, Parser, Node
from tree_sitter_python import language as python_language
from tree_sitter_typescript import language as typescript_language

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(title="Real AST Parser Service", version="3.0.0")

# Initialize tree-sitter languages
try:
    PYTHON_LANGUAGE = Language(python_language(), "python")
    TYPESCRIPT_LANGUAGE = Language(typescript_language(), "typescript")
except Exception as e:
    print(f"Error initializing tree-sitter languages: {e}")
    PYTHON_LANGUAGE = None
    TYPESCRIPT_LANGUAGE = None

class SymbolInfo(BaseModel):
    name: str
    type: str  # function, class, variable, import
    file_path: str
    line: int
    column: int
    definition: str
    scope: str  # namespace/scope where defined
    exports: List[str] = []  # What this symbol exports

class FunctionCall(BaseModel):
    caller_function: str
    callee_function: str
    file_path: str
    line: int
    arguments: List[str] = []

class ImportInfo(BaseModel):
    module: str
    alias: Optional[str] = None
    imported_names: List[str] = []
    file_path: str
    line: int

class CodeSnippet(BaseModel):
    content: str
    start_line: int
    end_line: int
    context_type: str  # "function", "class", "import", "call"

class ASTParseRequest(BaseModel):
    file_path: str
    language: str
    content: Optional[str] = None
    extract_symbols: bool = True
    extract_calls: bool = True
    extract_snippets: bool = True

class ASTParseResponse(BaseModel):
    symbols: List[SymbolInfo]
    function_calls: List[FunctionCall]
    imports: List[ImportInfo]
    snippets: List[CodeSnippet]
    parse_time: float
    success: bool
    error: Optional[str] = None

class SymbolResolutionRequest(BaseModel):
    symbol_name: str
    file_path: str
    line: int
    search_paths: List[str] = []

class SymbolResolutionResponse(BaseModel):
    resolved_symbol: Optional[SymbolInfo] = None
    possible_matches: List[SymbolInfo] = []
    resolution_confidence: float
    success: bool

class ASTParser:
    def __init__(self):
        self.parsers = {
            "python": Parser(),
            "typescript": Parser()
        }
        
        if PYTHON_LANGUAGE:
            self.parsers["python"].set_language(PYTHON_LANGUAGE)
        if TYPESCRIPT_LANGUAGE:
            self.parsers["typescript"].set_language(TYPESCRIPT_LANGUAGE)
        
        # Global symbol table for cross-file resolution
        self.symbol_table: Dict[str, List[SymbolInfo]] = {}
    
    def get_parser(self, language: str) -> Optional[Parser]:
        """Get tree-sitter parser for the specified language."""
        return self.parsers.get(language)
    
    def parse_file(self, request: ASTParseRequest) -> ASTParseResponse:
        """Parse a file and extract symbols, calls, and snippets."""
        import time
        start_time = time.time()
        
        try:
            # Read file content if not provided
            content = request.content
            if not content:
                with open(request.file_path, 'r', encoding='utf-8') as f:
                    content = f.read()
            
            # Get parser for language
            parser = self.get_parser(request.language)
            if not parser:
                return ASTParseResponse(
                    symbols=[], function_calls=[], imports=[], snippets=[],
                    parse_time=0, success=False, error=f"Unsupported language: {request.language}"
                )
            
            # Parse the code
            tree = parser.parse(bytes(content, "utf8"))
            root_node = tree.root_node()
            
            # Extract information
            symbols = []
            function_calls = []
            imports = []
            snippets = []
            
            if request.extract_symbols:
                symbols = self.extract_symbols(root_node, content, request.file_path, request.language)
            
            if request.extract_calls:
                function_calls = self.extract_function_calls(root_node, content, request.file_path)
            
            if request.extract_snippets:
                snippets = self.extract_code_snippets(root_node, content, request.file_path)
            
            # Update global symbol table
            for symbol in symbols:
                if symbol.name not in self.symbol_table:
                    self.symbol_table[symbol.name] = []
                self.symbol_table[symbol.name].append(symbol)
            
            parse_time = time.time() - start_time
            
            return ASTParseResponse(
                symbols=symbols,
                function_calls=function_calls,
                imports=imports,
                snippets=snippets,
                parse_time=parse_time,
                success=True
            )
        
        except Exception as e:
            return ASTParseResponse(
                symbols=[], function_calls=[], imports=[], snippets=[],
                parse_time=time.time() - start_time, success=False, error=str(e)
            )
    
    def extract_symbols(self, root_node: Node, content: str, file_path: str, language: str) -> List[SymbolInfo]:
        """Extract all symbols (functions, classes, variables) from AST."""
        symbols = []
        
        def walk_node(node: Node, scope: str = "global"):
            if language == "python":
                symbols.extend(self.extract_python_symbols(node, content, file_path, scope))
            elif language == "typescript":
                symbols.extend(self.extract_typescript_symbols(node, content, file_path, scope))
            
            # Recursively walk children
            for child in node.children:
                # Update scope for nested definitions
                new_scope = scope
                if node.type in ["function_definition", "class_definition", "function_declaration", "class_declaration"]:
                    func_name = self.get_node_name(node)
                    if func_name:
                        new_scope = f"{scope}.{func_name}" if scope != "global" else func_name
                
                walk_node(child, new_scope)
        
        walk_node(root_node)
        return symbols
    
    def extract_python_symbols(self, node: Node, content: str, file_path: str, scope: str) -> List[SymbolInfo]:
        """Extract symbols from Python AST."""
        symbols = []
        
        if node.type == "function_definition":
            name = self.get_node_name(node)
            if name:
                symbols.append(SymbolInfo(
                    name=name,
                    type="function",
                    file_path=file_path,
                    line=node.start_point[0] + 1,
                    column=node.start_point[1],
                    definition=self.get_node_text(node, content),
                    scope=scope
                ))
        
        elif node.type == "class_definition":
            name = self.get_node_name(node)
            if name:
                symbols.append(SymbolInfo(
                    name=name,
                    type="class",
                    file_path=file_path,
                    line=node.start_point[0] + 1,
                    column=node.start_point[1],
                    definition=self.get_node_text(node, content),
                    scope=scope
                ))
        
        elif node.type == "assignment":
            # Extract variable assignments
            for child in node.children:
                if child.type == "identifier":
                    name = self.get_node_text(child, content)
                    symbols.append(SymbolInfo(
                        name=name,
                        type="variable",
                        file_path=file_path,
                        line=child.start_point[0] + 1,
                        column=child.start_point[1],
                        definition=self.get_node_text(node, content),
                        scope=scope
                    ))
        
        return symbols
    
    def extract_typescript_symbols(self, node: Node, content: str, file_path: str, scope: str) -> List[SymbolInfo]:
        """Extract symbols from TypeScript AST."""
        symbols = []
        
        if node.type == "function_declaration":
            name = self.get_node_name(node)
            if name:
                symbols.append(SymbolInfo(
                    name=name,
                    type="function",
                    file_path=file_path,
                    line=node.start_point[0] + 1,
                    column=node.start_point[1],
                    definition=self.get_node_text(node, content),
                    scope=scope
                ))
        
        elif node.type == "class_declaration":
            name = self.get_node_name(node)
            if name:
                symbols.append(SymbolInfo(
                    name=name,
                    type="class",
                    file_path=file_path,
                    line=node.start_point[0] + 1,
                    column=node.start_point[1],
                    definition=self.get_node_text(node, content),
                    scope=scope
                ))
        
        elif node.type == "variable_declaration":
            # Extract variable declarations
            for child in node.children:
                if child.type == "variable_declarator":
                    var_name = self.get_node_name(child)
                    if var_name:
                        symbols.append(SymbolInfo(
                            name=var_name,
                            type="variable",
                            file_path=file_path,
                            line=child.start_point[0] + 1,
                            column=child.start_point[1],
                            definition=self.get_node_text(child, content),
                            scope=scope
                        ))
        
        return symbols
    
    def extract_function_calls(self, root_node: Node, content: str, file_path: str) -> List[FunctionCall]:
        """Extract function calls from AST."""
        calls = []
        
        def walk_node(node: Node, current_function: str = None):
            # Check if this is a function definition
            if node.type in ["function_definition", "function_declaration"]:
                current_function = self.get_node_name(node)
            
            # Look for function calls
            if node.type == "call":
                func_name = self.extract_call_name(node)
                if func_name:
                    args = self.extract_call_arguments(node, content)
                    calls.append(FunctionCall(
                        caller_function=current_function or "global",
                        callee_function=func_name,
                        file_path=file_path,
                        line=node.start_point[0] + 1,
                        arguments=args
                    ))
            
            # Recursively walk children
            for child in node.children:
                walk_node(child, current_function)
        
        walk_node(root_node)
        return calls
    
    def extract_call_name(self, call_node: Node) -> Optional[str]:
        """Extract the function name from a call node."""
        for child in call_node.children:
            if child.type == "identifier":
                return self.get_node_text(child)
            elif child.type == "attribute":
                # Handle method calls like obj.method()
                for subchild in child.children:
                    if subchild.type == "identifier":
                        return self.get_node_text(subchild)
        return None
    
    def extract_call_arguments(self, call_node: Node, content: str) -> List[str]:
        """Extract arguments from a function call."""
        args = []
        for child in call_node.children:
            if child.type == "argument_list":
                for arg_child in child.children:
                    if arg_child.type == "identifier":
                        args.append(self.get_node_text(arg_child))
        return args
    
    def extract_code_snippets(self, root_node: Node, content: str, file_path: str) -> List[CodeSnippet]:
        """Extract relevant code snippets for LLM analysis."""
        snippets = []
        
        def walk_node(node: Node):
            # Extract function definitions
            if node.type in ["function_definition", "function_declaration"]:
                snippet = CodeSnippet(
                    content=self.get_node_text(node, content),
                    start_line=node.start_point[0] + 1,
                    end_line=node.end_point[0] + 1,
                    context_type="function"
                )
                snippets.append(snippet)
            
            # Extract class definitions
            elif node.type in ["class_definition", "class_declaration"]:
                snippet = CodeSnippet(
                    content=self.get_node_text(node, content),
                    start_line=node.start_point[0] + 1,
                    end_line=node.end_point[0] + 1,
                    context_type="class"
                )
                snippets.append(snippet)
            
            # Recursively walk children
            for child in node.children:
                walk_node(child)
        
        walk_node(root_node)
        return snippets
    
    def get_node_name(self, node: Node) -> Optional[str]:
        """Extract the name from a definition node."""
        for child in node.children:
            if child.type == "identifier":
                return self.get_node_text(child)
        return None
    
    def get_node_text(self, node: Node, content: str) -> str:
        """Get the text content of a node."""
        start_byte = node.start_byte
        end_byte = node.end_byte
        return content[start_byte:end_byte].strip()
    
    def resolve_symbol(self, request: SymbolResolutionRequest) -> SymbolResolutionResponse:
        """Resolve a symbol to its definition across files."""
        try:
            symbol_name = request.symbol_name
            
            # Look for exact matches in symbol table
            exact_matches = self.symbol_table.get(symbol_name, [])
            
            # Filter by search paths if provided
            if request.search_paths:
                exact_matches = [
                    match for match in exact_matches
                    if any(path in match.file_path for path in request.search_paths)
                ]
            
            # Calculate confidence based on matches
            if len(exact_matches) == 1:
                return SymbolResolutionResponse(
                    resolved_symbol=exact_matches[0],
                    possible_matches=[],
                    resolution_confidence=1.0,
                    success=True
                )
            elif len(exact_matches) > 1:
                # Multiple matches - try to find the best one
                best_match = self.find_best_match(exact_matches, request.file_path, request.line)
                confidence = 0.7 if best_match else 0.5
                
                return SymbolResolutionResponse(
                    resolved_symbol=best_match,
                    possible_matches=exact_matches,
                    resolution_confidence=confidence,
                    success=True
                )
            else:
                # No exact matches - try fuzzy matching
                fuzzy_matches = self.fuzzy_match_symbol(symbol_name)
                
                return SymbolResolutionResponse(
                    resolved_symbol=None,
                    possible_matches=fuzzy_matches[:5],  # Top 5 matches
                    resolution_confidence=0.3,
                    success=True
                )
        
        except Exception as e:
            return SymbolResolutionResponse(
                resolved_symbol=None,
                possible_matches=[],
                resolution_confidence=0.0,
                success=False
            )
    
    def find_best_match(self, matches: List[SymbolInfo], file_path: str, line: int) -> Optional[SymbolInfo]:
        """Find the best match among multiple symbol definitions."""
        # Prefer symbols in the same file
        same_file_matches = [m for m in matches if m.file_path == file_path]
        if same_file_matches:
            return same_file_matches[0]
        
        # Prefer symbols defined before the usage line
        valid_matches = [m for m in matches if m.line <= line]
        if valid_matches:
            return valid_matches[0]
        
        # Default to first match
        return matches[0] if matches else None
    
    def fuzzy_match_symbol(self, symbol_name: str) -> List[SymbolInfo]:
        """Find symbols with similar names."""
        matches = []
        symbol_lower = symbol_name.lower()
        
        for name, symbols in self.symbol_table.items():
            if symbol_lower in name.lower() or name.lower() in symbol_lower:
                matches.extend(symbols)
        
        return matches

# Initialize parser
ast_parser = ASTParser()

@app.post("/parse", response_model=ASTParseResponse)
async def parse_file(request: ASTParseRequest):
    """Parse a file and extract AST information."""
    return ast_parser.parse_file(request)

@app.post("/resolve", response_model=SymbolResolutionResponse)
async def resolve_symbol(request: SymbolResolutionRequest):
    """Resolve a symbol to its definition."""
    return ast_parser.resolve_symbol(request)

@app.get("/symbols")
async def get_all_symbols():
    """Get all symbols in the global symbol table."""
    return {
        "total_symbols": sum(len(symbols) for symbols in ast_parser.symbol_table.values()),
        "unique_names": len(ast_parser.symbol_table),
        "symbols": {
            name: [symbol.dict() for symbol in symbols[:5]]  # Limit to 5 per name
            for name, symbols in ast_parser.symbol_table.items()
        }
    }

@app.post("/index-repository")
async def index_repository(file_paths: List[str]):
    """Index an entire repository for symbol resolution."""
    indexed_files = 0
    errors = []
    
    for file_path in file_paths:
        try:
            # Determine language from file extension
            if file_path.endswith('.py'):
                language = 'python'
            elif file_path.endswith(('.ts', '.tsx')):
                language = 'typescript'
            else:
                continue
            
            request = ASTParseRequest(
                file_path=file_path,
                language=language,
                extract_symbols=True,
                extract_calls=False,
                extract_snippets=False
            )
            
            result = ast_parser.parse_file(request)
            if result.success:
                indexed_files += 1
            else:
                errors.append(f"{file_path}: {result.error}")
        
        except Exception as e:
            errors.append(f"{file_path}: {str(e)}")
    
    return {
        "indexed_files": indexed_files,
        "total_errors": len(errors),
        "errors": errors[:10],  # Limit error output
        "total_symbols": sum(len(symbols) for symbols in ast_parser.symbol_table.values())
    }

@app.get("/health")
async def health_check():
    """Health check endpoint."""
    return {
        "status": "healthy",
        "service": "real-ast-parser",
        "languages_supported": list(ast_parser.parsers.keys()),
        "symbols_indexed": sum(len(symbols) for symbols in ast_parser.symbol_table.values())
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8009)
