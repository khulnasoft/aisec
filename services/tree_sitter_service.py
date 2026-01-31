#!/usr/bin/env python3
"""
Tree-sitter parser service for extracting AST context from code files.
Provides microservice endpoints for parsing Python and TypeScript files.
"""

import json
import os
from typing import Dict, List, Any, Optional
from pathlib import Path

import tree_sitter
from tree_sitter import Language, Parser
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(title="Tree-sitter Parser Service", version="1.0.0")

# Initialize parsers
PYTHON_LANGUAGE = Language(tree_sitter.Language.build_library(
    'build/my-languages.so',
    ['vendor/tree-sitter-python']
), 'python')

# For now, we'll use a simpler approach
try:
    PY_LANGUAGE = Language('build/languages.so', 'python')
except:
    # Fallback for development
    PY_LANGUAGE = None

class ParseRequest(BaseModel):
    file_path: str
    language: str
    content: Optional[str] = None

class FunctionInfo(BaseModel):
    name: str
    line: int
    parameters: List[str]
    body: str
    decorators: List[str]

class ImportInfo(BaseModel):
    module: str
    alias: Optional[str] = None
    line: int

class APIRouteInfo(BaseModel):
    method: str
    path: str
    function: str
    line: int

class ParseResponse(BaseModel):
    functions: List[FunctionInfo]
    imports: List[ImportInfo]
    routes: List[APIRouteInfo]
    success: bool
    error: Optional[str] = None

def get_parser(language: str) -> Optional[Parser]:
    """Get tree-sitter parser for the specified language."""
    if language == "python":
        parser = Parser()
        if PY_LANGUAGE:
            parser.set_language(PY_LANGUAGE)
            return parser
    return None

def parse_python_file(content: str) -> Dict[str, Any]:
    """Parse Python file and extract relevant context."""
    parser = get_parser("python")
    if not parser:
        return {"error": "Python parser not available"}
    
    tree = parser.parse(bytes(content, "utf8"))
    root_node = tree.root_node
    
    context = {
        "functions": [],
        "imports": [],
        "routes": []
    }
    
    def walk_node(node, depth=0):
        if node.type == "function_definition":
            func = extract_function_info(node)
            if func:
                context["functions"].append(func)
        elif node.type in ["import_statement", "import_from_statement"]:
            imp = extract_import_info(node)
            if imp:
                context["imports"].append(imp)
        elif node.type == "decorated_definition":
            route = extract_api_route(node)
            if route:
                context["routes"].append(route)
        
        for child in node.children:
            walk_node(child, depth + 1)
    
    walk_node(root_node)
    return context

def extract_function_info(node) -> Optional[Dict[str, Any]]:
    """Extract function information from a function_definition node."""
    try:
        func_info = {
            "name": "",
            "line": node.start_point[0] + 1,
            "parameters": [],
            "body": "",
            "decorators": []
        }
        
        # Extract function name
        for child in node.children:
            if child.type == "identifier":
                func_info["name"] = child.text.decode('utf8')
                break
        
        # Extract parameters
        for child in node.children:
            if child.type == "parameters":
                for param_child in child.children:
                    if param_child.type == "identifier":
                        func_info["parameters"].append(param_child.text.decode('utf8'))
                break
        
        # Extract body
        for child in node.children:
            if child.type == "block":
                func_info["body"] = child.text.decode('utf8')
                break
        
        return func_info
    except:
        return None

def extract_import_info(node) -> Optional[Dict[str, Any]]:
    """Extract import information from import nodes."""
    try:
        import_info = {
            "module": "",
            "alias": None,
            "line": node.start_point[0] + 1
        }
        
        if node.type == "import_statement":
            for child in node.children:
                if child.type == "dotted_name":
                    import_info["module"] = child.text.decode('utf8')
                elif child.type == "as_name":
                    for as_child in child.children:
                        if as_child.type == "identifier":
                            import_info["alias"] = as_child.text.decode('utf8')
                            break
        
        elif node.type == "import_from_statement":
            for child in node.children:
                if child.type == "dotted_name":
                    import_info["module"] = child.text.decode('utf8')
                    break
        
        return import_info
    except:
        return None

def extract_api_route(node) -> Optional[Dict[str, Any]]:
    """Extract API route information from decorated definitions."""
    try:
        route_info = {
            "method": "",
            "path": "",
            "function": "",
            "line": node.start_point[0] + 1
        }
        
        # Look for decorator and function
        for child in node.children:
            if child.type == "decorator":
                decorator_text = child.text.decode('utf8')
                
                # Extract HTTP method
                if ".get(" in decorator_text:
                    route_info["method"] = "GET"
                elif ".post(" in decorator_text:
                    route_info["method"] = "POST"
                elif ".put(" in decorator_text:
                    route_info["method"] = "PUT"
                elif ".delete(" in decorator_text:
                    route_info["method"] = "DELETE"
                elif ".patch(" in decorator_text:
                    route_info["method"] = "PATCH"
                
                # Extract path (simplified)
                if "(" in decorator_text and ")" in decorator_text:
                    start = decorator_text.find("(") + 1
                    end = decorator_text.find(")", start)
                    if start > 0 and end > start:
                        path_str = decorator_text[start:end]
                        route_info["path"] = path_str.strip('"\'')
            
            elif child.type == "function_definition":
                for fn_child in child.children:
                    if fn_child.type == "identifier":
                        route_info["function"] = fn_child.text.decode('utf8')
                        break
        
        if route_info["method"] and route_info["function"]:
            return route_info
        
        return None
    except:
        return None

@app.post("/parse", response_model=ParseResponse)
async def parse_code(request: ParseRequest):
    """Parse code and extract AST context."""
    try:
        # Get file content
        if request.content:
            content = request.content
        else:
            with open(request.file_path, 'r') as f:
                content = f.read()
        
        # Parse based on language
        if request.language == "python":
            context = parse_python_file(content)
            return ParseResponse(
                functions=[FunctionInfo(**func) for func in context.get("functions", [])],
                imports=[ImportInfo(**imp) for imp in context.get("imports", [])],
                routes=[APIRouteInfo(**route) for route in context.get("routes", [])],
                success=True
            )
        else:
            return ParseResponse(
                functions=[],
                imports=[],
                routes=[],
                success=False,
                error=f"Unsupported language: {request.language}"
            )
    
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Parse error: {str(e)}")

@app.get("/health")
async def health_check():
    """Health check endpoint."""
    return {"status": "healthy", "service": "tree-sitter-parser"}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8001)
