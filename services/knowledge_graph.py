#!/usr/bin/env python3
"""
Knowledge Graph service for code relationship analysis.
Uses Postgres + pgvector for storing and querying code relationships.
"""

import os
import json
from typing import Dict, List, Any, Optional, Tuple
from datetime import datetime

import psycopg2
from psycopg2.extras import RealDictCursor
import numpy as np
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(title="Knowledge Graph Service", version="1.0.0")

# Database connection
DATABASE_URL = os.getenv("DATABASE_URL", "postgresql://postgres:password@localhost:5432/aisec")

class CodeNode(BaseModel):
    id: str
    type: str  # function, class, route, variable, sink
    name: str
    file_path: str
    line: int
    language: str
    metadata: Dict[str, Any] = {}
    embedding: Optional[List[float]] = None

class CodeEdge(BaseModel):
    source_id: str
    target_id: str
    relationship: str  # CALLS, DEFINES, DATA_FLOWS_TO, IMPORTS
    metadata: Dict[str, Any] = {}

class ReachabilityQuery(BaseModel):
    source_function_id: str
    target_function_id: str
    max_depth: int = 10

class ReachabilityResult(BaseModel):
    reachable: bool
    path: List[str] = []
    distance: Optional[int] = None
    confidence: float = 0.0

class GraphQuery(BaseModel):
    node_types: List[str] = []
    file_path: Optional[str] = None
    language: Optional[str] = None

class KnowledgeGraphService:
    def __init__(self, db_url: str):
        self.db_url = db_url
        self.init_database()
    
    def init_database(self):
        """Initialize database schema."""
        with psycopg2.connect(self.db_url) as conn:
            with conn.cursor() as cur:
                # Enable pgvector extension
                cur.execute("CREATE EXTENSION IF NOT EXISTS vector;")
                
                # Create nodes table
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS code_nodes (
                        id VARCHAR(255) PRIMARY KEY,
                        type VARCHAR(50) NOT NULL,
                        name VARCHAR(255) NOT NULL,
                        file_path TEXT NOT NULL,
                        line INTEGER NOT NULL,
                        language VARCHAR(50) NOT NULL,
                        metadata JSONB DEFAULT '{}',
                        embedding vector(1536),
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    );
                """)
                
                # Create edges table
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS code_edges (
                        id SERIAL PRIMARY KEY,
                        source_id VARCHAR(255) NOT NULL REFERENCES code_nodes(id),
                        target_id VARCHAR(255) NOT NULL REFERENCES code_nodes(id),
                        relationship VARCHAR(50) NOT NULL,
                        metadata JSONB DEFAULT '{}',
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        UNIQUE(source_id, target_id, relationship)
                    );
                """)
                
                # Create indexes for performance
                cur.execute("CREATE INDEX IF NOT EXISTS idx_nodes_type ON code_nodes(type);")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_nodes_file_path ON code_nodes(file_path);")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_nodes_language ON code_nodes(language);")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_edges_source ON code_edges(source_id);")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_edges_target ON code_edges(target_id);")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_edges_relationship ON code_edges(relationship);")
                
                # Create vector index for similarity search
                cur.execute("""
                    CREATE INDEX IF NOT EXISTS idx_nodes_embedding 
                    ON code_nodes USING ivfflat (embedding vector_cosine_ops);
                """)
                
                conn.commit()
    
    def add_node(self, node: CodeNode) -> bool:
        """Add a code node to the graph."""
        try:
            with psycopg2.connect(self.db_url) as conn:
                with conn.cursor() as cur:
                    cur.execute("""
                        INSERT INTO code_nodes (id, type, name, file_path, line, language, metadata, embedding)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                        ON CONFLICT (id) DO UPDATE SET
                            type = EXCLUDED.type,
                            name = EXCLUDED.name,
                            file_path = EXCLUDED.file_path,
                            line = EXCLUDED.line,
                            language = EXCLUDED.language,
                            metadata = EXCLUDED.metadata,
                            embedding = EXCLUDED.embedding,
                            updated_at = CURRENT_TIMESTAMP
                    """, (
                        node.id, node.type, node.name, node.file_path, 
                        node.line, node.language, json.dumps(node.metadata), 
                        node.embedding
                    ))
                    conn.commit()
                    return True
        except Exception as e:
            print(f"Error adding node: {e}")
            return False
    
    def add_edge(self, edge: CodeEdge) -> bool:
        """Add a relationship edge to the graph."""
        try:
            with psycopg2.connect(self.db_url) as conn:
                with conn.cursor() as cur:
                    cur.execute("""
                        INSERT INTO code_edges (source_id, target_id, relationship, metadata)
                        VALUES (%s, %s, %s, %s)
                        ON CONFLICT (source_id, target_id, relationship) DO UPDATE SET
                            metadata = EXCLUDED.metadata
                    """, (
                        edge.source_id, edge.target_id, edge.relationship, 
                        json.dumps(edge.metadata)
                    ))
                    conn.commit()
                    return True
        except Exception as e:
            print(f"Error adding edge: {e}")
            return False
    
    def find_nodes(self, query: GraphQuery) -> List[CodeNode]:
        """Find nodes matching the query criteria."""
        try:
            with psycopg2.connect(self.db_url) as conn:
                with conn.cursor(cursor_factory=RealDictCursor) as cur:
                    sql = "SELECT * FROM code_nodes WHERE 1=1"
                    params = []
                    
                    if query.node_types:
                        placeholders = ','.join(['%s'] * len(query.node_types))
                        sql += f" AND type IN ({placeholders})"
                        params.extend(query.node_types)
                    
                    if query.file_path:
                        sql += " AND file_path = %s"
                        params.append(query.file_path)
                    
                    if query.language:
                        sql += " AND language = %s"
                        params.append(query.language)
                    
                    cur.execute(sql, params)
                    results = cur.fetchall()
                    
                    nodes = []
                    for row in results:
                        nodes.append(CodeNode(
                            id=row['id'],
                            type=row['type'],
                            name=row['name'],
                            file_path=row['file_path'],
                            line=row['line'],
                            language=row['language'],
                            metadata=row['metadata'],
                            embedding=list(row['embedding']) if row['embedding'] else None
                        ))
                    
                    return nodes
        except Exception as e:
            print(f"Error finding nodes: {e}")
            return []
    
    def check_reachability(self, query: ReachabilityQuery) -> ReachabilityResult:
        """Check if target function is reachable from source function."""
        try:
            with psycopg2.connect(self.db_url) as conn:
                with conn.cursor() as cur:
                    # Use recursive CTE to find paths
                    cur.execute("""
                        WITH RECURSIVE paths AS (
                            SELECT source_id, target_id, relationship, 
                                   ARRAY[source_id, target_id] as path,
                                   1 as distance
                            FROM code_edges 
                            WHERE source_id = %s
                            
                            UNION ALL
                            
                            SELECT e.source_id, e.target_id, e.relationship,
                                   p.path || e.target_id,
                                   p.distance + 1
                            FROM code_edges e
                            JOIN paths p ON e.source_id = p.target_id
                            WHERE p.distance < %s AND e.target_id != ALL(p.path)
                        )
                        SELECT path, distance
                        FROM paths
                        WHERE target_id = %s
                        ORDER BY distance
                        LIMIT 1
                    """, (query.source_function_id, query.max_depth, query.target_function_id))
                    
                    result = cur.fetchone()
                    
                    if result:
                        path, distance = result
                        return ReachabilityResult(
                            reachable=True,
                            path=path,
                            distance=distance,
                            confidence=1.0 - (distance * 0.1)  # Decrease confidence with distance
                        )
                    else:
                        return ReachabilityResult(
                            reachable=False,
                            path=[],
                            distance=None,
                            confidence=0.0
                        )
        except Exception as e:
            print(f"Error checking reachability: {e}")
            return ReachabilityResult(reachable=False, confidence=0.0)
    
    def find_api_routes_for_function(self, function_id: str) -> List[CodeNode]:
        """Find all API routes that can reach the given function."""
        try:
            with psycopg2.connect(self.db_url) as conn:
                with conn.cursor(cursor_factory=RealDictCursor) as cur:
                    cur.execute("""
                        WITH RECURSIVE reachable_routes AS (
                            SELECT source_id, target_id, relationship,
                                   ARRAY[source_id, target_id] as path,
                                   1 as distance
                            FROM code_edges 
                            WHERE target_id = %s AND relationship = 'CALLS'
                            
                            UNION ALL
                            
                            SELECT e.source_id, e.target_id, e.relationship,
                                   p.path || e.target_id,
                                   p.distance + 1
                            FROM code_edges e
                            JOIN reachable_routes p ON e.target_id = p.source_id
                            WHERE p.distance < 10
                        )
                        SELECT DISTINCT n.*
                        FROM reachable_routes r
                        JOIN code_nodes n ON r.source_id = n.id
                        WHERE n.type = 'route'
                    """, (function_id,))
                    
                    results = cur.fetchall()
                    
                    routes = []
                    for row in results:
                        routes.append(CodeNode(
                            id=row['id'],
                            type=row['type'],
                            name=row['name'],
                            file_path=row['file_path'],
                            line=row['line'],
                            language=row['language'],
                            metadata=row['metadata']
                        ))
                    
                    return routes
        except Exception as e:
            print(f"Error finding API routes: {e}")
            return []
    
    def get_function_context(self, function_id: str) -> Dict[str, Any]:
        """Get comprehensive context for a function."""
        try:
            with psycopg2.connect(self.db_url) as conn:
                with conn.cursor(cursor_factory=RealDictCursor) as cur:
                    # Get function details
                    cur.execute("""
                        SELECT * FROM code_nodes WHERE id = %s
                    """, (function_id,))
                    function = cur.fetchone()
                    
                    if not function:
                        return {}
                    
                    # Get functions this function calls
                    cur.execute("""
                        SELECT n.* FROM code_edges e
                        JOIN code_nodes n ON e.target_id = n.id
                        WHERE e.source_id = %s AND e.relationship = 'CALLS'
                    """, (function_id,))
                    calls_to = cur.fetchall()
                    
                    # Get functions that call this function
                    cur.execute("""
                        SELECT n.* FROM code_edges e
                        JOIN code_nodes n ON e.source_id = n.id
                        WHERE e.target_id = %s AND e.relationship = 'CALLS'
                    """, (function_id,))
                    called_by = cur.fetchall()
                    
                    # Get imports
                    cur.execute("""
                        SELECT n.* FROM code_edges e
                        JOIN code_nodes n ON e.target_id = n.id
                        WHERE e.source_id = %s AND e.relationship = 'IMPORTS'
                    """, (function_id,))
                    imports = cur.fetchall()
                    
                    return {
                        "function": dict(function),
                        "calls_to": [dict(row) for row in calls_to],
                        "called_by": [dict(row) for row in called_by],
                        "imports": [dict(row) for row in imports]
                    }
        except Exception as e:
            print(f"Error getting function context: {e}")
            return {}

# Initialize service
kg_service = KnowledgeGraphService(DATABASE_URL)

@app.post("/nodes", response_model=Dict[str, Any])
async def add_node(node: CodeNode):
    """Add a code node to the knowledge graph."""
    success = kg_service.add_node(node)
    return {"success": success, "node_id": node.id}

@app.post("/edges", response_model=Dict[str, Any])
async def add_edge(edge: CodeEdge):
    """Add a relationship edge to the knowledge graph."""
    success = kg_service.add_edge(edge)
    return {"success": success}

@app.post("/nodes/query", response_model=List[CodeNode])
async def query_nodes(query: GraphQuery):
    """Query nodes in the knowledge graph."""
    return kg_service.find_nodes(query)

@app.post("/reachability", response_model=ReachabilityResult)
async def check_reachability(query: ReachabilityQuery):
    """Check if target function is reachable from source function."""
    return kg_service.check_reachability(query)

@app.get("/functions/{function_id}/routes", response_model=List[CodeNode])
async def get_function_routes(function_id: str):
    """Get all API routes that can reach the given function."""
    return kg_service.find_api_routes_for_function(function_id)

@app.get("/functions/{function_id}/context")
async def get_function_context(function_id: str):
    """Get comprehensive context for a function."""
    return kg_service.get_function_context(function_id)

@app.post("/index/repository")
async def index_repository(file_paths: List[str]):
    """Index an entire repository into the knowledge graph."""
    # This would integrate with the tree-sitter service
    # For now, return a placeholder
    return {"status": "not_implemented", "file_count": len(file_paths)}

@app.get("/health")
async def health_check():
    """Health check endpoint."""
    try:
        # Test database connection
        with psycopg2.connect(DATABASE_URL) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1")
        
        return {
            "status": "healthy",
            "service": "knowledge-graph",
            "database": "connected"
        }
    except Exception as e:
        return {
            "status": "unhealthy",
            "service": "knowledge-graph",
            "error": str(e)
        }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8003)
