-- Initialize AISec database with pgvector extension
-- This script runs when the PostgreSQL container starts

-- Enable pgvector extension
CREATE EXTENSION IF NOT EXISTS vector;

-- Create additional indexes for performance
CREATE INDEX IF NOT EXISTS idx_code_nodes_type_file_path 
ON code_nodes(type, file_path);

CREATE INDEX IF NOT EXISTS idx_code_edges_source_relationship 
ON code_edges(source_id, relationship);

-- Create function for updating timestamps
CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = CURRENT_TIMESTAMP;
    RETURN NEW;
END;
$$ language 'plpgsql';

-- Create trigger for auto-updating updated_at
CREATE TRIGGER update_code_nodes_updated_at 
    BEFORE UPDATE ON code_nodes 
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

-- Create view for common queries
CREATE OR REPLACE VIEW function_dependencies AS
SELECT 
    n1.id as function_id,
    n1.name as function_name,
    n1.file_path as function_file,
    n2.id as dependency_id,
    n2.name as dependency_name,
    n2.file_path as dependency_file,
    e.relationship
FROM code_nodes n1
JOIN code_edges e ON n1.id = e.source_id
JOIN code_nodes n2 ON e.target_id = n2.id
WHERE n1.type = 'function' AND e.relationship = 'CALLS';

-- Create view for API-exposed functions
CREATE OR REPLACE VIEW api_exposed_functions AS
WITH RECURSIVE exposed_functions AS (
    -- Start with API routes
    SELECT n.id, n.name, n.file_path, 1 as depth
    FROM code_nodes n
    WHERE n.type = 'route'
    
    UNION ALL
    
    -- Find functions called by routes (recursively)
    SELECT 
        n.id, n.name, n.file_path, ef.depth + 1
    FROM code_edges e
    JOIN exposed_functions ef ON e.source_id = ef.id
    JOIN code_nodes n ON e.target_id = n.id
    WHERE e.relationship = 'CALLS' AND ef.depth < 10
)
SELECT DISTINCT id, name, file_path
FROM exposed_functions
WHERE depth > 1;

-- Grant permissions
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO postgres;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO postgres;
