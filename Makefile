.PHONY: build install test clean dev services

# Build the CLI
build:
	go build -o bin/aisec ./cmd/aisec

# Install the CLI locally
install:
	go install ./cmd/aisec

# Run tests
test:
	go test ./...
	python -m pytest tests/

# Clean build artifacts
clean:
	rm -rf bin/
	find . -name "*.pyc" -delete
	find . -name "__pycache__" -type d -exec rm -rf {} +

# Development setup
dev:
	go mod tidy
	pip install -r requirements.txt
	pre-commit install

# Start all services
services:
	@echo "Starting all microservices..."
	@echo "1. Starting Semgrep Service (port 8002)..."
	cd services && python semgrep_service.py &
	@echo "2. Starting Knowledge Graph Service (port 8003)..."
	cd services && python knowledge_graph.py &
	@echo "3. Starting Real LLM Analysis Service (port 8005)..."
	cd services && python real_llm_analysis.py &
	@echo "4. Starting Hybrid Analysis Service (port 8004)..."
	cd services && python hybrid_analysis.py &
	@echo "5. Starting Risk Scoring Service (port 8007)..."
	cd services && python risk_scoring.py &
	@echo "6. Starting Policy Engine Service (port 8008)..."
	cd services && python policy_engine.py &
	@echo "7. Starting AST Parser Service (port 8009)..."
	cd services && python real_ast_parser.py &
	@echo "8. Starting Slack Integration Service (port 8010)..."
	cd services && python slack_integration.py &
	@echo "9. Starting Fix Engine Service (port 8011)..."
	cd services && python fix_engine.py &
	@echo "10. Starting Feedback Service (port 8012)..."
	cd services && python feedback_service.py &
	@echo "11. Starting Model Distillation Service (port 8013)..."
	cd services && python model_distillation.py &
	@echo "12. Starting Agent Guardrails Service (port 8014)..."
	cd services && python agent_guardrails.py &
	@echo "13. Starting Infrastructure Drift Service (port 8015)..."
	cd services && python infrastructure_drift.py &
	@echo "14. Starting Adversarial Agent Service (port 8016)..."
	cd services && python adversarial_agent.py &
	@echo "15. Starting AI-Enhanced SCA Service (port 8018)..."
	cd services && python supply_chain_scanner.py &
	@echo "16. Starting CISO Command Center (port 8019)..."
	cd services && python governance_dashboard.py &
	@echo "17. Starting GitHub Integration Service (port 8006)..."
	cd services && python github_integration.py &
	@echo "All services started. Check logs for status."

# Start individual services
run-semgrep:
	cd services && python semgrep_service.py

run-kg:
	cd services && python knowledge_graph.py

run-llm:
	cd services && python real_llm_analysis.py

run-hybrid:
	cd services && python hybrid_analysis.py

run-risk:
	cd services && python risk_scoring.py

run-policy:
	cd services && python policy_engine.py

run-ast:
	cd services && python real_ast_parser.py

run-slack:
	cd services && python slack_integration.py

run-fix:
	cd services && python fix_engine.py

run-feedback:
	cd services && python feedback_service.py

run-distillation:
	cd services && python model_distillation.py

run-agent:
	cd services && python agent_guardrails.py

run-drift:
	cd services && python infrastructure_drift.py

run-adversarial:
	cd services && python adversarial_agent.py

run-sca:
	cd services && python supply_chain_scanner.py

run-governance:
	cd services && python governance_dashboard.py

run-github:
	cd services && python github_integration.py

# Run tree-sitter parser service
run-parser:
	cd services && python tree_sitter_service.py

# Format code
fmt:
	go fmt ./...
	black .
	isort .

# Lint
lint:
	golangci-lint run
	flake8 .
	mypy .

# Test advanced risk scoring
test-risk:
	@echo "Testing advanced risk scoring with sensitive data..."
	curl -X POST "http://localhost:8007/score" \
		-H "Content-Type: application/json" \
		-d '{
			"finding": {
				"title": "Payment data exposure",
				"description": "Accessing sensitive payment records without authorization",
				"severity": "high",
				"sources": ["llm", "semgrep"]
			},
			"file_path": "examples/sensitive_payment_data.py",
			"function_name": "get_all_payments",
			"repository_context": {
				"name": "production-payment-service",
				"environment": "production"
			}
		}'

# Test policy engine
test-policy:
	@echo "Testing policy engine with sensitive data rules..."
	curl -X POST "http://localhost:8008/evaluate" \
		-H "Content-Type: application/json" \
		-d '{
			"finding": {
				"title": "Payment data exposure",
				"description": "Accessing sensitive payment records without authorization",
				"severity": "high",
				"sources": ["llm"]
			},
			"risk_score": {
				"risk_score": {
					"overall_score": 92.5,
					"risk_level": "critical",
					"factors": {
						"confidence": 0.9,
						"reachability": 0.8,
						"sensitivity": 1.0
					}
				}
			},
			"file_path": "examples/sensitive_payment_data.py",
			"repository_context": {
				"name": "production-payment-service"
			}
		}'

# Test AST parser with symbol resolution
test-ast:
	@echo "Testing real AST parser with symbol resolution..."
	curl -X POST "http://localhost:8009/parse" \
		-H "Content-Type: application/json" \
		-d '{
			"file_path": "examples/sensitive_payment_data.py",
			"language": "python",
			"extract_symbols": true,
			"extract_calls": true,
			"extract_snippets": true
		}'

# Test fix engine
test-fix:
	@echo "Testing AI-powered fix generation..."
	curl -X POST "http://localhost:8011/generate-fix" \
		-H "Content-Type: application/json" \
		-d '{
			"finding": {
				"title": "SQL Injection Vulnerability",
				"description": "User input directly concatenated into SQL query",
				"severity": "critical",
				"line": 5
			},
			"file_path": "examples/vulnerable_code.py",
			"original_code": "def search_users(query):\n    sql = f\"SELECT * FROM users WHERE name LIKE \"%{query}%\"\"\n    return db.execute(sql)",
			"language": "python",
			"strategy": "patch"
		}'

# Test feedback service
test-feedback:
	@echo "Testing feedback service..."
	curl -X POST "http://localhost:8012/feedback" \
		-H "Content-Type: application/json" \
		-d '{
			"fix_id": "fix-001",
			"action": "applied",
			"reason": "Clean fix, worked perfectly",
			"developer_id": "dev-123",
			"file_path": "examples/vulnerable_code.py",
			"timestamp": "2024-01-31T10:00:00Z"
		}'

# Test model distillation
test-distillation:
	@echo "Testing model distillation service..."
	curl -X POST "http://localhost:8013/collect-example" \
		-H "Content-Type: application/json" \
		-d '{
			"id": "example-001",
			"original_code": "def vulnerable_query(query): sql = f\"SELECT * FROM users WHERE name LIKE \"%{query}%\"\"",
			"vulnerability_type": "sql_injection",
			"finding_description": "SQL injection vulnerability",
			"fixed_code": "def secure_query(query): sql = \"SELECT * FROM users WHERE name LIKE ?\"; return db.execute(sql, (f\"%{query}%\",))",
			"strategy_used": "patch",
			"developer_feedback": "applied",
			"confidence_before": 0.6,
			"confidence_after": 0.9,
			"timestamp": "2024-01-31T10:00:00Z",
			"file_path": "example.py",
			"language": "python"
		}'

# Test agent guardrails
test-agent:
	@echo "Testing agent guardrails..."
	curl -X POST "http://localhost:8014/register-tool" \
		-H "Content-Type: application/json" \
		-d '{
			"name": "delete_user",
			"description": "Delete a user from the database",
			"code": "def delete_user(user_id): db.execute(f\"DELETE FROM users WHERE id = {user_id}\")",
			"language": "python"
		}'

# Test infrastructure drift
test-drift:
	@echo "Testing infrastructure drift detection..."
	curl -X POST "http://localhost:8015/scan-drift" \
		-H "Content-Type: application/json" \
		-d '{
			"repository_path": "./infrastructure",
			"cloud_credentials": {"aws_access_key": "test", "aws_secret_key": "test"},
			"scan_scope": ["security"],
			"auto_remediate": false
		}'

# Test adversarial agent
test-adversarial:
	@echo "Testing adversarial agent exploit verification..."
	curl -X POST "http://localhost:8016/generate-exploit-test" \
		-H "Content-Type: application/json" \
		-d '{
			"title": "SQL Injection Vulnerability",
			"description": "User input directly concatenated into SQL query",
			"severity": "critical",
			"language": "python",
			"function_name": "vulnerable_query"
		}' \
		-d '"def vulnerable_query(query): sql = f\"SELECT * FROM users WHERE name LIKE \"%{query}%\"; return db.execute(sql)"'

# Test AI-enhanced SCA
test-sca:
	@echo "Testing AI-enhanced SCA for hallucinated packages..."
	curl -X POST "http://localhost:8018/check-package" \
		-H "Content-Type: application/json" \
		-d '{
			"name": "reqeusts",
			"version": "1.0.0",
			"ecosystem": "pypi"
		}'

# Test governance dashboard
test-governance:
	@echo "Testing CISO command center governance dashboard..."
	curl -X GET "http://localhost:8019/dashboard" \
		-H "Content-Type: application/json"

# Month 2 demo setup
demo-month2:
	@echo "Setting up Month 2 demo environment..."
	@echo "1. Starting all services..."
	make services
	@echo "2. Waiting for services to start..."
	sleep 12
	@echo "3. Testing model distillation..."
	make test-distillation
	@echo "4. Testing agent guardrails..."
	make test-agent
	@echo "5. Testing infrastructure drift..."
	make test-drift
	@echo "Month 2 demo complete!"

# Month 3 demo setup
demo-month3:
	@echo "Setting up Month 3 demo environment..."
	@echo "1. Starting all services..."
	make services
	@echo "2. Waiting for services to start..."
	sleep 15
	@echo "3. Testing exploit verification..."
	make test-adversarial
	@echo "4. Testing AI-enhanced SCA..."
	make test-sca
	@echo "5. Testing governance dashboard..."
	make test-governance
	@echo "Month 3 demo complete!"

# Build VS Code extension
build-extension:
	@echo "Building VS Code extension..."
	cd vscode-extension && npm install && npm run compile

# Package VS Code extension
package-extension:
	@echo "Packaging VS Code extension..."
	cd vscode-extension && npm run package

# CLI explain command test
test-explain:
	@echo "Testing CLI explain command..."
	./bin/aisec explain idor-001 --teacher --verbose

# Setup database for knowledge graph
setup-db:
	@echo "Setting up PostgreSQL with pgvector..."
	@echo "Make sure PostgreSQL is running and pgvector extension is installed"
	@echo "Run: CREATE DATABASE aisec; in PostgreSQL"
	@echo "Then run: CREATE EXTENSION vector; in aisec database"

# Week 2 demo setup
demo-week2:
	@echo "Setting up Week 2 demo environment..."
	@echo "1. Starting services..."
	make services
	@echo "2. Waiting for services to start..."
	sleep 5
	@echo "3. Testing cross-file vulnerability detection..."
	make test-hybrid
	@echo "Demo complete!"
