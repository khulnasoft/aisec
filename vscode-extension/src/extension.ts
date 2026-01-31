import * as vscode from 'vscode';
import axios from 'axios';

interface SecurityFinding {
    id: string;
    title: string;
    description: string;
    severity: string;
    confidence: number;
    line: number;
    column: number;
    recommendation: string;
    sources: string[];
    risk_score?: number;
    policy_action?: string;
    exploit_command?: string;
}

interface FixResponse {
    success: boolean;
    diff?: string;
    fixed_code?: string;
    explanation: string;
    strategy_used: string;
    syntax_valid: boolean;
    confidence: number;
    alternative_strategies: any[];
    metadata: any;
    error?: string;
}

export function activate(context: vscode.ExtensionContext) {
    console.log('AISec Security extension is now active!');

    // Create output channel for logging
    const outputChannel = vscode.window.createOutputChannel('AISec Security');

    // Security findings storage
    let currentFindings: SecurityFinding[] = [];
    let diagnosticCollection = vscode.languages.createDiagnosticCollection('aisec');

    // Security panel provider
    class SecurityPanelProvider implements vscode.WebviewViewProvider {
        public static readonly viewType = 'aisecSecurityPanel';
        private _view?: vscode.WebviewView;

        constructor(private readonly _extensionUri: vscode.Uri) {}

        public resolveWebviewView(
            webviewView: vscode.WebviewView,
            context: vscode.WebviewViewResolveContext,
            _token: vscode.CancellationToken,
        ) {
            this._view = webviewView;

            webviewView.webview.options = {
                enableScripts: true,
                localResourceRoots: [this._extensionUri]
            };

            webviewView.webview.html = this._getHtmlForWebview(webviewView.webview);
        }

        private _getHtmlForWebview(webview: vscode.Webview) {
            return `<!DOCTYPE html>
            <html lang="en">
            <head>
                <meta charset="UTF-8">
                <meta name="viewport" content="width=device-width, initial-scale=1.0">
                <title>AISec Security Panel</title>
                <style>
                    body { font-family: var(--vscode-font-family); padding: 10px; color: var(--vscode-editor-foreground); }
                    .finding { border: 1px solid var(--vscode-panel-border); margin: 10px 0; padding: 10px; border-radius: 4px; }
                    .critical { border-left: 4px solid #ff4444; }
                    .high { border-left: 4px solid #ff8800; }
                    .medium { border-left: 4px solid #ffbb33; }
                    .low { border-left: 4px solid #00C851; }
                    .risk-score { font-weight: bold; color: var(--vscode-editorLineNumber-activeForeground); }
                    .exploit { background: var(--vscode-textBlockQuote-background); padding: 8px; margin: 8px 0; border-radius: 4px; font-family: monospace; }
                    button { background: var(--vscode-button-background); color: var(--vscode-button-foreground); border: none; padding: 8px 16px; margin: 4px; border-radius: 4px; cursor: pointer; }
                    button:hover { background: var(--vscode-button-hoverBackground); }
                    .teacher-mode { background: var(--vscode-editor-background); padding: 10px; margin: 10px 0; border-radius: 4px; }
                </style>
            </head>
            <body>
                <h2>🔒 AISec Security Analysis</h2>
                <div id="findings-container">
                    <p>Loading security findings...</p>
                </div>
                <script>
                    const vscode = acquireVsCodeApi();
                    
                    function updateFindings(findings) {
                        const container = document.getElementById('findings-container');
                        if (findings.length === 0) {
                            container.innerHTML = '<p>✅ No security issues found in this file.</p>';
                            return;
                        }
                        
                        container.innerHTML = findings.map(finding => \`
                            <div class="finding \${finding.severity}">
                                <h3>\${finding.title}</h3>
                                <p><strong>Severity:</strong> \${finding.severity.toUpperCase()}</p>
                                <p><strong>Line:</strong> \${finding.line}</p>
                                <p><strong>Confidence:</strong> \${(finding.confidence * 100).toFixed(1)}%</p>
                                \${finding.risk_score ? \`<p class="risk-score">Risk Score: \${finding.risk_score.toFixed(1)}/100</p>\` : ''}
                                <p>\${finding.description}</p>
                                \${finding.exploit_command ? \`<div class="exploit"><strong>Exploit:</strong> \${finding.exploit_command}</div>\` : ''}
                                <div class="teacher-mode">
                                    <h4>💡 Teacher Mode Explanation</h4>
                                    <p>\${finding.recommendation}</p>
                                </div>
                                <button onclick="applyFix('\${finding.id}')">🔧 Apply Fix</button>
                                <button onclick="explainFinding('\${finding.id}')">📚 Learn More</button>
                            </div>
                        \`).join('');
                    }
                    
                    function applyFix(findingId) {
                        vscode.postMessage({
                            command: 'applyFix',
                            findingId: findingId
                        });
                    }
                    
                    function explainFinding(findingId) {
                        vscode.postMessage({
                            command: 'explainFinding',
                            findingId: findingId
                        });
                    }
                    
                    window.addEventListener('message', event => {
                        const message = event.data;
                        if (message.command === 'updateFindings') {
                            updateFindings(message.findings);
                        }
                    });
                </script>
            </body>
            </html>`;
        }

        public updateFindings(findings: SecurityFinding[]) {
            if (this._view) {
                this._view.webview.postMessage({
                    command: 'updateFindings',
                    findings: findings
                });
            }
        }
    }

    const securityPanelProvider = new SecurityPanelProvider(context.extensionUri);

    // Register the security panel
    context.subscriptions.push(
        vscode.window.registerWebviewViewProvider('aisecSecurityPanel', securityPanelProvider)
    );

    // Scan file command
    const scanFileCommand = vscode.commands.registerCommand('aisec.scanFile', async () => {
        const editor = vscode.window.activeTextEditor;
        if (!editor) {
            vscode.window.showErrorMessage('No active editor found');
            return;
        }

        const document = editor.document;
        const filePath = document.fileName;
        const content = document.getText();
        const language = getLanguageFromDocument(document);

        await scanFile(filePath, content, language, editor);
    });

    // Apply fix command
    const applyFixCommand = vscode.commands.registerCommand('aisec.applyFix', async () => {
        const editor = vscode.window.activeTextEditor;
        if (!editor) return;

        const finding = getFindingAtCursor(editor);
        if (!finding) {
            vscode.window.showErrorMessage('No security finding at cursor position');
            return;
        }

        await applyFixForFinding(finding, editor);
    });

    // Explain finding command
    const explainFindingCommand = vscode.commands.registerCommand('aisec.explainFinding', async () => {
        const editor = vscode.window.activeTextEditor;
        if (!editor) return;

        const finding = getFindingAtCursor(editor);
        if (!finding) {
            vscode.window.showErrorMessage('No security finding at cursor position');
            return;
        }

        await explainSecurityFinding(finding);
    });

    // Show security panel command
    const showSecurityPanelCommand = vscode.commands.registerCommand('aisec.showSecurityPanel', () => {
        vscode.commands.executeCommand('workbench.view.extension.aisec');
    });

    // Register commands
    context.subscriptions.push(
        scanFileCommand,
        applyFixCommand,
        explainFindingCommand,
        showSecurityPanelCommand
    );

    // Auto-scan on file save
    if (vscode.workspace.getConfiguration('aisec').get('autoScan')) {
        context.subscriptions.push(
            vscode.workspace.onDidSaveTextDocument(async (document) => {
                if (shouldScanDocument(document)) {
                    const editor = vscode.window.activeTextEditor;
                    const language = getLanguageFromDocument(document);
                    await scanFile(document.fileName, document.getText(), language, editor);
                }
            })
        );
    }

    // Helper functions
    function getLanguageFromDocument(document: vscode.TextDocument): string {
        const langId = document.languageId;
        switch (langId) {
            case 'python': return 'python';
            case 'typescript': return 'typescript';
            case 'javascript': return 'javascript';
            default: return langId;
        }
    }

    function shouldScanDocument(document: vscode.TextDocument): boolean {
        const config = vscode.workspace.getConfiguration('aisec');
        if (!config.get('enabled')) return false;
        
        const allowedLanguages = ['python', 'typescript', 'javascript'];
        return allowedLanguages.includes(document.languageId);
    }

    async function scanFile(filePath: string, content: string, language: string, editor?: vscode.TextEditor) {
        try {
            outputChannel.appendLine(`Scanning ${filePath}...`);
            
            const serverUrl = vscode.workspace.getConfiguration('aisec').get('serverUrl') as string;
            const response = await axios.post(`${serverUrl}/analyze`, {
                file_paths: [filePath],
                languages: [language],
                enable_llm: true,
                enable_reachability: true,
                confidence_threshold: 0.3
            });

            const findings = response.data.findings || [];
            currentFindings = findings;
            
            outputChannel.appendLine(`Found ${findings.length} security issues`);
            
            // Update diagnostics
            updateDiagnostics(editor, findings);
            
            // Update security panel
            securityPanelProvider.updateFindings(findings);
            
            // Update context
            vscode.commands.executeCommand('setContext', 'aisec:hasFindings', findings.length > 0);
            
        } catch (error) {
            outputChannel.appendLine(`Error scanning file: ${error}`);
            vscode.window.showErrorMessage(`Failed to scan file: ${error}`);
        }
    }

    function updateDiagnostics(editor: vscode.TextEditor | undefined, findings: SecurityFinding[]) {
        if (!editor) return;
        
        const diagnostics: vscode.Diagnostic[] = [];
        const severityMap = {
            'critical': vscode.DiagnosticSeverity.Error,
            'high': vscode.DiagnosticSeverity.Error,
            'medium': vscode.DiagnosticSeverity.Warning,
            'low': vscode.DiagnosticSeverity.Information
        };

        findings.forEach(finding => {
            const range = new vscode.Range(
                new vscode.Position(finding.line - 1, finding.column - 1),
                new vscode.Position(finding.line - 1, finding.column - 1 + 10) // Highlight a few characters
            );

            const diagnostic = new vscode.Diagnostic(
                range,
                `${finding.title}: ${finding.description}`,
                severityMap[finding.severity as keyof typeof severityMap] || vscode.DiagnosticSeverity.Warning
            );

            diagnostic.source = 'AISec';
            diagnostic.code = finding.id;
            
            // Add actions
            diagnostic.relatedInformation = [
                new vscode.DiagnosticRelatedInformation(
                    new vscode.Location(editor.document.uri, range),
                    `Confidence: ${(finding.confidence * 100).toFixed(1)}% | Risk: ${finding.risk_score?.toFixed(1) || 'N/A'}`
                )
            ];

            diagnostics.push(diagnostic);
        });

        diagnosticCollection.set(editor.document.uri, diagnostics);
    }

    function getFindingAtCursor(editor: vscode.TextEditor): SecurityFinding | undefined {
        if (!editor) return undefined;
        
        const cursor = editor.selection.active;
        return currentFindings.find(finding => 
            finding.line === cursor.line + 1
        );
    }

    async function applyFixForFinding(finding: SecurityFinding, editor: vscode.TextEditor) {
        try {
            outputChannel.appendLine(`Generating fix for finding: ${finding.title}`);
            
            const serverUrl = vscode.workspace.getConfiguration('aisec').get('serverUrl') as string;
            const response = await axios.post(`${serverUrl}/generate-fix`, {
                finding: finding,
                file_path: editor.document.fileName,
                original_code: editor.document.getText(),
                language: getLanguageFromDocument(editor.document),
                strategy: 'patch'
            });

            const fixResponse: FixResponse = response.data;
            
            if (!fixResponse.success) {
                vscode.window.showErrorMessage(`Fix generation failed: ${fixResponse.error}`);
                return;
            }

            // Apply the fix
            if (fixResponse.fixed_code) {
                const edit = new vscode.WorkspaceEdit();
                const fullRange = new vscode.Range(
                    editor.document.positionAt(0),
                    editor.document.positionAt(editor.document.getText().length)
                );
                
                edit.replace(editor.document.uri, fullRange, fixResponse.fixed_code);
                
                const success = await vscode.workspace.applyEdit(edit);
                if (success) {
                    await editor.document.save();
                    vscode.window.showInformationMessage(`✅ Security fix applied successfully!`);
                    
                    // Record feedback
                    await recordFixFeedback(finding.id, 'applied', 'Auto-applied via VS Code');
                    
                    // Re-scan to verify fix
                    setTimeout(() => {
                        scanFile(editor.document.fileName, editor.document.getText(), getLanguageFromDocument(editor.document), editor);
                    }, 1000);
                } else {
                    vscode.window.showErrorMessage('Failed to apply fix');
                }
            }
            
        } catch (error) {
            outputChannel.appendLine(`Error applying fix: ${error}`);
            vscode.window.showErrorMessage(`Failed to apply fix: ${error}`);
        }
    }

    async function explainSecurityFinding(finding: SecurityFinding) {
        const explanation = `
🔍 **Security Finding: ${finding.title}**

**Description:**
${finding.description}

**Risk Level:** ${finding.severity.toUpperCase()}
**Confidence:** ${(finding.confidence * 100).toFixed(1)}%
**Line:** ${finding.line}

**Why This Matters:**
${finding.recommendation}

**Sources:** ${finding.sources.join(', ')}
${finding.exploit_command ? `\n**Exploit Example:**\n\`${finding.exploit_command}\`` : ''}
        `;

        const document = await vscode.workspace.openTextDocument({
            content: explanation,
            language: 'markdown'
        });
        
        await vscode.window.showTextDocument(document, vscode.ViewColumn.Beside);
    }

    async function recordFixFeedback(fixId: string, action: string, reason: string) {
        try {
            const serverUrl = vscode.workspace.getConfiguration('aisec').get('serverUrl') as string;
            await axios.post(`${serverUrl}/feedback`, {
                fix_id: fixId,
                action: action,
                reason: reason,
                developer_id: vscode.env.machineId || 'unknown',
                file_path: vscode.window.activeTextEditor?.document.fileName || ''
            });
        } catch (error) {
            outputChannel.appendLine(`Failed to record feedback: ${error}`);
        }
    }

    // Update cursor context for code actions
    context.subscriptions.push(
        vscode.window.onDidChangeTextEditorSelection(() => {
            const editor = vscode.window.activeTextEditor;
            const hasFinding = editor ? getFindingAtCursor(editor) !== undefined : false;
            vscode.commands.executeCommand('setContext', 'aisec:hasFindingAtCursor', hasFinding);
        })
    );
}

export function deactivate() {}
