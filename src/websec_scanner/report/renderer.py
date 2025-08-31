"""Report renderer for WebSec Scanner."""

import json
import os
from datetime import datetime
from typing import Dict, List, Any

from ..models import ScanResult, Finding, Severity
from ..utils.logging import get_global_logger


class ReportRenderer:
    """Renders scan results into various report formats."""
    
    def __init__(self, config):
        """Initialize the report renderer.
        
        Args:
            config: Scan configuration
        """
        self.config = config
        self.logger = get_global_logger()
    
    def generate_reports(self, scan_result: ScanResult) -> None:
        """Generate all configured report formats.
        
        Args:
            scan_result: Scan results to report
        """
        for report_format in self.config.report_formats:
            if report_format == 'json':
                self._generate_json_report(scan_result)
            elif report_format == 'html':
                self._generate_html_report(scan_result)
            elif report_format == 'csv':
                self._generate_csv_report(scan_result)
            else:
                self.logger.warning(f"Unknown report format: {report_format}")
    
    def _generate_json_report(self, scan_result: ScanResult) -> None:
        """Generate JSON report.
        
        Args:
            scan_result: Scan results to report
        """
        try:
            report_path = os.path.join(self.config.output_dir, 'report.json')
            
            # Convert scan result to dictionary
            report_data = self._prepare_report_data(scan_result)
            
            with open(report_path, 'w', encoding='utf-8') as f:
                json.dump(report_data, f, indent=2, ensure_ascii=False, default=str)
            
            self.logger.info(f"JSON report generated: {report_path}")
            
        except Exception as e:
            self.logger.error(f"Error generating JSON report: {str(e)}")
    
    def _generate_html_report(self, scan_result: ScanResult) -> None:
        """Generate HTML report.
        
        Args:
            scan_result: Scan results to report
        """
        try:
            report_path = os.path.join(self.config.output_dir, 'report.html')
            
            # Prepare report data
            report_data = self._prepare_report_data(scan_result)
            
            # Generate HTML content
            html_content = self._render_html_template(report_data)
            
            with open(report_path, 'w', encoding='utf-8') as f:
                f.write(html_content)
            
            self.logger.info(f"HTML report generated: {report_path}")
            
        except Exception as e:
            self.logger.error(f"Error generating HTML report: {str(e)}")
    
    def _generate_csv_report(self, scan_result: ScanResult) -> None:
        """Generate CSV report.
        
        Args:
            scan_result: Scan results to report
        """
        try:
            report_path = os.path.join(self.config.output_dir, 'report.csv')
            
            with open(report_path, 'w', encoding='utf-8', newline='') as f:
                import csv
                
                writer = csv.writer(f)
                
                # Write header
                writer.writerow([
                    'ID', 'Type', 'URL', 'Parameter', 'Severity', 'Evidence',
                    'Description', 'Recommendation', 'CWE ID', 'OWASP Category',
                    'Confidence', 'Discovered At'
                ])
                
                # Write findings
                for finding in scan_result.findings:
                    writer.writerow([
                        finding.id,
                        finding.type.value,
                        str(finding.url),
                        finding.parameter or '',
                        finding.severity.value,
                        finding.evidence,
                        finding.description,
                        finding.recommendation,
                        finding.cwe_id or '',
                        finding.owasp_category or '',
                        finding.confidence,
                        finding.discovered_at.isoformat() if finding.discovered_at else ''
                    ])
            
            self.logger.info(f"CSV report generated: {report_path}")
            
        except Exception as e:
            self.logger.error(f"Error generating CSV report: {str(e)}")
    
    def _prepare_report_data(self, scan_result: ScanResult) -> Dict[str, Any]:
        """Prepare data for report generation.
        
        Args:
            scan_result: Scan results to report
            
        Returns:
            Dictionary with report data
        """
        # Group findings by severity
        findings_by_severity = {}
        for severity in Severity:
            findings_by_severity[severity.value] = [
                self._finding_to_dict(finding) for finding in scan_result.findings
                if finding.severity == severity
            ]
        
        # Create summary statistics
        summary = {
            'total_findings': scan_result.total_findings,
            'critical_findings': scan_result.critical_findings,
            'high_findings': scan_result.high_findings,
            'medium_findings': scan_result.medium_findings,
            'low_findings': scan_result.low_findings,
            'info_findings': scan_result.info_findings,
            'pages_scanned': scan_result.scanned_pages,
            'forms_discovered': scan_result.forms_discovered,
            'targets_generated': scan_result.targets_generated
        }
        
        return {
            'scan_info': {
                'target': str(scan_result.config.base_url),
                'start_time': scan_result.start_time.isoformat() if scan_result.start_time else None,
                'end_time': scan_result.end_time.isoformat() if scan_result.end_time else None,
                'duration': scan_result.duration,
                'status': scan_result.status,
                'configuration': {
                    'max_depth': scan_result.config.max_depth,
                    'max_pages': scan_result.config.max_pages,
                    'rate_limit': scan_result.config.rate_limit,
                    'timeout': scan_result.config.timeout,
                    'enabled_checks': [check.value for check in scan_result.config.enable_checks]
                }
            },
            'summary': summary,
            'findings_by_severity': findings_by_severity,
            'all_findings': [self._finding_to_dict(finding) for finding in scan_result.findings],
            'generated_at': datetime.now().isoformat()
        }
    
    def _finding_to_dict(self, finding: Finding) -> Dict[str, Any]:
        """Convert a finding to a dictionary.
        
        Args:
            finding: Finding to convert
            
        Returns:
            Dictionary representation of the finding
        """
        return {
            'id': finding.id,
            'type': finding.type.value,
            'url': str(finding.url),
            'parameter': finding.parameter,
            'evidence': finding.evidence,
            'severity': finding.severity.value,
            'description': finding.description,
            'recommendation': finding.recommendation,
            'cwe_id': finding.cwe_id,
            'owasp_category': finding.owasp_category,
            'discovered_at': finding.discovered_at.isoformat() if finding.discovered_at else None,
            'confidence': finding.confidence
        }
    
    def _render_html_template(self, report_data: Dict[str, Any]) -> str:
        """Render HTML report using Jinja2 template.
        
        Args:
            report_data: Report data to render
            
        Returns:
            Rendered HTML content
        """
        try:
            from jinja2 import Template
            
            # HTML template
            template_content = self._get_html_template()
            template = Template(template_content)
            
            return template.render(**report_data)
            
        except ImportError:
            # Fallback to simple HTML if Jinja2 is not available
            return self._generate_simple_html(report_data)
    
    def _get_html_template(self) -> str:
        """Get the HTML template content.
        
        Returns:
            HTML template string
        """
        return """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>WebSec Scanner - Security Report</title>
    <style>
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            line-height: 1.6;
            margin: 0;
            padding: 20px;
            background-color: #f5f5f5;
        }
        .container {
            max-width: 1200px;
            margin: 0 auto;
            background: white;
            border-radius: 8px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
            overflow: hidden;
        }
        .header {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 30px;
            text-align: center;
        }
        .header h1 {
            margin: 0;
            font-size: 2.5em;
            font-weight: 300;
        }
        .header p {
            margin: 10px 0 0 0;
            opacity: 0.9;
            font-size: 1.1em;
        }
        .content {
            padding: 30px;
        }
        .summary-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }
        .summary-card {
            background: #f8f9fa;
            padding: 20px;
            border-radius: 8px;
            text-align: center;
            border-left: 4px solid #007bff;
        }
        .summary-card h3 {
            margin: 0 0 10px 0;
            color: #495057;
            font-size: 1.1em;
        }
        .summary-card .number {
            font-size: 2em;
            font-weight: bold;
            color: #007bff;
        }
        .severity-section {
            margin-bottom: 30px;
        }
        .severity-header {
            display: flex;
            align-items: center;
            margin-bottom: 20px;
            padding: 15px;
            border-radius: 8px;
            color: white;
        }
        .severity-header.critical { background-color: #dc3545; }
        .severity-header.high { background-color: #fd7e14; }
        .severity-header.medium { background-color: #ffc107; }
        .severity-header.low { background-color: #20c997; }
        .severity-header.info { background-color: #6c757d; }
        .severity-header h2 {
            margin: 0;
            font-size: 1.5em;
        }
        .finding-card {
            background: white;
            border: 1px solid #dee2e6;
            border-radius: 8px;
            margin-bottom: 15px;
            overflow: hidden;
        }
        .finding-header {
            padding: 15px;
            background: #f8f9fa;
            border-bottom: 1px solid #dee2e6;
        }
        .finding-title {
            margin: 0 0 5px 0;
            font-size: 1.1em;
            color: #495057;
        }
        .finding-meta {
            font-size: 0.9em;
            color: #6c757d;
        }
        .finding-body {
            padding: 15px;
        }
        .finding-section {
            margin-bottom: 15px;
        }
        .finding-section h4 {
            margin: 0 0 8px 0;
            color: #495057;
            font-size: 1em;
        }
        .finding-section p {
            margin: 0;
            color: #6c757d;
        }
        .evidence-box {
            background: #f8f9fa;
            padding: 10px;
            border-radius: 4px;
            font-family: monospace;
            font-size: 0.9em;
            border-left: 3px solid #007bff;
        }
        .no-findings {
            text-align: center;
            padding: 40px;
            color: #6c757d;
            font-style: italic;
        }
        .footer {
            text-align: center;
            padding: 20px;
            color: #6c757d;
            font-size: 0.9em;
            border-top: 1px solid #dee2e6;
        }
        @media (max-width: 768px) {
            .summary-grid {
                grid-template-columns: 1fr;
            }
            .content {
                padding: 20px;
            }
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🔒 WebSec Scanner</h1>
            <p>Security Vulnerability Report</p>
        </div>
        
        <div class="content">
            <h2>Scan Information</h2>
            <p><strong>Target:</strong> {{ scan_info.target }}</p>
            <p><strong>Start Time:</strong> {{ scan_info.start_time or 'N/A' }}</p>
            <p><strong>End Time:</strong> {{ scan_info.end_time or 'N/A' }}</p>
            <p><strong>Duration:</strong> {{ "%.2f"|format(scan_info.duration) if scan_info.duration else 'N/A' }} seconds</p>
            <p><strong>Status:</strong> <span style="color: {{ 'green' if scan_info.status == 'completed' else 'red' }}">{{ scan_info.status|title }}</span></p>
            
            <h2>Summary</h2>
            <div class="summary-grid">
                <div class="summary-card">
                    <h3>Total Findings</h3>
                    <div class="number">{{ summary.total_findings }}</div>
                </div>
                <div class="summary-card">
                    <h3>Pages Scanned</h3>
                    <div class="number">{{ summary.pages_scanned }}</div>
                </div>
                <div class="summary-card">
                    <h3>Forms Discovered</h3>
                    <div class="number">{{ summary.forms_discovered }}</div>
                </div>
                <div class="summary-card">
                    <h3>Targets Generated</h3>
                    <div class="number">{{ summary.targets_generated }}</div>
                </div>
            </div>
            
            <h2>Findings by Severity</h2>
            {% for severity, findings in findings_by_severity.items() %}
                {% if findings %}
                <div class="severity-section">
                    <div class="severity-header {{ severity.lower() }}">
                        <h2>{{ severity }} ({{ findings|length }})</h2>
                    </div>
                    
                    {% for finding in findings %}
                    <div class="finding-card">
                        <div class="finding-header">
                            <div class="finding-title">{{ finding.type }}</div>
                            <div class="finding-meta">
                                URL: {{ finding.url }}
                                {% if finding.parameter %} | Parameter: {{ finding.parameter }}{% endif %}
                                | Confidence: {{ "%.1f"|format(finding.confidence * 100) }}%
                            </div>
                        </div>
                        
                        <div class="finding-body">
                            <div class="finding-section">
                                <h4>Description</h4>
                                <p>{{ finding.description }}</p>
                            </div>
                            
                            <div class="finding-section">
                                <h4>Evidence</h4>
                                <div class="evidence-box">{{ finding.evidence }}</div>
                            </div>
                            
                            <div class="finding-section">
                                <h4>Recommendation</h4>
                                <p>{{ finding.recommendation }}</p>
                            </div>
                            
                            {% if finding.cwe_id or finding.owasp_category %}
                            <div class="finding-section">
                                <h4>References</h4>
                                {% if finding.cwe_id %}<p><strong>CWE:</strong> {{ finding.cwe_id }}</p>{% endif %}
                                {% if finding.owasp_category %}<p><strong>OWASP:</strong> {{ finding.owasp_category }}</p>{% endif %}
                            </div>
                            {% endif %}
                        </div>
                    </div>
                    {% endfor %}
                </div>
                {% endif %}
            {% endfor %}
            
            {% if summary.total_findings == 0 %}
            <div class="no-findings">
                <h3>🎉 No vulnerabilities found!</h3>
                <p>The target application appears to be secure against the tested vulnerability types.</p>
            </div>
            {% endif %}
        </div>
        
        <div class="footer">
            <p>Report generated by WebSec Scanner on {{ generated_at }}</p>
            <p><strong>⚠️ Remember:</strong> This tool is for authorized security testing only.</p>
        </div>
    </div>
</body>
</html>"""
    
    def _generate_simple_html(self, report_data: Dict[str, Any]) -> str:
        """Generate simple HTML report without Jinja2.
        
        Args:
            report_data: Report data to render
            
        Returns:
            Simple HTML content
        """
        html = f"""<!DOCTYPE html>
<html>
<head>
    <title>WebSec Scanner Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; }}
        .finding {{ border: 1px solid #ccc; margin: 10px 0; padding: 10px; }}
        .critical {{ border-left: 5px solid #dc3545; }}
        .high {{ border-left: 5px solid #fd7e14; }}
        .medium {{ border-left: 5px solid #ffc107; }}
        .low {{ border-left: 5px solid #20c997; }}
        .info {{ border-left: 5px solid #6c757d; }}
    </style>
</head>
<body>
    <h1>WebSec Scanner Report</h1>
    <h2>Target: {report_data['scan_info']['target']}</h2>
    <h2>Total Findings: {report_data['summary']['total_findings']}</h2>
    
    <h2>Findings:</h2>
"""
        
        for finding in report_data['all_findings']:
            severity_class = finding['severity'].lower()
            html += f"""
    <div class="finding {severity_class}">
        <h3>{finding['type']} - {finding['severity']}</h3>
        <p><strong>URL:</strong> {finding['url']}</p>
        <p><strong>Evidence:</strong> {finding['evidence']}</p>
        <p><strong>Description:</strong> {finding['description']}</p>
        <p><strong>Recommendation:</strong> {finding['recommendation']}</p>
    </div>
"""
        
        html += """
</body>
</html>"""
        
        return html
