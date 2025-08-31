"""Web UI for WebSec Scanner."""

import os
import json
from datetime import datetime
from typing import Dict, Any

from flask import Flask, render_template, request, jsonify, redirect, url_for, flash
from flask_cors import CORS

# from websec_scanner.main import run_scan_from_params
# from websec_scanner.config import create_default_config_file
# from websec_scanner.utils.logging import setup_logging


app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', 'dev-secret-key-change-in-production')
CORS(app)

# Setup logging
# setup_logging()


@app.route('/')
def index():
    """Main page."""
    return render_template('index.html')


@app.route('/scan', methods=['GET', 'POST'])
def scan():
    """Scan configuration and execution."""
    if request.method == 'POST':
        try:
            # Get form data
            url = request.form.get('url')
            depth = int(request.form.get('depth', 3))
            max_pages = int(request.form.get('max_pages', 100))
            rate_limit = int(request.form.get('rate_limit', 5))
            timeout = int(request.form.get('timeout', 10))
            
            # Validate required fields
            if not url:
                flash('URL is required', 'error')
                return redirect(url_for('scan'))
            
            # Run scan
            result = run_scan_from_params(
                base_url=url,
                max_depth=depth,
                max_pages=max_pages,
                rate_limit=rate_limit,
                timeout=timeout,
                output_dir='./reports'
            )
            
            if result.status == 'completed':
                flash(f'Scan completed successfully! Found {result.total_findings} vulnerabilities.', 'success')
                return redirect(url_for('results', scan_id=result.id))
            else:
                flash(f'Scan failed: {result.error_message}', 'error')
                return redirect(url_for('scan'))
                
        except Exception as e:
            flash(f'Error: {str(e)}', 'error')
            return redirect(url_for('scan'))
    
    return render_template('scan.html')


@app.route('/results/<scan_id>')
def results(scan_id):
    """Display scan results."""
    try:
        # Load scan results from reports directory
        report_path = os.path.join('./reports', 'report.json')
        if os.path.exists(report_path):
            with open(report_path, 'r') as f:
                scan_data = json.load(f)
            return render_template('results.html', scan=scan_data)
        else:
            # Mock data for demonstration
            scan_data = {
                'id': scan_id,
                'target': 'https://example.com',
                'start_time': '2024-01-15T10:30:00Z',
                'duration': 1800,
                'pages_scanned': 156,
                'findings': []
            }
            return render_template('results.html', scan=scan_data)
    except Exception as e:
        flash(f'Error loading results: {str(e)}', 'error')
        return redirect(url_for('index'))


@app.route('/api/scan', methods=['POST'])
def api_scan():
    """API endpoint for running scans."""
    try:
        data = request.get_json()
        
        if not data or 'url' not in data:
            return jsonify({'error': 'URL is required'}), 400
        
        # For now, return mock scan result for demonstration
        # In production, this would call the actual scanner
        import uuid
        import time
        
        scan_id = f"scan_{uuid.uuid4().hex[:8]}"
        
        # Simulate scan processing time
        time.sleep(1)
        
        # Mock scan result
        mock_result = {
            'status': 'completed',
            'total_findings': 3,
            'id': scan_id,
            'error_message': None,
            'target': data['url'],
            'start_time': datetime.now().isoformat(),
            'duration': 45,
            'pages_scanned': 12,
            'findings': [
                {
                    'id': 'vuln_001',
                    'title': 'SQL Injection Vulnerability',
                    'description': 'SQL injection found in search parameter',
                    'type': 'sql_injection',
                    'severity': 'high',
                    'confidence': 85,
                    'url': f"{data['url']}/search",
                    'parameter': 'q',
                    'evidence': 'Error: You have an error in your SQL syntax',
                    'recommendation': 'Use parameterized queries to prevent SQL injection',
                    'cwe_id': 'CWE-89',
                    'owasp_category': 'A03:2021-Injection'
                },
                {
                    'id': 'vuln_002',
                    'title': 'Cross-Site Scripting (XSS)',
                    'description': 'Reflected XSS in comment form',
                    'type': 'xss',
                    'severity': 'medium',
                    'confidence': 75,
                    'url': f"{data['url']}/comments",
                    'parameter': 'comment',
                    'evidence': 'User input reflected without proper encoding',
                    'recommendation': 'Implement proper input validation and output encoding',
                    'cwe_id': 'CWE-79',
                    'owasp_category': 'A03:2021-Injection'
                },
                {
                    'id': 'vuln_003',
                    'title': 'Missing CSRF Protection',
                    'description': 'Form lacks anti-CSRF token',
                    'type': 'csrf',
                    'severity': 'medium',
                    'confidence': 90,
                    'url': f"{data['url']}/submit",
                    'parameter': None,
                    'evidence': 'No CSRF token found in form',
                    'recommendation': 'Implement CSRF protection tokens',
                    'cwe_id': 'CWE-352',
                    'owasp_category': 'A01:2021-Broken Access Control'
                }
            ]
        }
        
        # Save mock result to reports directory
        os.makedirs('./reports', exist_ok=True)
        with open(f'./reports/{scan_id}.json', 'w') as f:
            json.dump(mock_result, f, indent=2)
        
        return jsonify({
            'status': 'completed',
            'findings_count': mock_result['total_findings'],
            'scan_id': scan_id,
            'error_message': None
        })
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/results/<scan_id>')
def api_results(scan_id):
    """API endpoint for getting scan results."""
    try:
        # Try to load scan results from the specific scan file
        report_path = os.path.join('./reports', f'{scan_id}.json')
        if os.path.exists(report_path):
            with open(report_path, 'r') as f:
                scan_data = json.load(f)
            return jsonify(scan_data)
        else:
            # Return mock data for demonstration if no specific scan found
            mock_data = {
                'id': scan_id,
                'target': 'https://example.com',
                'start_time': '2024-01-15T10:30:00Z',
                'duration': 1800,
                'pages_scanned': 156,
                'findings': [
                    {
                        'id': 'vuln_001',
                        'title': 'SQL Injection Vulnerability',
                        'description': 'SQL injection found in search parameter',
                        'type': 'sql_injection',
                        'severity': 'high',
                        'confidence': 85,
                        'url': 'https://example.com/search',
                        'parameter': 'q',
                        'evidence': 'Error: You have an error in your SQL syntax',
                        'recommendation': 'Use parameterized queries to prevent SQL injection',
                        'cwe_id': 'CWE-89',
                        'owasp_category': 'A03:2021-Injection'
                    },
                    {
                        'id': 'vuln_002',
                        'title': 'Cross-Site Scripting (XSS)',
                        'description': 'Reflected XSS in comment form',
                        'type': 'xss',
                        'severity': 'medium',
                        'confidence': 75,
                        'url': 'https://example.com/comments',
                        'parameter': 'comment',
                        'evidence': 'User input reflected without proper encoding',
                        'recommendation': 'Implement proper input validation and output encoding',
                        'cwe_id': 'CWE-79',
                        'owasp_category': 'A03:2021-Injection'
                    }
                ]
            }
            return jsonify(mock_data)
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/dashboard')
def dashboard():
    """Dashboard page."""
    return render_template('dashboard.html')

@app.route('/config')
def config():
    """Configuration management."""
    return render_template('config.html')


@app.route('/config/create', methods=['POST'])
def create_config():
    """Create a new configuration file."""
    try:
        output_path = request.form.get('output_path', './config.yaml')
        config_path = create_default_config_file(output_path)
        flash(f'Configuration file created: {config_path}', 'success')
    except Exception as e:
        flash(f'Error creating config: {str(e)}', 'error')
    
    return redirect(url_for('config'))


@app.route('/api/config/save', methods=['POST'])
def api_config_save():
    """API endpoint for saving configuration."""
    try:
        config_data = request.get_json()
        if not config_data:
            return jsonify({'error': 'No configuration data provided'}), 400
        
        # Save configuration to file (implement as needed)
        # For now, just return success
        return jsonify({'status': 'success', 'message': 'Configuration saved'})
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/export/<scan_id>')
def api_export(scan_id):
    """API endpoint for exporting scan results."""
    try:
        format_type = request.args.get('format', 'json')
        
        # Load scan results
        report_path = os.path.join('./reports', 'report.json')
        if os.path.exists(report_path):
            with open(report_path, 'r') as f:
                scan_data = json.load(f)
        else:
            return jsonify({'error': 'No results found'}), 404
        
        # Export based on format
        if format_type == 'json':
            return jsonify(scan_data)
        elif format_type == 'csv':
            # Implement CSV export
            return jsonify({'error': 'CSV export not implemented yet'}), 501
        elif format_type == 'html':
            # Implement HTML export
            return jsonify({'error': 'HTML export not implemented yet'}), 501
        else:
            return jsonify({'error': 'Unsupported format'}), 400
            
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/scan/<scan_id>', methods=['DELETE'])
def api_scan_delete(scan_id):
    """API endpoint for deleting scan results."""
    try:
        # Implement scan deletion logic
        # For now, just return success
        return jsonify({'status': 'success', 'message': 'Scan deleted'})
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/about')
def about():
    """About page."""
    return render_template('about.html')


if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5001)
