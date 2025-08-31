"""Main scanner module for WebSec Scanner."""

import os
import time
from typing import List, Optional

from .models import ScanConfig, ScanResult, Target, Finding
from .config import ConfigManager
from .utils.http import create_http_client
from .utils.logging import setup_logging, get_global_logger
from .crawl.crawler import create_crawler
from .checks.base import get_checker_registry, register_checker
from .checks.sqli import SQLInjectionChecker
from .checks.xss import XSSChecker
from .checks.csrf import CSRFChecker
from .checks.tls import TLSChecker
from .report.renderer import ReportRenderer


class WebSecScanner:
    """Main scanner class for coordinating vulnerability scanning."""
    
    def __init__(self, config: ScanConfig):
        """Initialize the scanner.
        
        Args:
            config: Scan configuration
        """
        self.config = config
        self.logger = get_global_logger()
        
        # Initialize components
        self.http_client = create_http_client(config)
        self.crawler = create_crawler(config, self.http_client)
        self.report_renderer = ReportRenderer(config)
        
        # Initialize vulnerability checkers
        self._initialize_checkers()
        
        # Scan results
        self.scan_result = ScanResult(config=config)
    
    def _initialize_checkers(self) -> None:
        """Initialize and register vulnerability checkers."""
        registry = get_checker_registry()
        
        # Register built-in checkers
        checkers = [
            SQLInjectionChecker(),
            XSSChecker(),
            CSRFChecker(),
            TLSChecker()
        ]
        
        for checker in checkers:
            # Only enable checkers that are in the config
            if checker.name.lower().replace('checker', '') in [vt.value.lower() for vt in self.config.enable_checks]:
                checker.enable()
            else:
                checker.disable()
            
            registry.register(checker)
        
        self.logger.info(f"Initialized {len(checkers)} vulnerability checkers")
    
    def run_scan(self) -> ScanResult:
        """Run the complete vulnerability scan.
        
        Returns:
            Scan results
        """
        try:
            self.logger.banner("WebSec Scanner - Starting Security Scan")
            self.logger.info(f"Target: {self.config.base_url}")
            self.logger.info(f"Configuration: Depth={self.config.max_depth}, Pages={self.config.max_pages}, Rate={self.config.rate_limit}/s")
            
            # Step 1: Crawl the website
            self.logger.section("Phase 1: Website Crawling")
            targets = self._crawl_website()
            
            # Step 2: Run vulnerability checks
            self.logger.section("Phase 2: Vulnerability Testing")
            findings = self._run_vulnerability_checks(targets)
            
            # Step 3: Generate reports
            self.logger.section("Phase 3: Report Generation")
            self._generate_reports(findings)
            
            # Complete the scan
            self.scan_result.complete_scan()
            
            # Display summary
            self._display_summary()
            
            return self.scan_result
            
        except Exception as e:
            self.logger.error(f"Scan failed: {str(e)}")
            self.scan_result.fail_scan(str(e))
            return self.scan_result
        
        finally:
            # Cleanup
            self.http_client.close()
    
    def _crawl_website(self) -> List[Target]:
        """Crawl the website to discover targets.
        
        Returns:
            List of discovered targets
        """
        self.logger.info("Starting website crawl...")
        
        targets = self.crawler.start_crawl()
        
        # Update scan statistics
        stats = self.crawler.get_statistics()
        self.scan_result.total_pages = stats['pages_discovered']
        self.scan_result.scanned_pages = stats['pages_scanned']
        self.scan_result.forms_discovered = stats['forms_discovered']
        self.scan_result.targets_generated = len(targets)
        
        self.logger.success(f"Crawl completed: {len(targets)} targets discovered")
        return targets
    
    def _run_vulnerability_checks(self, targets: List[Target]) -> List[Finding]:
        """Run vulnerability checks on discovered targets.
        
        Args:
            targets: List of targets to check
            
        Returns:
            List of findings
        """
        self.logger.info(f"Running vulnerability checks on {len(targets)} targets...")
        
        all_findings = []
        registry = get_checker_registry()
        enabled_checkers = registry.get_enabled_checkers()
        
        if not enabled_checkers:
            self.logger.warning("No vulnerability checkers enabled")
            return all_findings
        
        self.logger.info(f"Enabled checkers: {[c.name for c in enabled_checkers]}")
        
        # Process targets with progress tracking
        for i, target in enumerate(targets, 1):
            self.logger.scan_progress(i, len(targets), str(target.url))
            
            # Run each enabled checker on the target
            for checker in enabled_checkers:
                try:
                    findings = checker.run_check(
                        target,
                        http_client=self.http_client
                    )
                    all_findings.extend(findings)
                    
                    # Add findings to scan result
                    for finding in findings:
                        self.scan_result.add_finding(finding)
                        
                except Exception as e:
                    self.logger.error(f"Error in {checker.name} for {target.url}: {str(e)}")
        
        self.logger.success(f"Vulnerability checks completed: {len(all_findings)} findings discovered")
        return all_findings
    
    def _generate_reports(self, findings: List[Finding]) -> None:
        """Generate scan reports.
        
        Args:
            findings: List of findings to report
        """
        self.logger.info("Generating scan reports...")
        
        try:
            # Ensure output directory exists
            os.makedirs(self.config.output_dir, exist_ok=True)
            
            # Generate reports
            self.report_renderer.generate_reports(self.scan_result)
            
            self.logger.success(f"Reports generated in: {self.config.output_dir}")
            
        except Exception as e:
            self.logger.error(f"Error generating reports: {str(e)}")
    
    def _display_summary(self) -> None:
        """Display scan summary."""
        self.logger.banner("Scan Summary")
        
        # Create summary data
        summary_data = {
            'Target': str(self.config.base_url),
            'Pages Scanned': self.scan_result.scanned_pages,
            'Forms Discovered': self.scan_result.forms_discovered,
            'Vulnerabilities Found': self.scan_result.total_findings,
            'Scan Duration': f"{self.scan_result.duration:.2f}s" if self.scan_result.duration else "N/A"
        }
        
        # Display summary
        for key, value in summary_data.items():
            self.logger.info(f"{key}: {value}")
        
        # Display findings by severity
        if self.scan_result.findings:
            self.logger.section("Findings by Severity")
            
            severity_summary = {
                'Critical': self.scan_result.critical_findings,
                'High': self.scan_result.high_findings,
                'Medium': self.scan_result.medium_findings,
                'Low': self.scan_result.low_findings,
                'Info': self.scan_result.info_findings
            }
            
            for severity, count in severity_summary.items():
                if count > 0:
                    icon = "🚨" if severity in ["Critical", "High"] else "⚠️" if severity == "Medium" else "🟡" if severity == "Low" else "🔵"
                    self.logger.info(f"{icon} {severity}: {count}")
        
        # Display report locations
        self.logger.section("Reports Generated")
        for report_format in self.config.report_formats:
            report_path = os.path.join(self.config.output_dir, f"report.{report_format}")
            if os.path.exists(report_path):
                self.logger.info(f"📁 {report_format.upper()}: {report_path}")


def run_scan_from_config(config_path: str) -> ScanResult:
    """Run a scan using a configuration file.
    
    Args:
        config_path: Path to configuration file
        
    Returns:
        Scan results
    """
    # Load configuration
    config_manager = ConfigManager(config_path)
    config = config_manager.load_config()
    
    # Setup logging
    setup_logging()
    
    # Create and run scanner
    scanner = WebSecScanner(config)
    return scanner.run_scan()


def run_scan_from_params(
    base_url: str,
    max_depth: int = 3,
    max_pages: int = 100,
    rate_limit: int = 5,
    timeout: int = 10,
    enable_checks: Optional[List[str]] = None,
    output_dir: str = "./reports"
) -> ScanResult:
    """Run a scan using individual parameters.
    
    Args:
        base_url: Target URL to scan
        max_depth: Maximum crawl depth
        max_pages: Maximum pages to scan
        rate_limit: Requests per second
        timeout: Request timeout
        enable_checks: List of vulnerability checks to enable
        output_dir: Output directory for reports
        
    Returns:
        Scan results
    """
    # Create configuration
    config_data = {
        'base_url': base_url,
        'max_depth': max_depth,
        'max_pages': max_pages,
        'rate_limit': rate_limit,
        'timeout': timeout,
        'output_dir': output_dir
    }
    
    if enable_checks:
        config_data['enable_checks'] = enable_checks
    
    config = ScanConfig(**config_data)
    
    # Setup logging
    setup_logging()
    
    # Create and run scanner
    scanner = WebSecScanner(config)
    return scanner.run_scan()


def main():
    """Main entry point for the scanner."""
    import sys
    
    if len(sys.argv) < 2:
        print("Usage: python -m websec_scanner.main <config_file>")
        print("   or: python -m websec_scanner.main --url <url> [options]")
        sys.exit(1)
    
    if sys.argv[1] == '--url':
        # URL-based scan
        if len(sys.argv) < 3:
            print("Error: URL required")
            sys.exit(1)
        
        url = sys.argv[2]
        # Parse additional options here if needed
        result = run_scan_from_params(url)
    else:
        # Config file-based scan
        config_file = sys.argv[1]
        result = run_scan_from_config(config_file)
    
    # Exit with error code if scan failed
    if result.status == "failed":
        sys.exit(1)


if __name__ == "__main__":
    main()
