"""Command-line interface for WebSec Scanner."""

import os
import sys
from typing import Optional

import click

from .main import WebSecScanner, run_scan_from_params
from .config import ConfigManager, create_default_config_file
from .utils.logging import setup_logging, get_global_logger


def display_banner() -> None:
    """Display the WebSec Scanner banner."""
    banner = """
    ╔══════════════════════════════════════════════════════════════╗
    ║                    WebSec Scanner 🔒                        ║
    ║              Web Application Vulnerability Scanner           ║
    ║                                                              ║
    ║  ⚠️  ETHICAL USE ONLY - AUTHORIZED TESTING REQUIRED  ⚠️   ║
    ╚══════════════════════════════════════════════════════════════╝
    """
    click.echo(banner)


def display_disclaimer() -> None:
    """Display the ethical disclaimer."""
    disclaimer = """
    ⚠️  ETHICAL USE DISCLAIMER  ⚠️
    
    This tool is for AUTHORIZED security testing ONLY.
    
    You MUST:
    - Own the target application, OR
    - Have explicit written permission from the owner
    
    Unauthorized scanning is ILLEGAL and may result in:
    - Criminal charges under computer crime laws
    - Civil lawsuits for damages
    - Federal prosecution
    
    By using this tool, you acknowledge that unauthorized scanning
    is illegal and unethical.
    
    """
    click.echo(click.style(disclaimer, fg='red', bold=True))


def confirm_ethical_use() -> bool:
    """Confirm that the user understands ethical use requirements.
    
    Returns:
        True if user confirms ethical use
    """
    click.echo(click.style("Do you confirm that you have permission to test the target?", fg='yellow', bold=True))
    click.echo("Type 'I UNDERSTAND' to proceed:")
    
    confirmation = input().strip()
    return confirmation.upper() == "I UNDERSTAND"


@click.group()
@click.version_option(version="1.0.0", prog_name="WebSec Scanner")
def cli() -> None:
    """WebSec Scanner - Web Application Vulnerability Scanner.
    
    A production-grade security scanner for detecting vulnerabilities
    in web applications. For authorized testing only.
    """
    pass


@cli.command()
@click.option('--url', '-u', required=True, help='Target URL to scan')
@click.option('--depth', '-d', default=3, help='Maximum crawl depth (default: 3)')
@click.option('--max-pages', '-m', default=100, help='Maximum pages to scan (default: 100)')
@click.option('--rate', '-r', default=5, help='Requests per second (default: 5)')
@click.option('--timeout', '-t', default=10, help='Request timeout in seconds (default: 10)')
@click.option('--enable', '-e', multiple=True, help='Enable specific vulnerability checks')
@click.option('--output', '-o', default='./reports', help='Output directory (default: ./reports)')
@click.option('--config', '-c', help='Configuration file path')
@click.option('--i-understand', is_flag=True, help='Skip ethical use confirmation')
@click.option('--allow-subdomains', is_flag=True, help='Allow scanning subdomains')
@click.option('--include', multiple=True, help='Paths to include')
@click.option('--exclude', multiple=True, help='Paths to exclude')
@click.option('--headers', multiple=True, help='Custom headers (format: key=value)')
@click.option('--user-agent', help='Custom user agent')
def scan(
    url: str,
    depth: int,
    max_pages: int,
    rate: int,
    timeout: int,
    enable: tuple,
    output: str,
    config: Optional[str],
    i_understand: bool,
    allow_subdomains: bool,
    include: tuple,
    exclude: tuple,
    headers: tuple,
    user_agent: Optional[str]
) -> None:
    """Run a vulnerability scan on the specified target."""
    
    # Display banner and disclaimer
    display_banner()
    
    if not i_understand:
        display_disclaimer()
        if not confirm_ethical_use():
            click.echo(click.style("Scan cancelled. Ethical use confirmation required.", fg='red'))
            sys.exit(1)
    
    # Setup logging
    setup_logging()
    logger = get_global_logger()
    
    try:
        if config:
            # Use configuration file
            logger.info(f"Loading configuration from: {config}")
            config_manager = ConfigManager(config)
            scan_config = config_manager.load_config()
            
            # Override with command line options
            if url != str(scan_config.base_url):
                logger.info(f"Overriding base URL: {scan_config.base_url} -> {url}")
                scan_config.base_url = url
            
            if depth != scan_config.max_depth:
                scan_config.max_depth = depth
            
            if max_pages != scan_config.max_pages:
                scan_config.max_pages = max_pages
            
            if rate != scan_config.rate_limit:
                scan_config.rate_limit = rate
            
            if timeout != scan_config.timeout:
                scan_config.timeout = timeout
            
            if output != scan_config.output_dir:
                scan_config.output_dir = output
            
            if allow_subdomains:
                scan_config.allow_subdomains = allow_subdomains
            
            if include:
                scan_config.include_paths = list(include)
            
            if exclude:
                scan_config.exclude_paths = list(exclude)
            
            if headers:
                custom_headers = {}
                for header in headers:
                    if '=' in header:
                        key, value = header.split('=', 1)
                        custom_headers[key] = value
                scan_config.headers = custom_headers
            
            if user_agent:
                scan_config.user_agent = user_agent
            
            if enable:
                # Convert enabled checks to vulnerability types
                from .models import VulnerabilityType
                enabled_types = []
                for check in enable:
                    for vt in VulnerabilityType:
                        if check.lower() in vt.value.lower():
                            enabled_types.append(vt)
                            break
                if enabled_types:
                    scan_config.enable_checks = enabled_types
            
        else:
            # Create configuration from command line options
            from .models import ScanConfig, VulnerabilityType
            
            # Parse enabled checks
            enabled_types = list(VulnerabilityType)  # Default to all
            if enable:
                enabled_types = []
                for check in enable:
                    for vt in VulnerabilityType:
                        if check.lower() in vt.value.lower():
                            enabled_types.append(vt)
                            break
            
            # Parse custom headers
            custom_headers = {}
            if headers:
                for header in headers:
                    if '=' in header:
                        key, value = header.split('=', 1)
                        custom_headers[key] = value
            
            # Parse include/exclude paths
            include_paths = list(include) if include else []
            exclude_paths = list(exclude) if exclude else []
            
            scan_config = ScanConfig(
                base_url=url,
                max_depth=depth,
                max_pages=max_pages,
                rate_limit=rate,
                timeout=timeout,
                output_dir=output,
                enable_checks=enabled_types,
                allow_subdomains=allow_subdomains,
                include_paths=include_paths,
                exclude_paths=exclude_paths,
                headers=custom_headers,
                user_agent=user_agent or "WebSec-Scanner/1.0.0"
            )
        
        # Validate configuration
        config_manager = ConfigManager()
        validation_issues = config_manager.validate_config(scan_config)
        if validation_issues:
            logger.warning("Configuration validation issues:")
            for issue in validation_issues:
                logger.warning(f"  - {issue}")
        
        # Run the scan
        logger.info("Starting vulnerability scan...")
        scanner = WebSecScanner(scan_config)
        result = scanner.run_scan()
        
        if result.status == "completed":
            click.echo(click.style("\n✅ Scan completed successfully!", fg='green', bold=True))
            sys.exit(0)
        else:
            click.echo(click.style(f"\n❌ Scan failed: {result.error_message}", fg='red', bold=True))
            sys.exit(1)
            
    except Exception as e:
        logger.error(f"Scan failed: {str(e)}")
        click.echo(click.style(f"\n❌ Error: {str(e)}", fg='red'))
        sys.exit(1)


@cli.command()
@click.option('--output', '-o', default='./config.yaml', help='Output file path (default: ./config.yaml)')
def init(output: str) -> None:
    """Create a default configuration file."""
    try:
        config_path = create_default_config_file(output)
        click.echo(click.style(f"✅ Configuration file created: {config_path}", fg='green'))
        click.echo("Edit the configuration file and then run: websec-scan --config config.yaml")
    except Exception as e:
        click.echo(click.style(f"❌ Error creating configuration file: {str(e)}", fg='red'))
        sys.exit(1)


@cli.command()
@click.argument('config_file')
def validate(config_file: str) -> None:
    """Validate a configuration file."""
    try:
        config_manager = ConfigManager(config_file)
        config = config_manager.load_config()
        
        # Validate configuration
        issues = config_manager.validate_config(config)
        
        if not issues:
            click.echo(click.style("✅ Configuration file is valid!", fg='green'))
        else:
            click.echo(click.style("⚠️  Configuration validation issues found:", fg='yellow'))
            for issue in issues:
                click.echo(f"  - {issue}")
            sys.exit(1)
            
    except Exception as e:
        click.echo(click.style(f"❌ Error validating configuration: {str(e)}", fg='red'))
        sys.exit(1)


@cli.command()
def info() -> None:
    """Display information about WebSec Scanner."""
    display_banner()
    
    info_text = """
    WebSec Scanner is a production-grade web application vulnerability scanner
    designed for security professionals and penetration testers.
    
    Features:
    • SQL Injection detection
    • Cross-Site Scripting (XSS) detection
    • CSRF vulnerability detection
    • SSL/TLS security checks
    • Intelligent web crawling
    • Comprehensive reporting
    
    For more information, visit: https://github.com/example/websec-scanner
    
    Remember: This tool is for AUTHORIZED testing only!
    """
    
    click.echo(info_text)


def main() -> None:
    """Main entry point for the CLI."""
    try:
        cli()
    except KeyboardInterrupt:
        click.echo("\n\nScan interrupted by user.")
        sys.exit(1)
    except Exception as e:
        click.echo(click.style(f"\n❌ Unexpected error: {str(e)}", fg='red'))
        sys.exit(1)


if __name__ == "__main__":
    main()
