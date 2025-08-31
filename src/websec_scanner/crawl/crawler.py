"""Web crawler for discovering pages and forms."""

import time
from collections import deque
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urljoin, urlparse

from ..models import Target, ScanConfig
from ..utils.http import HTTPClient, normalize_url
from ..utils.html import HTMLParser, extract_links_from_html, extract_forms_from_html
from ..utils.logging import get_global_logger


class WebCrawler:
    """Web crawler for discovering pages and forms."""
    
    def __init__(self, config: ScanConfig, http_client: HTTPClient):
        """Initialize the web crawler.
        
        Args:
            config: Scan configuration
            http_client: HTTP client for making requests
        """
        self.config = config
        self.http_client = http_client
        self.logger = get_global_logger()
        
        # Crawling state
        self.visited_urls: Set[str] = set()
        self.url_queue: deque = deque()
        self.discovered_targets: List[Target] = []
        self.discovered_forms: List[Dict[str, Any]] = []
        
        # Statistics
        self.pages_discovered = 0
        self.pages_scanned = 0
        self.forms_discovered = 0
        self.start_time = time.time()
    
    def crawl(self) -> List[Target]:
        """Start crawling the website.
        
        Returns:
            List of discovered targets
        """
        self.logger.info(f"Starting crawl of {self.config.base_url}")
        self.logger.info(f"Max depth: {self.config.max_depth}, Max pages: {self.config.max_pages}")
        
        # Start with the base URL
        base_url = str(self.config.base_url)
        self.url_queue.append((base_url, 0))  # (url, depth)
        
        while self.url_queue and self.pages_scanned < self.config.max_pages:
            current_url, current_depth = self.url_queue.popleft()
            
            # Skip if already visited or depth limit exceeded
            if current_url in self.visited_urls or current_depth > self.config.max_depth:
                continue
            
            # Skip if URL is not in scope
            if not self._is_url_in_scope(current_url):
                continue
            
            # Mark as visited
            self.visited_urls.add(current_url)
            
            try:
                # Crawl the page
                self._crawl_page(current_url, current_depth)
                self.pages_scanned += 1
                
                # Log progress
                if self.pages_scanned % 10 == 0:
                    self.logger.info(f"Crawled {self.pages_scanned} pages, discovered {len(self.discovered_targets)} targets")
                
            except Exception as e:
                self.logger.error(f"Error crawling {current_url}: {str(e)}")
        
        self.logger.info(f"Crawl completed. Pages scanned: {self.pages_scanned}, Targets discovered: {len(self.discovered_targets)}")
        return self.discovered_targets
    
    def _crawl_page(self, url: str, depth: int) -> None:
        """Crawl a single page.
        
        Args:
            url: URL to crawl
            depth: Current crawl depth
        """
        self.logger.debug(f"Crawling {url} at depth {depth}")
        
        # Get page content
        content, error = self.http_client.get_page_content(url)
        if error:
            self.logger.debug(f"Failed to get content for {url}: {error}")
            return
        
        if not content:
            return
        
        # Parse HTML content
        html_parser = HTMLParser(url)
        html_parser.parse_html(content)
        
        # Extract links
        links = html_parser.extract_links()
        self._process_links(links, depth + 1)
        
        # Extract forms
        forms = html_parser.extract_forms()
        self._process_forms(forms, url, depth)
        
        # Extract parameters from current page
        parameters = html_parser.extract_parameters()
        if parameters:
            self._create_target_from_url(url, parameters, depth)
        
        self.pages_discovered += 1
    
    def _process_links(self, links: List[str], next_depth: int) -> None:
        """Process discovered links.
        
        Args:
            links: List of discovered links
            next_depth: Depth for the next level
        """
        for link in links:
            if link not in self.visited_urls and next_depth <= self.config.max_depth:
                # Normalize URL
                normalized_url = normalize_url(link, str(self.config.base_url))
                if normalized_url:
                    self.url_queue.append((normalized_url, next_depth))
    
    def _process_forms(self, forms: List[Dict[str, Any]], source_url: str, depth: int) -> None:
        """Process discovered forms.
        
        Args:
            forms: List of discovered forms
            source_url: URL where forms were discovered
            depth: Current depth
        """
        for form in forms:
            self.forms_discovered += 1
            self.discovered_forms.append(form)
            
            # Create target from form
            target = self._create_target_from_form(form, source_url, depth)
            if target:
                self.discovered_targets.append(target)
    
    def _create_target_from_form(self, form: Dict[str, Any], source_url: str, depth: int) -> Optional[Target]:
        """Create a target from a discovered form.
        
        Args:
            form: Form data
            source_url: URL where form was discovered
            depth: Current depth
            
        Returns:
            Target instance or None
        """
        try:
            from ..models import Target
            
            # Extract form fields
            form_data = {}
            if 'fields' in form:
                for field in form['fields']:
                    field_name = field.get('name', '')
                    field_value = field.get('value', '')
                    if field_name:
                        form_data[field_name] = field_value
            
            # Create target
            target = Target(
                url=form.get('action', source_url),
                method=form.get('method', 'POST'),
                form_data=form_data,
                source_path=source_url,
                depth=depth
            )
            
            return target
            
        except Exception as e:
            self.logger.error(f"Error creating target from form: {str(e)}")
            return None
    
    def _create_target_from_url(self, url: str, parameters: List[str], depth: int) -> None:
        """Create targets from URL parameters.
        
        Args:
            url: URL with parameters
            parameters: List of parameter names
            depth: Current depth
        """
        try:
            from ..models import Target
            
            # Create a target for each parameter
            for param in parameters:
                target = Target(
                    url=url,
                    method='GET',
                    parameters={param: 'test_value'},
                    source_path=url,
                    depth=depth
                )
                self.discovered_targets.append(target)
                
        except Exception as e:
            self.logger.error(f"Error creating target from URL: {str(e)}")
    
    def _is_url_in_scope(self, url: str) -> bool:
        """Check if URL is within the allowed scope.
        
        Args:
            url: URL to check
            
        Returns:
            True if URL is in scope
        """
        try:
            parsed_url = urlparse(url)
            base_parsed = urlparse(str(self.config.base_url))
            
            # Check scheme
            if parsed_url.scheme != base_parsed.scheme:
                return False
            
            # Check host
            if not self.config.allow_subdomains:
                if parsed_url.netloc != base_parsed.netloc:
                    return False
            else:
                # Allow subdomains but not parent domains
                if not parsed_url.netloc.endswith(base_parsed.netloc):
                    return False
            
            # Check path restrictions
            if not self.config.is_path_allowed(parsed_url.path):
                return False
            
            return True
            
        except Exception:
            return False
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get crawling statistics.
        
        Returns:
            Dictionary with crawling statistics
        """
        end_time = time.time()
        duration = end_time - self.start_time
        
        return {
            'pages_discovered': self.pages_discovered,
            'pages_scanned': self.pages_scanned,
            'forms_discovered': self.forms_discovered,
            'targets_discovered': len(self.discovered_targets),
            'urls_visited': len(self.visited_urls),
            'crawl_duration': duration,
            'crawl_rate': self.pages_scanned / duration if duration > 0 else 0
        }
    
    def get_discovered_targets(self) -> List[Target]:
        """Get all discovered targets.
        
        Returns:
            List of discovered targets
        """
        return self.discovered_targets.copy()
    
    def get_discovered_forms(self) -> List[Dict[str, Any]]:
        """Get all discovered forms.
        
        Returns:
            List of discovered forms
        """
        return self.discovered_forms.copy()
    
    def reset(self) -> None:
        """Reset the crawler state."""
        self.visited_urls.clear()
        self.url_queue.clear()
        self.discovered_targets.clear()
        self.discovered_forms.clear()
        self.pages_discovered = 0
        self.pages_scanned = 0
        self.forms_discovered = 0
        self.start_time = time.time()


class CrawlerManager:
    """Manager for coordinating multiple crawlers."""
    
    def __init__(self, config: ScanConfig, http_client: HTTPClient):
        """Initialize the crawler manager.
        
        Args:
            config: Scan configuration
            http_client: HTTP client for making requests
        """
        self.config = config
        self.http_client = http_client
        self.crawler = WebCrawler(config, http_client)
    
    def start_crawl(self) -> List[Target]:
        """Start the crawling process.
        
        Returns:
            List of discovered targets
        """
        return self.crawler.crawl()
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get crawling statistics.
        
        Returns:
            Dictionary with crawling statistics
        """
        return self.crawler.get_statistics()
    
    def get_targets(self) -> List[Target]:
        """Get discovered targets.
        
        Returns:
            List of discovered targets
        """
        return self.crawler.get_discovered_targets()
    
    def reset(self) -> None:
        """Reset the crawler."""
        self.crawler.reset()


def create_crawler(config: ScanConfig, http_client: HTTPClient) -> CrawlerManager:
    """Create a crawler manager.
    
    Args:
        config: Scan configuration
        http_client: HTTP client for making requests
        
    Returns:
        Crawler manager instance
    """
    return CrawlerManager(config, http_client)
