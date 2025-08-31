"""HTTP utility functions for WebSec Scanner."""

import time
from typing import Any, Dict, List, Optional, Tuple, Union
from urllib.parse import urljoin, urlparse

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from ..models import ScanConfig


class RateLimitedSession:
    """A requests session with rate limiting."""
    
    def __init__(self, rate_limit: int = 5):
        """Initialize rate-limited session.
        
        Args:
            rate_limit: Maximum requests per second
        """
        self.rate_limit = rate_limit
        self.min_interval = 1.0 / rate_limit
        self.last_request_time = 0.0
        
        # Create session with retry strategy
        self.session = requests.Session()
        
        # Configure retry strategy
        retry_strategy = Retry(
            total=3,
            backoff_factor=0.5,
            status_forcelist=[429, 500, 502, 503, 504],
        )
        
        adapter = HTTPAdapter(max_retries=retry_strategy)
        self.session.mount("http://", adapter)
        self.session.mount("https://", adapter)
    
    def _wait_for_rate_limit(self) -> None:
        """Wait if necessary to respect rate limit."""
        current_time = time.time()
        time_since_last = current_time - self.last_request_time
        
        if time_since_last < self.min_interval:
            sleep_time = self.min_interval - time_since_last
            time.sleep(sleep_time)
        
        self.last_request_time = time.time()
    
    def get(
        self,
        url: str,
        params: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
        cookies: Optional[Dict[str, str]] = None,
        timeout: int = 10,
        allow_redirects: bool = True,
        max_redirects: int = 5,
        **kwargs: Any
    ) -> requests.Response:
        """Make a rate-limited GET request.
        
        Args:
            url: Target URL
            params: Query parameters
            headers: Request headers
            cookies: Request cookies
            timeout: Request timeout
            allow_redirects: Whether to follow redirects
            max_redirects: Maximum redirects to follow
            **kwargs: Additional arguments for requests.get
            
        Returns:
            Response object
        """
        self._wait_for_rate_limit()
        
        # Set default headers
        if headers is None:
            headers = {}
        
        # Set default user agent if not provided
        if 'User-Agent' not in headers:
            headers['User-Agent'] = 'WebSec-Scanner/1.0.0'
        
        # Configure redirects
        if allow_redirects:
            kwargs['allow_redirects'] = True
            if max_redirects:
                kwargs['max_redirects'] = max_redirects
        
        return self.session.get(
            url=url,
            params=params,
            headers=headers,
            cookies=cookies,
            timeout=timeout,
            **kwargs
        )
    
    def post(
        self,
        url: str,
        data: Optional[Union[Dict[str, Any], str]] = None,
        json: Optional[Dict[str, Any]] = None,
        params: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
        cookies: Optional[Dict[str, str]] = None,
        timeout: int = 10,
        allow_redirects: bool = True,
        max_redirects: int = 5,
        **kwargs: Any
    ) -> requests.Response:
        """Make a rate-limited POST request.
        
        Args:
            url: Target URL
            data: Form data
            json: JSON data
            params: Query parameters
            headers: Request headers
            cookies: Request cookies
            timeout: Request timeout
            allow_redirects: Whether to follow redirects
            max_redirects: Maximum redirects to follow
            **kwargs: Additional arguments for requests.post
            
        Returns:
            Response object
        """
        self._wait_for_rate_limit()
        
        # Set default headers
        if headers is None:
            headers = {}
        
        # Set default user agent if not provided
        if 'User-Agent' not in headers:
            headers['User-Agent'] = 'WebSec-Scanner/1.0.0'
        
        # Configure redirects
        if allow_redirects:
            kwargs['allow_redirects'] = True
            if max_redirects:
                kwargs['max_redirects'] = max_redirects
        
        return self.session.post(
            url=url,
            data=data,
            json=json,
            params=params,
            headers=headers,
            cookies=cookies,
            timeout=timeout,
            **kwargs
        )
    
    def head(
        self,
        url: str,
        params: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
        cookies: Optional[Dict[str, str]] = None,
        timeout: int = 10,
        allow_redirects: bool = True,
        max_redirects: int = 5,
        **kwargs: Any
    ) -> requests.Response:
        """Make a rate-limited HEAD request.
        
        Args:
            url: Target URL
            params: Query parameters
            headers: Request headers
            cookies: Request cookies
            timeout: Request timeout
            allow_redirects: Whether to follow redirects
            max_redirects: Maximum redirects to follow
            **kwargs: Additional arguments for requests.head
            
        Returns:
            Response object
        """
        self._wait_for_rate_limit()
        
        # Set default headers
        if headers is None:
            headers = {}
        
        # Set default user agent if not provided
        if 'User-Agent' not in headers:
            headers['User-Agent'] = 'WebSec-Scanner/1.0.0'
        
        # Configure redirects
        if allow_redirects:
            kwargs['allow_redirects'] = True
            if max_redirects:
                kwargs['max_redirects'] = max_redirects
        
        return self.session.head(
            url=url,
            params=params,
            headers=headers,
            cookies=cookies,
            timeout=timeout,
            **kwargs
        )
    
    def close(self) -> None:
        """Close the session."""
        self.session.close()


class HTTPClient:
    """HTTP client for making requests with proper error handling."""
    
    def __init__(self, config: ScanConfig):
        """Initialize HTTP client.
        
        Args:
            config: Scan configuration
        """
        self.config = config
        self.session = RateLimitedSession(config.rate_limit)
        
        # Set default headers
        if config.headers:
            self.session.session.headers.update(config.headers)
        
        # Set default cookies
        if config.cookies:
            self.session.session.cookies.update(config.cookies)
        
        # Set user agent
        self.session.session.headers['User-Agent'] = config.user_agent
    
    def make_request(
        self,
        method: str,
        url: str,
        **kwargs: Any
    ) -> Tuple[Optional[requests.Response], Optional[str]]:
        """Make an HTTP request with error handling.
        
        Args:
            method: HTTP method
            url: Target URL
            **kwargs: Additional arguments for the request
            
        Returns:
            Tuple of (response, error_message)
        """
        try:
            # Validate URL is within scope
            if not self._is_url_in_scope(url):
                return None, f"URL {url} is outside the allowed scope"
            
            # Set default timeout
            if 'timeout' not in kwargs:
                kwargs['timeout'] = self.config.timeout
            
            # Set redirect handling
            if 'allow_redirects' not in kwargs:
                kwargs['allow_redirects'] = self.config.follow_redirects
            
            if 'max_redirects' not in kwargs:
                kwargs['max_redirects'] = self.config.max_redirects
            
            # Make request based on method
            if method.upper() == 'GET':
                response = self.session.get(url, **kwargs)
            elif method.upper() == 'POST':
                response = self.session.post(url, **kwargs)
            elif method.upper() == 'HEAD':
                response = self.session.head(url, **kwargs)
            else:
                return None, f"Unsupported HTTP method: {method}"
            
            return response, None
            
        except requests.exceptions.Timeout:
            return None, f"Request timeout for {url}"
        except requests.exceptions.ConnectionError:
            return None, f"Connection error for {url}"
        except requests.exceptions.TooManyRedirects:
            return None, f"Too many redirects for {url}"
        except requests.exceptions.RequestException as e:
            return None, f"Request failed for {url}: {str(e)}"
        except Exception as e:
            return None, f"Unexpected error for {url}: {str(e)}"
    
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
    
    def get_page_content(self, url: str) -> Tuple[Optional[str], Optional[str]]:
        """Get page content with error handling.
        
        Args:
            url: Target URL
            
        Returns:
            Tuple of (content, error_message)
        """
        response, error = self.make_request('GET', url)
        if error:
            return None, error
        
        if response is None:
            return None, "No response received"
        
        try:
            # Check if response is HTML
            content_type = response.headers.get('content-type', '').lower()
            if 'text/html' not in content_type and 'text/plain' not in content_type:
                return None, f"Non-HTML content type: {content_type}"
            
            # Decode content
            response.raise_for_status()
            content = response.text
            
            return content, None
            
        except requests.exceptions.HTTPError as e:
            return None, f"HTTP error {e.response.status_code}: {e.response.reason}"
        except UnicodeDecodeError as e:
            return None, f"Unicode decode error: {str(e)}"
        except Exception as e:
            return None, f"Error processing response: {str(e)}"
    
    def check_url_exists(self, url: str) -> Tuple[bool, Optional[str]]:
        """Check if URL exists using HEAD request.
        
        Args:
            url: Target URL
            
        Returns:
            Tuple of (exists, error_message)
        """
        response, error = self.make_request('HEAD', url)
        if error:
            return False, error
        
        if response is None:
            return False, "No response received"
        
        return response.status_code < 400, None
    
    def close(self) -> None:
        """Close the HTTP client."""
        self.session.close()


def create_http_client(config: ScanConfig) -> HTTPClient:
    """Create an HTTP client with the given configuration.
    
    Args:
        config: Scan configuration
        
    Returns:
        HTTP client instance
    """
    return HTTPClient(config)


def normalize_url(url: str, base_url: str) -> str:
    """Normalize a URL relative to a base URL.
    
    Args:
        url: URL to normalize
        base_url: Base URL for resolution
        
    Returns:
        Normalized absolute URL
    """
    if not url:
        return base_url
    
    # If URL is already absolute, return as is
    if url.startswith(('http://', 'https://')):
        return url
    
    # If URL starts with //, add scheme from base
    if url.startswith('//'):
        base_parsed = urlparse(base_url)
        return f"{base_parsed.scheme}:{url}"
    
    # If URL starts with /, it's absolute path
    if url.startswith('/'):
        base_parsed = urlparse(base_url)
        return f"{base_parsed.scheme}://{base_parsed.netloc}{url}"
    
    # Otherwise, it's a relative path
    return urljoin(base_url, url)


def is_same_domain(url1: str, url2: str) -> bool:
    """Check if two URLs belong to the same domain.
    
    Args:
        url1: First URL
        url2: Second URL
        
    Returns:
        True if URLs belong to the same domain
    """
    try:
        parsed1 = urlparse(url1)
        parsed2 = urlparse(url2)
        return parsed1.netloc == parsed2.netloc
    except Exception:
        return False


def get_domain(url: str) -> str:
    """Extract domain from URL.
    
    Args:
        url: URL to extract domain from
        
    Returns:
        Domain string
    """
    try:
        parsed = urlparse(url)
        return parsed.netloc
    except Exception:
        return ""
