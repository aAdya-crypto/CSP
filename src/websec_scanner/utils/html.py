"""HTML parsing utilities for WebSec Scanner."""

import re
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup, Tag


class HTMLParser:
    """HTML parser for extracting links, forms, and other elements."""
    
    def __init__(self, base_url: str):
        """Initialize HTML parser.
        
        Args:
            base_url: Base URL for resolving relative links
        """
        self.base_url = base_url
        self.soup: Optional[BeautifulSoup] = None
    
    def parse_html(self, html_content: str) -> None:
        """Parse HTML content.
        
        Args:
            html_content: HTML content to parse
        """
        self.soup = BeautifulSoup(html_content, 'lxml')
    
    def extract_links(self) -> List[str]:
        """Extract all links from the HTML.
        
        Returns:
            List of absolute URLs
        """
        if not self.soup:
            return []
        
        links = []
        for link in self.soup.find_all('a', href=True):
            href = link.get('href', '').strip()
            if href:
                absolute_url = self._normalize_url(href)
                if absolute_url:
                    links.append(absolute_url)
        
        return links
    
    def extract_forms(self) -> List[Dict[str, Any]]:
        """Extract all forms from the HTML.
        
        Returns:
            List of form dictionaries
        """
        if not self.soup:
            return []
        
        forms = []
        for form in self.soup.find_all('form'):
            form_data = self._extract_form_data(form)
            if form_data:
                forms.append(form_data)
        
        return forms
    
    def extract_inputs(self) -> List[Dict[str, Any]]:
        """Extract all input fields from the HTML.
        
        Returns:
            List of input field dictionaries
        """
        if not self.soup:
            return []
        
        inputs = []
        for input_tag in self.soup.find_all('input'):
            input_data = self._extract_input_data(input_tag)
            if input_data:
                inputs.append(input_data)
        
        return inputs
    
    def extract_parameters(self) -> List[str]:
        """Extract potential parameter names from the HTML.
        
        Returns:
            List of parameter names
        """
        if not self.soup:
            return []
        
        parameters = set()
        
        # Extract from input names
        for input_tag in self.soup.find_all('input', attrs={'name': True}):
            name = input_tag.get('name', '').strip()
            if name:
                parameters.add(name)
        
        # Extract from form field names
        for form in self.soup.find_all('form'):
            for field in form.find_all(['input', 'select', 'textarea'], attrs={'name': True}):
                name = field.get('name', '').strip()
                if name:
                    parameters.add(name)
        
        # Extract from URL patterns in href attributes
        for link in self.soup.find_all('a', href=True):
            href = link.get('href', '')
            url_params = self._extract_url_parameters(href)
            parameters.update(url_params)
        
        return list(parameters)
    
    def extract_meta_tags(self) -> Dict[str, str]:
        """Extract meta tags from the HTML.
        
        Returns:
            Dictionary of meta tag name-value pairs
        """
        if not self.soup:
            return {}
        
        meta_tags = {}
        for meta in self.soup.find_all('meta'):
            name = meta.get('name', meta.get('property', ''))
            content = meta.get('content', '')
            if name and content:
                meta_tags[name] = content
        
        return meta_tags
    
    def extract_scripts(self) -> List[str]:
        """Extract script sources from the HTML.
        
        Returns:
            List of script source URLs
        """
        if not self.soup:
            return []
        
        scripts = []
        for script in self.soup.find_all('script', src=True):
            src = script.get('src', '').strip()
            if src:
                absolute_url = self._normalize_url(src)
                if absolute_url:
                    scripts.append(absolute_url)
        
        return scripts
    
    def extract_stylesheets(self) -> List[str]:
        """Extract stylesheet sources from the HTML.
        
        Returns:
            List of stylesheet URLs
        """
        if not self.soup:
            return []
        
        stylesheets = []
        for link in self.soup.find_all('link', rel='stylesheet'):
            href = link.get('href', '').strip()
            if href:
                absolute_url = self._normalize_url(href)
                if absolute_url:
                    stylesheets.append(absolute_url)
        
        return stylesheets
    
    def extract_comments(self) -> List[str]:
        """Extract HTML comments from the page.
        
        Returns:
            List of comment strings
        """
        if not self.soup:
            return []
        
        comments = []
        for comment in self.soup.find_all(string=lambda text: isinstance(text, str) and text.strip().startswith('<!--')):
            comment_text = comment.strip()
            if comment_text.startswith('<!--') and comment_text.endswith('-->'):
                comment_text = comment_text[4:-3].strip()
                if comment_text:
                    comments.append(comment_text)
        
        return comments
    
    def _extract_form_data(self, form: Tag) -> Optional[Dict[str, Any]]:
        """Extract data from a form element.
        
        Args:
            form: BeautifulSoup form tag
            
        Returns:
            Form data dictionary or None
        """
        try:
            action = form.get('action', '')
            method = form.get('method', 'GET').upper()
            enctype = form.get('enctype', 'application/x-www-form-urlencoded')
            
            # Extract form fields
            fields = []
            for field in form.find_all(['input', 'select', 'textarea']):
                field_data = self._extract_field_data(field)
                if field_data:
                    fields.append(field_data)
            
            # Normalize action URL
            if action:
                action = self._normalize_url(action)
            else:
                action = self.base_url
            
            return {
                'action': action,
                'method': method,
                'enctype': enctype,
                'fields': fields,
                'id': form.get('id', ''),
                'class': form.get('class', []),
                'name': form.get('name', '')
            }
        except Exception:
            return None
    
    def _extract_field_data(self, field: Tag) -> Optional[Dict[str, Any]]:
        """Extract data from a form field.
        
        Args:
            field: BeautifulSoup field tag
            
        Returns:
            Field data dictionary or None
        """
        try:
            field_type = field.get('type', 'text')
            name = field.get('name', '')
            value = field.get('value', '')
            required = field.get('required') is not None
            disabled = field.get('disabled') is not None
            
            field_data = {
                'type': field_type,
                'name': name,
                'value': value,
                'required': required,
                'disabled': disabled,
                'id': field.get('id', ''),
                'class': field.get('class', []),
                'placeholder': field.get('placeholder', '')
            }
            
            # Handle select elements
            if field.name == 'select':
                options = []
                for option in field.find_all('option'):
                    option_value = option.get('value', option.get_text(strip=True))
                    option_text = option.get_text(strip=True)
                    selected = option.get('selected') is not None
                    options.append({
                        'value': option_value,
                        'text': option_text,
                        'selected': selected
                    })
                field_data['options'] = options
            
            # Handle textarea elements
            elif field.name == 'textarea':
                field_data['rows'] = field.get('rows', '')
                field_data['cols'] = field.get('cols', '')
                field_data['maxlength'] = field.get('maxlength', '')
            
            return field_data
        except Exception:
            return None
    
    def _extract_input_data(self, input_tag: Tag) -> Optional[Dict[str, Any]]:
        """Extract data from an input element.
        
        Args:
            input_tag: BeautifulSoup input tag
            
        Returns:
            Input data dictionary or None
        """
        try:
            input_type = input_tag.get('type', 'text')
            name = input_tag.get('name', '')
            value = input_tag.get('value', '')
            required = input_tag.get('required') is not None
            disabled = input_tag.get('disabled') is not None
            
            input_data = {
                'type': input_type,
                'name': name,
                'value': value,
                'required': required,
                'disabled': disabled,
                'id': input_tag.get('id', ''),
                'class': input_tag.get('class', []),
                'placeholder': input_tag.get('placeholder', ''),
                'maxlength': input_tag.get('maxlength', ''),
                'minlength': input_tag.get('minlength', ''),
                'pattern': input_tag.get('pattern', ''),
                'autocomplete': input_tag.get('autocomplete', '')
            }
            
            # Handle specific input types
            if input_type == 'checkbox':
                input_data['checked'] = input_tag.get('checked') is not None
            elif input_type == 'radio':
                input_data['checked'] = input_tag.get('checked') is not None
            elif input_type in ['file', 'image']:
                input_data['accept'] = input_tag.get('accept', '')
                input_data['multiple'] = input_tag.get('multiple') is not None
            
            return input_data
        except Exception:
            return None
    
    def _extract_url_parameters(self, url: str) -> Set[str]:
        """Extract parameter names from a URL.
        
        Args:
            url: URL to extract parameters from
            
        Returns:
            Set of parameter names
        """
        parameters = set()
        
        try:
            parsed = urlparse(url)
            if parsed.query:
                query_params = parsed.query.split('&')
                for param in query_params:
                    if '=' in param:
                        param_name = param.split('=')[0].strip()
                        if param_name:
                            parameters.add(param_name)
        except Exception:
            pass
        
        return parameters
    
    def _normalize_url(self, url: str) -> Optional[str]:
        """Normalize a URL relative to the base URL.
        
        Args:
            url: URL to normalize
            
        Returns:
            Normalized absolute URL or None if invalid
        """
        if not url:
            return None
        
        try:
            # Skip javascript: and data: URLs
            if url.startswith(('javascript:', 'data:', 'mailto:', 'tel:')):
                return None
            
            # Skip anchor links
            if url.startswith('#'):
                return None
            
            # Normalize the URL
            normalized = urljoin(self.base_url, url)
            
            # Validate the result
            parsed = urlparse(normalized)
            if not parsed.scheme or not parsed.netloc:
                return None
            
            return normalized
        except Exception:
            return None
    
    def find_text_content(self, selector: str) -> List[str]:
        """Find text content using CSS selector.
        
        Args:
            selector: CSS selector string
            
        Returns:
            List of text content strings
        """
        if not self.soup:
            return []
        
        try:
            elements = self.soup.select(selector)
            return [elem.get_text(strip=True) for elem in elements if elem.get_text(strip=True)]
        except Exception:
            return []
    
    def find_attributes(self, selector: str, attribute: str) -> List[str]:
        """Find attribute values using CSS selector.
        
        Args:
            selector: CSS selector string
            attribute: Attribute name to extract
            
        Returns:
            List of attribute values
        """
        if not self.soup:
            return []
        
        try:
            elements = self.soup.select(selector)
            return [elem.get(attribute, '') for elem in elements if elem.get(attribute)]
        except Exception:
            return []
    
    def has_content(self, text: str, case_sensitive: bool = False) -> bool:
        """Check if the page contains specific text.
        
        Args:
            text: Text to search for
            case_sensitive: Whether search should be case sensitive
            
        Returns:
            True if text is found
        """
        if not self.soup:
            return False
        
        page_text = self.soup.get_text()
        if not case_sensitive:
            page_text = page_text.lower()
            text = text.lower()
        
        return text in page_text
    
    def get_page_title(self) -> str:
        """Get the page title.
        
        Returns:
            Page title or empty string
        """
        if not self.soup:
            return ""
        
        title_tag = self.soup.find('title')
        if title_tag:
            return title_tag.get_text(strip=True)
        
        return ""
    
    def get_page_language(self) -> str:
        """Get the page language.
        
        Returns:
            Page language or empty string
        """
        if not self.soup:
            return ""
        
        html_tag = self.soup.find('html')
        if html_tag:
            lang = html_tag.get('lang', '')
            if lang:
                return lang
        
        # Try to get from meta tag
        meta_lang = self.soup.find('meta', attrs={'http-equiv': 'content-language'})
        if meta_lang:
            return meta_lang.get('content', '')
        
        return ""


def parse_html_content(html_content: str, base_url: str) -> HTMLParser:
    """Parse HTML content and return a parser instance.
    
    Args:
        html_content: HTML content to parse
        base_url: Base URL for resolving relative links
        
    Returns:
        HTMLParser instance
    """
    parser = HTMLParser(base_url)
    parser.parse_html(html_content)
    return parser


def extract_links_from_html(html_content: str, base_url: str) -> List[str]:
    """Extract all links from HTML content.
    
    Args:
        html_content: HTML content to parse
        base_url: Base URL for resolving relative links
        
    Returns:
        List of absolute URLs
    """
    parser = parse_html_content(html_content, base_url)
    return parser.extract_links()


def extract_forms_from_html(html_content: str, base_url: str) -> List[Dict[str, Any]]:
    """Extract all forms from HTML content.
    
    Args:
        html_content: HTML content to parse
        base_url: Base URL for resolving relative links
        
    Returns:
        List of form dictionaries
    """
    parser = parse_html_content(html_content, base_url)
    return parser.extract_forms()


def extract_parameters_from_html(html_content: str, base_url: str) -> List[str]:
    """Extract potential parameter names from HTML content.
    
    Args:
        html_content: HTML content to parse
        base_url: Base URL for resolving relative links
        
    Returns:
        List of parameter names
    """
    parser = parse_html_content(html_content, base_url)
    return parser.extract_parameters()
