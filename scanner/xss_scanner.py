import requests
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
from bs4 import BeautifulSoup
import re
import time
import html

class XSSScanner:
    def __init__(self, session, timeout=30):
        self.session = session
        self.timeout = timeout
        self.xss_payloads = [
            # Basic XSS payloads
            "<script>alert('XSS')</script>",
            "<img src=x onerror=alert('XSS')>",
            "<svg onload=alert('XSS')>",
            "javascript:alert('XSS')",
            "<body onload=alert('XSS')>",
            
            # Advanced payloads
            "'\"><script>alert('XSS')</script>",
            "<iframe src=javascript:alert('XSS')>",
            "<details open ontoggle=alert('XSS')>",
            "<marquee onstart=alert('XSS')>",
            "<input onfocus=alert('XSS') autofocus>",
            
            # Encoded payloads
            "%3Cscript%3Ealert('XSS')%3C/script%3E",
            "&#60;script&#62;alert('XSS')&#60;/script&#62;",
            
            # Context-breaking payloads
            "</title><script>alert('XSS')</script>",
            "</textarea><script>alert('XSS')</script>",
            "'; alert('XSS'); //",
            "\"; alert('XSS'); //",
        ]
        
        # Unique identifier for this scan
        self.xss_identifier = "WebSecureXSS" + str(hash(time.time()))[:6]
    
    def scan_url(self, url):
        """Scan URL for XSS vulnerabilities"""
        vulnerabilities = []
        
        try:
            # Test reflected XSS in GET parameters
            reflected_vulns = self._test_reflected_xss(url)
            vulnerabilities.extend(reflected_vulns)
            
            # Test XSS in forms
            form_vulns = self._test_form_xss(url)
            vulnerabilities.extend(form_vulns)
            
            # Test DOM-based XSS (basic check)
            dom_vulns = self._test_dom_xss(url)
            vulnerabilities.extend(dom_vulns)
            
        except Exception as e:
            print(f"Error scanning {url} for XSS: {str(e)}")
        
        return vulnerabilities
    
    def _test_reflected_xss(self, url):
        """Test for reflected XSS in GET parameters"""
        vulnerabilities = []
        parsed_url = urlparse(url)
        
        if not parsed_url.query:
            return vulnerabilities
        
        params = parse_qs(parsed_url.query)
        
        for param_name, param_values in params.items():
            for payload in self.xss_payloads[:8]:  # Test subset of payloads
                try:
                    # Create unique payload for this test
                    unique_payload = payload.replace('XSS', self.xss_identifier)
                    
                    # Create test URL with XSS payload
                    test_params = params.copy()
                    test_params[param_name] = [unique_payload]
                    
                    new_query = urlencode(test_params, doseq=True)
                    test_url = urlunparse((
                        parsed_url.scheme, parsed_url.netloc, parsed_url.path,
                        parsed_url.params, new_query, parsed_url.fragment
                    ))
                    
                    response = self.session.get(test_url, timeout=self.timeout)
                    
                    # Check if payload is reflected and potentially executable
                    if self._is_xss_vulnerable(response.text, unique_payload):
                        severity = self._determine_xss_severity(payload, response.text)
                        
                        vulnerabilities.append({
                            'severity': severity,
                            'title': f'Reflected XSS in parameter: {param_name}',
                            'description': f'The parameter "{param_name}" reflects user input without proper sanitization, making it vulnerable to Cross-Site Scripting attacks.',
                            'url': test_url,
                            'payload': unique_payload,
                            'remediation': 'Encode user input before displaying it. Use Content Security Policy (CSP) headers and validate all input. Consider using a web application firewall.'
                        })
                        break
                    
                    time.sleep(0.3)
                    
                except requests.RequestException:
                    continue
                except Exception:
                    continue
        
        return vulnerabilities
    
    def _test_form_xss(self, url):
        """Test for XSS in form fields"""
        vulnerabilities = []
        
        try:
            response = self.session.get(url, timeout=self.timeout)
            if 'text/html' not in response.headers.get('content-type', ''):
                return vulnerabilities
            
            soup = BeautifulSoup(response.content, 'html.parser')
            forms = soup.find_all('form')
            
            for form in forms:
                action = form.get('action', url)
                method = form.get('method', 'get').lower()
                
                if action.startswith('/'):
                    action = f"{urlparse(url).scheme}://{urlparse(url).netloc}{action}"
                elif not action.startswith('http'):
                    action = url
                
                inputs = form.find_all(['input', 'textarea'])
                form_data = {}
                
                for input_field in inputs:
                    field_name = input_field.get('name')
                    field_type = input_field.get('type', 'text')
                    field_value = input_field.get('value', '')
                    
                    if field_name and field_type.lower() not in ['submit', 'button']:
                        if field_type.lower() == 'hidden':
                            form_data[field_name] = field_value
                        else:
                            form_data[field_name] = 'test'
                
                # Test each form field
                for field_name in form_data.keys():
                    if form_data[field_name] == 'test':  # Don't modify hidden fields
                        for payload in self.xss_payloads[:5]:  # Fewer payloads for forms
                            try:
                                unique_payload = payload.replace('XSS', self.xss_identifier)
                                test_data = form_data.copy()
                                test_data[field_name] = unique_payload
                                
                                if method == 'post':
                                    response = self.session.post(action, data=test_data, timeout=self.timeout)
                                else:
                                    response = self.session.get(action, params=test_data, timeout=self.timeout)
                                
                                if self._is_xss_vulnerable(response.text, unique_payload):
                                    severity = self._determine_xss_severity(payload, response.text)
                                    
                                    vulnerabilities.append({
                                        'severity': severity,
                                        'title': f'XSS in form field: {field_name}',
                                        'description': f'The form field "{field_name}" is vulnerable to Cross-Site Scripting attacks.',
                                        'url': action,
                                        'payload': unique_payload,
                                        'remediation': 'Encode user input before displaying it. Implement proper input validation and use CSP headers. Consider output encoding based on context.'
                                    })
                                    break
                                
                                time.sleep(0.3)
                                
                            except requests.RequestException:
                                continue
                            except Exception:
                                continue
                                
        except Exception as e:
            print(f"Error testing form XSS: {str(e)}")
        
        return vulnerabilities
    
    def _test_dom_xss(self, url):
        """Basic DOM-based XSS detection"""
        vulnerabilities = []
        
        try:
            # Test URL fragment-based XSS
            fragment_payloads = [
                "#<img src=x onerror=alert('DOM-XSS')>",
                "#<script>alert('DOM-XSS')</script>",
                "#javascript:alert('DOM-XSS')"
            ]
            
            for payload in fragment_payloads:
                test_url = url + payload
                
                try:
                    response = self.session.get(test_url, timeout=self.timeout)
                    
                    # Look for JavaScript that processes location.hash or similar
                    if self._contains_dom_xss_sinks(response.text):
                        vulnerabilities.append({
                            'severity': 'medium',
                            'title': 'Potential DOM-based XSS',
                            'description': 'The page contains JavaScript that may process URL fragments unsafely, potentially leading to DOM-based XSS.',
                            'url': test_url,
                            'payload': payload,
                            'remediation': 'Validate and sanitize data from URL fragments, parameters, and other client-side sources before using them in DOM manipulation.'
                        })
                        break
                        
                except requests.RequestException:
                    continue
                    
        except Exception as e:
            print(f"Error testing DOM XSS: {str(e)}")
        
        return vulnerabilities
    
    def _is_xss_vulnerable(self, response_text, payload):
        """Check if the payload appears to be reflected in an executable context"""
        # Remove HTML encoding to check for raw payload
        decoded_response = html.unescape(response_text)
        
        # Check if payload appears in the response
        if self.xss_identifier in decoded_response or self.xss_identifier in response_text:
            # Check if it's in a potentially dangerous context
            soup = BeautifulSoup(response_text, 'html.parser')
            
            # Remove script and style tags to focus on HTML content
            for script in soup(["script", "style"]):
                script.decompose()
            
            # Check if identifier appears in remaining HTML in a way that could be executed
            html_content = str(soup)
            
            # Look for the identifier in contexts that could be dangerous
            dangerous_contexts = [
                f'>{self.xss_identifier}<',  # Between tags
                f'"{self.xss_identifier}"',  # In attribute values
                f"'{self.xss_identifier}'",  # In attribute values
                f'={self.xss_identifier}',   # As attribute value
            ]
            
            return any(context in html_content for context in dangerous_contexts)
        
        return False
    
    def _determine_xss_severity(self, payload, response_text):
        """Determine severity based on payload type and context"""
        if '<script>' in payload.lower():
            return 'high'  # Direct script injection
        elif 'onerror' in payload.lower() or 'onload' in payload.lower():
            return 'high'  # Event handler injection
        elif 'javascript:' in payload.lower():
            return 'high'  # JavaScript protocol
        elif any(tag in payload.lower() for tag in ['<img', '<svg', '<iframe']):
            return 'medium'  # HTML tag injection
        else:
            return 'low'    # Other types
    
    def _contains_dom_xss_sinks(self, response_text):
        """Check for common DOM XSS sinks in JavaScript"""
        dom_sinks = [
            'location.hash',
            'location.search',
            'document.URL',
            'document.documentURI',
            'document.baseURI',
            'window.name',
            'innerHTML',
            'outerHTML',
            'document.write',
            'document.writeln',
            'eval(',
            'setTimeout(',
            'setInterval('
        ]
        
        response_lower = response_text.lower()
        return any(sink.lower() in response_lower for sink in dom_sinks)

