import requests
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
import logging
import threading
from queue import Queue, Empty
from database.database import DatabaseManager
from database.models import ScanStatus, VulnerabilityType, SeverityLevel
import hashlib

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class WebSecureScanner:
    def __init__(self, max_depth=3, max_concurrent_requests=10, request_timeout=30, 
                 max_urls_per_scan=50, crawl_delay=0.5, **kwargs):
        self.max_depth = max_depth
        self.max_concurrent_requests = max_concurrent_requests
        self.request_timeout = request_timeout
        self.max_urls_per_scan = max_urls_per_scan
        self.crawl_delay = crawl_delay
        
        # Initialize session with proper headers
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': kwargs.get('user_agent', 'WebSecure-Pro/1.0'),
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
            'Accept-Language': 'en-US,en;q=0.5',
            'Accept-Encoding': 'gzip, deflate',
            'Connection': 'keep-alive'
        })
        
        # URL tracking
        self.discovered_urls = set()
        self.scanned_urls = set()
        self.url_queue = Queue()
        self.failed_urls = set()
        
        # Scanner control
        self._stop_event = threading.Event()
        self.scan_id = None
        
        # Statistics
        self.total_requests = 0
        self.failed_requests = 0
        self.response_times = []
    
    def scan_website(self, target_url, scan_id):
        """Main scanning method with comprehensive vulnerability detection"""
        self.scan_id = scan_id
        
        try:
            logger.info(f"Starting comprehensive scan for {target_url}")
            DatabaseManager.start_scan(scan_id)
            
            # Phase 1: URL Discovery
            DatabaseManager.update_scan_progress(scan_id, 10, "URL Discovery")
            self._crawl_website(target_url)
            
            if self._stop_event.is_set():
                return
            
            # Phase 2: Vulnerability Scanning
            DatabaseManager.update_scan_progress(scan_id, 30, "Vulnerability Scanning")
            vulnerability_counts = self._run_vulnerability_scans()
            
            if self._stop_event.is_set():
                return
            
            # Phase 3: SSL/TLS Analysis
            DatabaseManager.update_scan_progress(scan_id, 80, "SSL/TLS Analysis")
            self._run_ssl_analysis(target_url)
            
            # Phase 4: Security Headers Check
            DatabaseManager.update_scan_progress(scan_id, 90, "Security Headers Analysis")
            self._check_security_headers(target_url)
            
            # Calculate final statistics
            scan_stats = {
                'total_requests': self.total_requests,
                'failed_requests': self.failed_requests,
                'avg_response_time': sum(self.response_times) / len(self.response_times) if self.response_times else 0
            }
            
            # Complete the scan
            DatabaseManager.update_scan_status(
                scan_id, 
                ScanStatus.COMPLETED, 
                vulnerability_counts,
                scan_stats=scan_stats
            )
            
            logger.info(f"Scan completed successfully for {target_url}")
            
        except Exception as e:
            logger.error(f"Scan failed: {str(e)}")
            DatabaseManager.update_scan_status(scan_id, ScanStatus.FAILED, error_message=str(e))
    
    def _crawl_website(self, base_url, current_depth=0):
        """Crawl website to discover URLs"""
        if current_depth >= self.max_depth or len(self.discovered_urls) >= self.max_urls_per_scan:
            return
        
        if self._stop_event.is_set():
            return
        
        try:
            start_time = time.time()
            response = self.session.get(base_url, timeout=self.request_timeout)
            response_time = time.time() - start_time
            
            self.total_requests += 1
            self.response_times.append(response_time)
            
            # Add to scanned URLs
            DatabaseManager.add_scanned_url(
                self.scan_id,
                base_url,
                scanned_at=time.time(),
                response_status=response.status_code,
                response_time=response_time,
                content_type=response.headers.get('content-type', ''),
                content_length=len(response.content)
            )
            
            response.raise_for_status()
            self.discovered_urls.add(base_url)
            
            # Update progress
            DatabaseManager.update_scan_progress(
                self.scan_id, 
                min(10 + (len(self.discovered_urls) / self.max_urls_per_scan) * 20, 30),
                f"Discovered {len(self.discovered_urls)} URLs",
                current_url=base_url,
                urls_discovered=len(self.discovered_urls)
            )
            
            if 'text/html' in response.headers.get('content-type', ''):
                soup = BeautifulSoup(response.content, 'html.parser')
                
                # Find all links
                for link in soup.find_all('a', href=True):
                    if self._stop_event.is_set():
                        break
                        
                    url = urljoin(base_url, link['href'])
                    parsed_url = urlparse(url)
                    base_parsed = urlparse(base_url)
                    
                    # Only scan same domain
                    if (parsed_url.netloc == base_parsed.netloc and 
                        url not in self.discovered_urls and 
                        len(self.discovered_urls) < self.max_urls_per_scan):
                        
                        # Check if URL should be excluded
                        if not self._should_exclude_url(url):
                            self._crawl_website(url, current_depth + 1)
            
            time.sleep(self.crawl_delay)
            
        except requests.RequestException as e:
            self.failed_requests += 1
            self.failed_urls.add(base_url)
            logger.warning(f"Failed to crawl {base_url}: {str(e)}")
        except Exception as e:
            logger.error(f"Unexpected error crawling {base_url}: {str(e)}")
    
    def _should_exclude_url(self, url):
        """Check if URL should be excluded from scanning"""
        excluded_extensions = ['.pdf', '.jpg', '.jpeg', '.png', '.gif', '.css', '.js', '.ico', '.zip', '.tar', '.gz']
        parsed = urlparse(url)
        
        # Check file extensions
        for ext in excluded_extensions:
            if parsed.path.lower().endswith(ext):
                return True
        
        # Check for common non-scannable paths
        excluded_paths = ['/logout', '/exit', '/signout', '/admin/logout']
        for path in excluded_paths:
            if path in parsed.path.lower():
                return True
        
        return False
    
    def _run_vulnerability_scans(self):
        """Run all vulnerability scanners"""
        vulnerability_counts = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0}
        
        try:
            # Initialize scanners
            from scanner.sql_injection import SQLInjectionScanner
            from scanner.xss_scanner import XSSScanner
            
            sql_scanner = SQLInjectionScanner(self.session, self.request_timeout)
            xss_scanner = XSSScanner(self.session, self.request_timeout)
            
            urls_to_scan = list(self.discovered_urls)[:20]  # Limit for performance
            
            with ThreadPoolExecutor(max_workers=min(self.max_concurrent_requests, 5)) as executor:
                futures = []
                
                for url in urls_to_scan:
                    if self._stop_event.is_set():
                        break
                    
                    # Submit SQL injection scan
                    futures.append(executor.submit(self._scan_sql_injection, sql_scanner, url))
                    
                    # Submit XSS scan
                    futures.append(executor.submit(self._scan_xss, xss_scanner, url))
                
                # Collect results
                completed = 0
                for future in as_completed(futures):
                    if self._stop_event.is_set():
                        break
                    
                    try:
                        vulns = future.result(timeout=30)
                        for vuln in vulns:
                            vulnerability_counts[vuln['severity']] += 1
                            
                        completed += 1
                        progress = 30 + (completed / len(futures)) * 50
                        DatabaseManager.update_scan_progress(
                            self.scan_id, 
                            progress, 
                            f"Scanning vulnerabilities ({completed}/{len(futures)})"
                        )
                        
                    except Exception as e:
                        logger.error(f"Vulnerability scan failed: {str(e)}")
        
        except Exception as e:
            logger.error(f"Error running vulnerability scans: {str(e)}")
        
        return vulnerability_counts
    
    def _scan_sql_injection(self, scanner, url):
        """Run SQL injection scan on a URL"""
        try:
            vulns = scanner.scan_url(url)
            for vuln in vulns:
                DatabaseManager.add_vulnerability(
                    self.scan_id,
                    VulnerabilityType.SQL_INJECTION,
                    SeverityLevel(vuln['severity']),
                    vuln['title'],
                    vuln['description'],
                    affected_url=vuln['url'],
                    payload_used=vuln['payload'],
                    remediation=vuln['remediation'],
                    confidence='medium'
                )
            return vulns
        except Exception as e:
            logger.error(f"SQL injection scan failed for {url}: {str(e)}")
            return []
    
    def _scan_xss(self, scanner, url):
        """Run XSS scan on a URL"""
        try:
            vulns = scanner.scan_url(url)
            for vuln in vulns:
                DatabaseManager.add_vulnerability(
                    self.scan_id,
                    VulnerabilityType.XSS,
                    SeverityLevel(vuln['severity']),
                    vuln['title'],
                    vuln['description'],
                    affected_url=vuln['url'],
                    payload_used=vuln['payload'],
                    remediation=vuln['remediation'],
                    confidence='medium'
                )
            return vulns
        except Exception as e:
            logger.error(f"XSS scan failed for {url}: {str(e)}")
            return []
    
    def _run_ssl_analysis(self, target_url):
        """Analyze SSL/TLS configuration"""
        try:
            from scanner.ssl_analyzer import SSLAnalyzer
            ssl_analyzer = SSLAnalyzer()
            issues = ssl_analyzer.analyze_ssl(target_url)
            
            for issue in issues:
                DatabaseManager.add_vulnerability(
                    self.scan_id,
                    VulnerabilityType.SSL_ISSUES,
                    SeverityLevel(issue['severity']),
                    issue['title'],
                    issue['description'],
                    affected_url=target_url,
                    remediation=issue['remediation'],
                    confidence='high'
                )
        except Exception as e:
            logger.error(f"SSL analysis failed: {str(e)}")
    
    def _check_security_headers(self, target_url):
        """Check for security headers"""
        try:
            response = self.session.get(target_url, timeout=self.request_timeout)
            headers = response.headers
            
            # Check for missing security headers
            security_headers = {
                'Strict-Transport-Security': {
                    'severity': 'medium',
                    'title': 'Missing HSTS Header',
                    'description': 'The site does not implement HTTP Strict Transport Security (HSTS).'
                },
                'X-Content-Type-Options': {
                    'severity': 'low',
                    'title': 'Missing X-Content-Type-Options Header',
                    'description': 'The site does not prevent MIME type sniffing.'
                },
                'X-Frame-Options': {
                    'severity': 'medium',
                    'title': 'Missing X-Frame-Options Header',
                    'description': 'The site may be vulnerable to clickjacking attacks.'
                },
                'Content-Security-Policy': {
                    'severity': 'medium',
                    'title': 'Missing Content Security Policy',
                    'description': 'The site does not implement Content Security Policy.'
                }
            }
            
            for header, details in security_headers.items():
                if header not in headers:
                    DatabaseManager.add_vulnerability(
                        self.scan_id,
                        VulnerabilityType.SECURITY_HEADERS,
                        SeverityLevel(details['severity']),
                        details['title'],
                        details['description'],
                        affected_url=target_url,
                        remediation=f"Add the {header} header to improve security.",
                        confidence='high'
                    )
        
        except Exception as e:
            logger.error(f"Security headers check failed: {str(e)}")
    
    def stop_scan(self):
        """Stop the running scan"""
        self._stop_event.set()
        logger.info(f"Stop signal sent for scan {self.scan_id}")
