import ssl
import socket
from urllib.parse import urlparse
from datetime import datetime
import logging

logger = logging.getLogger(__name__)

class SSLAnalyzer:
    """SSL/TLS configuration analyzer"""
    
    def __init__(self):
        self.timeout = 10
    
    def analyze_ssl(self, url):
        """Analyze SSL/TLS configuration for vulnerabilities"""
        results = []
        parsed = urlparse(url)
        hostname = parsed.hostname
        port = parsed.port or (443 if parsed.scheme == 'https' else 80)
        
        # Skip if not HTTPS
        if parsed.scheme != 'https':
            return results
        
        try:
            # Create SSL context
            context = ssl.create_default_context()
            
            # Connect and get certificate
            with socket.create_connection((hostname, port), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    
                    # Analyze certificate
                    cert_issues = self._analyze_certificate(cert, hostname)
                    results.extend(cert_issues)
                    
                    # Analyze cipher suite
                    cipher_issues = self._analyze_cipher_suite(cipher)
                    results.extend(cipher_issues)
                    
                    # Check protocol version
                    protocol_issues = self._analyze_protocol_version(ssock.version())
                    results.extend(protocol_issues)
                    
        except ssl.SSLError as e:
            results.append({
                'severity': 'high',
                'title': 'SSL/TLS Connection Error',
                'description': f'SSL/TLS connection failed: {str(e)}',
                'remediation': 'Check SSL/TLS configuration and ensure valid certificates are installed.'
            })
        except socket.timeout:
            results.append({
                'severity': 'medium',
                'title': 'SSL Connection Timeout',
                'description': 'SSL connection timed out, server may be slow or unreachable.',
                'remediation': 'Check server performance and network connectivity.'
            })
        except Exception as e:
            logger.error(f"SSL analysis failed for {url}: {str(e)}")
            results.append({
                'severity': 'medium',
                'title': 'SSL Analysis Failed',
                'description': f'Unable to analyze SSL configuration: {str(e)}',
                'remediation': 'Ensure the server is accessible and supports SSL/TLS.'
            })
        
        return results
    
    def _analyze_certificate(self, cert, hostname):
        """Analyze SSL certificate for issues"""
        issues = []
        
        if not cert:
            issues.append({
                'severity': 'high',
                'title': 'No SSL Certificate',
                'description': 'No SSL certificate found or certificate is invalid.',
                'remediation': 'Install a valid SSL certificate from a trusted Certificate Authority.'
            })
            return issues
        
        # Check certificate expiration
        try:
            not_after = cert.get('notAfter')
            if not_after:
                expiry_date = datetime.strptime(not_after, '%b %d %H:%M:%S %Y %Z')
                days_until_expiry = (expiry_date - datetime.utcnow()).days
                
                if days_until_expiry <= 0:
                    issues.append({
                        'severity': 'critical',
                        'title': 'Expired SSL Certificate',
                        'description': f'SSL certificate expired on {not_after}.',
                        'remediation': 'Renew the SSL certificate immediately.'
                    })
                elif days_until_expiry <= 30:
                    issues.append({
                        'severity': 'high',
                        'title': 'SSL Certificate Expiring Soon',
                        'description': f'SSL certificate will expire in {days_until_expiry} days.',
                        'remediation': 'Renew the SSL certificate as soon as possible.'
                    })
        except Exception as e:
            logger.warning(f"Could not parse certificate expiry: {str(e)}")
        
        # Check certificate validity period start
        try:
            not_before = cert.get('notBefore')
            if not_before:
                start_date = datetime.strptime(not_before, '%b %d %H:%M:%S %Y %Z')
                if start_date > datetime.utcnow():
                    issues.append({
                        'severity': 'high',
                        'title': 'SSL Certificate Not Yet Valid',
                        'description': f'SSL certificate is not valid until {not_before}.',
                        'remediation': 'Check system clock or obtain a certificate with correct validity period.'
                    })
        except Exception as e:
            logger.warning(f"Could not parse certificate start date: {str(e)}")
        
        # Check subject alternative names
        subject_alt_names = []
        for ext in cert.get('subjectAltName', []):
            if ext[0] == 'DNS':
                subject_alt_names.append(ext[1])
        
        # Check if hostname matches certificate
        subject = dict(x[0] for x in cert.get('subject', []))
        common_name = subject.get('commonName', '')
        
        if hostname not in subject_alt_names and hostname != common_name:
            issues.append({
                'severity': 'high',
                'title': 'SSL Certificate Hostname Mismatch',
                'description': f'Certificate is not valid for hostname {hostname}.',
                'remediation': 'Obtain a certificate that includes the correct hostname in Subject Alternative Names.'
            })
        
        # Check for self-signed certificate (basic check)
        issuer = dict(x[0] for x in cert.get('issuer', []))
        if issuer == subject:
            issues.append({
                'severity': 'medium',
                'title': 'Self-Signed SSL Certificate',
                'description': 'The SSL certificate is self-signed and not from a trusted CA.',
                'remediation': 'Obtain a certificate from a trusted Certificate Authority.'
            })
        
        # Check signature algorithm
        sig_algorithm = cert.get('signatureAlgorithm', '').lower()
        weak_algorithms = ['md5', 'sha1']
        for weak_alg in weak_algorithms:
            if weak_alg in sig_algorithm:
                issues.append({
                    'severity': 'medium',
                    'title': 'Weak Certificate Signature Algorithm',
                    'description': f'Certificate uses weak signature algorithm: {sig_algorithm}.',
                    'remediation': 'Obtain a certificate using SHA-256 or stronger signature algorithm.'
                })
                break
        
        return issues
    
    def _analyze_cipher_suite(self, cipher):
        """Analyze cipher suite for security issues"""
        issues = []
        
        if not cipher:
            return issues
        
        cipher_name, version, bits = cipher
        
        # Check for weak ciphers
        weak_ciphers = ['RC4', 'DES', '3DES', 'NULL']
        for weak_cipher in weak_ciphers:
            if weak_cipher.upper() in cipher_name.upper():
                issues.append({
                    'severity': 'high',
                    'title': 'Weak Cipher Suite',
                    'description': f'Server uses weak cipher suite: {cipher_name}.',
                    'remediation': 'Disable weak ciphers and configure strong cipher suites (AES-GCM, ChaCha20).'
                })
                break
        
        # Check for anonymous ciphers
        if 'ADH' in cipher_name or 'AECDH' in cipher_name:
            issues.append({
                'severity': 'high',
                'title': 'Anonymous Cipher Suite',
                'description': f'Server supports anonymous cipher suite: {cipher_name}.',
                'remediation': 'Disable anonymous cipher suites to prevent man-in-the-middle attacks.'
            })
        
        # Check key length
        if bits and bits < 128:
            issues.append({
                'severity': 'high',
                'title': 'Weak Encryption Key Length',
                'description': f'Cipher suite uses weak key length: {bits} bits.',
                'remediation': 'Use cipher suites with at least 128-bit encryption keys.'
            })
        
        return issues
    
    def _analyze_protocol_version(self, protocol_version):
        """Analyze SSL/TLS protocol version"""
        issues = []
        
        if not protocol_version:
            return issues
        
        # Check for obsolete protocol versions
        if protocol_version in ['SSLv2', 'SSLv3']:
            issues.append({
                'severity': 'high',
                'title': 'Obsolete SSL/TLS Protocol',
                'description': f'Server supports obsolete protocol: {protocol_version}.',
                'remediation': 'Disable obsolete SSL/TLS versions and use TLS 1.2 or higher.'
            })
        elif protocol_version in ['TLSv1', 'TLSv1.1']:
            issues.append({
                'severity': 'medium',
                'title': 'Deprecated TLS Protocol',
                'description': f'Server uses deprecated protocol: {protocol_version}.',
                'remediation': 'Upgrade to TLS 1.2 or TLS 1.3 for better security.'
            })
        
        return issues

