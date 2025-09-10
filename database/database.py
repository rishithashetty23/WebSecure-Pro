import logging
from datetime import datetime
from database.models import db, Scan, Vulnerability, ScanStatus, VulnerabilityType, SeverityLevel

logger = logging.getLogger(__name__)

class DatabaseManager:
    """Database operations manager for WebSecure Pro vulnerability scanner"""

    @staticmethod
    def create_scan(target_url, scan_name, scan_type='comprehensive'):
        """Create a new vulnerability scan record"""
        try:
            scan = Scan(
                target_url=target_url,
                scan_name=scan_name,
                scan_type=scan_type,
                status=ScanStatus.PENDING,
                created_at=datetime.utcnow(),
                progress_percentage=0,
                total_vulnerabilities=0,
                urls_discovered=0,
                urls_scanned=0
            )
            db.session.add(scan)
            db.session.commit()
            logger.info(f"Created new scan: {scan.id} for {target_url}")
            return scan
        except Exception as e:
            logger.error(f"Failed to create scan: {e}")
            db.session.rollback()
            raise

    @staticmethod
    def get_scan_by_id(scan_id):
        """Retrieve scan by ID"""
        try:
            scan = Scan.query.get(scan_id)
            if scan:
                logger.debug(f"Retrieved scan {scan_id}")
                return scan
            else:
                logger.warning(f"Scan {scan_id} not found")
                return None
        except Exception as e:
            logger.error(f"Error getting scan {scan_id}: {e}")
            return None

    @staticmethod
    def get_scans_paginated(page=1, limit=50):
        """Get scans with pagination - THIS WAS THE MISSING METHOD"""
        try:
            offset = (page - 1) * limit
            scans = Scan.query.order_by(Scan.created_at.desc()).offset(offset).limit(limit).all()
            total_count = Scan.query.count()
            logger.debug(f"Retrieved {len(scans)} scans (page {page}, total {total_count})")
            return scans, total_count
        except Exception as e:
            logger.error(f"Error getting paginated scans: {e}")
            return [], 0

    @staticmethod
    def update_scan_status(scan_id, status, error_message=None, **kwargs):
        """Update scan status and related fields"""
        try:
            scan = Scan.query.get(scan_id)
            if scan:
                scan.status = status
                
                # Update optional fields
                if error_message:
                    scan.error_message = error_message
                
                for key, value in kwargs.items():
                    if hasattr(scan, key):
                        setattr(scan, key, value)
                
                # Set completion time if completed
                if status == ScanStatus.COMPLETED:
                    scan.completed_at = datetime.utcnow()
                    scan.progress_percentage = 100
                elif status == ScanStatus.RUNNING:
                    scan.started_at = datetime.utcnow()
                
                db.session.commit()
                logger.info(f"Updated scan {scan_id} status to {status}")
                return True
            else:
                logger.warning(f"Scan {scan_id} not found for status update")
                return False
        except Exception as e:
            logger.error(f"Failed to update scan status: {e}")
            db.session.rollback()
            return False

    @staticmethod
    def start_scan(scan_id):
        """Mark scan as started"""
        return DatabaseManager.update_scan_status(
            scan_id, 
            ScanStatus.RUNNING, 
            started_at=datetime.utcnow(),
            progress_percentage=5
        )

    @staticmethod
    def update_scan_progress(scan_id, progress_percentage, current_phase=None, **kwargs):
        """Update scan progress and current phase"""
        try:
            scan = Scan.query.get(scan_id)
            if scan:
                scan.progress_percentage = min(progress_percentage, 100)
                
                if current_phase:
                    scan.current_phase = current_phase
                
                # Update other progress fields
                for key, value in kwargs.items():
                    if hasattr(scan, key):
                        setattr(scan, key, value)
                
                db.session.commit()
                logger.debug(f"Updated scan {scan_id} progress to {progress_percentage}%")
                return True
            return False
        except Exception as e:
            logger.error(f"Failed to update scan progress: {e}")
            db.session.rollback()
            return False

    @staticmethod
    def add_vulnerability(scan_id, vuln_type, severity, title, description, **kwargs):
        """Add a vulnerability finding to a scan"""
        try:
            vulnerability = Vulnerability(
                scan_id=scan_id,
                vulnerability_type=vuln_type,
                severity=severity,
                title=title,
                description=description,
                discovered_at=datetime.utcnow(),
                **kwargs
            )
            db.session.add(vulnerability)
            
            # Update scan vulnerability count
            scan = Scan.query.get(scan_id)
            if scan:
                scan.total_vulnerabilities = Vulnerability.query.filter_by(scan_id=scan_id).count() + 1
            
            db.session.commit()
            logger.info(f"Added {severity} vulnerability to scan {scan_id}: {title}")
            return vulnerability
        except Exception as e:
            logger.error(f"Failed to add vulnerability: {e}")
            db.session.rollback()
            return None

    @staticmethod
    def get_vulnerabilities_by_scan(scan_id, page=1, limit=100):
        """Get vulnerabilities for a specific scan"""
        try:
            offset = (page - 1) * limit
            vulnerabilities = Vulnerability.query.filter_by(scan_id=scan_id)\
                .order_by(Vulnerability.severity.desc(), Vulnerability.discovered_at.desc())\
                .offset(offset).limit(limit).all()
            total_count = Vulnerability.query.filter_by(scan_id=scan_id).count()
            
            logger.debug(f"Retrieved {len(vulnerabilities)} vulnerabilities for scan {scan_id}")
            return vulnerabilities, total_count
        except Exception as e:
            logger.error(f"Error getting vulnerabilities for scan {scan_id}: {e}")
            return [], 0

    @staticmethod
    def add_scanned_url(scan_id, url, **kwargs):
        """Add a URL that was scanned (if you have a separate URLs table)"""
        try:
            # Update scan's URLs scanned count
            scan = Scan.query.get(scan_id)
            if scan:
                scan.urls_scanned = (scan.urls_scanned or 0) + 1
                scan.urls_discovered = max(scan.urls_discovered or 0, scan.urls_scanned)
                db.session.commit()
                return True
            return False
        except Exception as e:
            logger.error(f"Failed to add scanned URL: {e}")
            db.session.rollback()
            return False

    @staticmethod
    def get_scan_statistics():
        """Get overall system scan statistics"""
        try:
            total_scans = Scan.query.count()
            completed_scans = Scan.query.filter_by(status=ScanStatus.COMPLETED).count()
            running_scans = Scan.query.filter_by(status=ScanStatus.RUNNING).count()
            failed_scans = Scan.query.filter_by(status=ScanStatus.FAILED).count()
            
            # Get vulnerability statistics
            total_vulnerabilities = Vulnerability.query.count()
            
            # Vulnerability breakdown by severity
            vuln_breakdown = {
                'critical': Vulnerability.query.filter_by(severity=SeverityLevel.CRITICAL).count(),
                'high': Vulnerability.query.filter_by(severity=SeverityLevel.HIGH).count(),
                'medium': Vulnerability.query.filter_by(severity=SeverityLevel.MEDIUM).count(),
                'low': Vulnerability.query.filter_by(severity=SeverityLevel.LOW).count(),
                'info': Vulnerability.query.filter_by(severity=SeverityLevel.INFO).count()
            }
            
            # Recent scans (last 10)
            recent_scans = Scan.query.order_by(Scan.created_at.desc()).limit(10).all()
            recent_scans_data = [{
                'id': scan.id,
                'target_url': scan.target_url,
                'status': scan.status.value if scan.status else 'unknown',
                'created_at': scan.created_at.isoformat() if scan.created_at else None,
                'total_vulnerabilities': scan.total_vulnerabilities or 0
            } for scan in recent_scans]
            
            stats = {
                'total_scans': total_scans,
                'completed_scans': completed_scans,
                'running_scans': running_scans,
                'failed_scans': failed_scans,
                'total_vulnerabilities': total_vulnerabilities,
                'vulnerability_breakdown': vuln_breakdown,
                'recent_scans': recent_scans_data,
                'success_rate': (completed_scans / total_scans * 100) if total_scans > 0 else 0
            }
            
            logger.debug("Retrieved scan statistics")
            return stats
        except Exception as e:
            logger.error(f"Error getting statistics: {e}")
            return {
                'total_scans': 0,
                'completed_scans': 0,
                'running_scans': 0,
                'failed_scans': 0,
                'total_vulnerabilities': 0,
                'vulnerability_breakdown': {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0},
                'recent_scans': [],
                'success_rate': 0
            }

    @staticmethod
    def delete_scan(scan_id):
        """Delete a scan and its associated data"""
        try:
            # Delete associated vulnerabilities first
            Vulnerability.query.filter_by(scan_id=scan_id).delete()
            
            # Delete the scan
            scan = Scan.query.get(scan_id)
            if scan:
                db.session.delete(scan)
                db.session.commit()
                logger.info(f"Deleted scan {scan_id}")
                return True
            return False
        except Exception as e:
            logger.error(f"Failed to delete scan {scan_id}: {e}")
            db.session.rollback()
            return False

    @staticmethod
    def get_active_scans():
        """Get all currently running scans"""
        try:
            active_scans = Scan.query.filter(
                Scan.status.in_([ScanStatus.PENDING, ScanStatus.RUNNING])
            ).all()
            logger.debug(f"Found {len(active_scans)} active scans")
            return active_scans
        except Exception as e:
            logger.error(f"Error getting active scans: {e}")
            return []

    @staticmethod
    def cleanup_old_scans(days_old=30):
        """Clean up old completed/failed scans (maintenance operation)"""
        try:
            from datetime import timedelta
            cutoff_date = datetime.utcnow() - timedelta(days=days_old)
            
            # Find old scans to delete
            old_scans = Scan.query.filter(
                Scan.created_at < cutoff_date,
                Scan.status.in_([ScanStatus.COMPLETED, ScanStatus.FAILED])
            ).all()
            
            deleted_count = 0
            for scan in old_scans:
                if DatabaseManager.delete_scan(scan.id):
                    deleted_count += 1
            
            logger.info(f"Cleaned up {deleted_count} old scans")
            return deleted_count
        except Exception as e:
            logger.error(f"Error during cleanup: {e}")
            return 0

    @staticmethod
    def update_vulnerability_counts(scan_id):
        """Recalculate and update vulnerability counts for a scan"""
        try:
            scan = Scan.query.get(scan_id)
            if scan:
                vulnerability_count = Vulnerability.query.filter_by(scan_id=scan_id).count()
                scan.total_vulnerabilities = vulnerability_count
                db.session.commit()
                logger.debug(f"Updated vulnerability count for scan {scan_id}: {vulnerability_count}")
                return True
            return False
        except Exception as e:
            logger.error(f"Failed to update vulnerability counts: {e}")
            db.session.rollback()
            return False
