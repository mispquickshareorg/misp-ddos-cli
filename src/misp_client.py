"""
MISP Client Module

Secure client for interacting with MISP API following defense-in-depth principles.
Implements retry logic, comprehensive error handling, and secure communication.
"""

import logging
import time
from functools import wraps
from typing import Any, Dict, Iterable, List, Optional, Tuple, Callable
from pathlib import Path

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
from pymisp import ExpandedPyMISP, MISPEvent, MISPObject, MISPAttribute
from pymisp.exceptions import PyMISPError


logger = logging.getLogger(__name__)


class MISPClientError(Exception):
    """Base exception for MISP client errors."""
    pass


class MISPConnectionError(MISPClientError):
    """Raised when connection to MISP fails."""
    pass


class MISPValidationError(MISPClientError):
    """Raised when data validation fails."""
    pass


class MISPTagCheckError(MISPValidationError):
    """
    Raised when an event was created but MISP did not attach every expected
    galaxy tag. The event exists (as a draft): fix its tags in MISP, do not
    upload it again.
    """

    def __init__(self, message: str, event_id: Any = None, url: str = "",
                 missing: Optional[List[str]] = None):
        super().__init__(message)
        self.event_id = event_id
        self.url = url
        self.missing = list(missing or [])


# Event types supported by create_event. Each entry lists the galaxy tags every
# event of that type carries and the optional technique tags (canonical key -> tag).
EVENT_TYPES: Dict[str, Dict[str, Any]] = {
    "ddos": {
        "label": "DDoS",
        "fixed_tags": [
            'misp-galaxy:mitre-attack-pattern="Network Denial of Service - T1498"',
        ],
        "techniques": {},
    },
    "artex": {
        "label": "Artex",
        "fixed_tags": ['misp-galaxy:tool="ARTEX"'],
        "techniques": {
            "scanning": 'misp-galaxy:mitre-attack-pattern="Active Scanning - T1595"',
            "exploitation": (
                'misp-galaxy:mitre-attack-pattern='
                '"Exploit Public-Facing Application - T1190"'
            ),
            "brute-force": 'misp-galaxy:mitre-attack-pattern="Brute Force - T1110"',
        },
    },
}

# MITRE technique IDs accepted as aliases for the canonical technique keys
TECHNIQUE_ALIASES: Dict[str, str] = {
    "t1595": "scanning",
    "t1190": "exploitation",
    "t1110": "brute-force",
}


def normalize_event_type(value: Optional[str]) -> str:
    """Return the canonical event type; blank or None means ``ddos``."""
    cleaned = (value or "").strip().lower()
    if not cleaned:
        return "ddos"
    if cleaned not in EVENT_TYPES:
        raise MISPValidationError(
            f"Unknown event type '{value.strip()}'. "
            f"Must be one of: {', '.join(EVENT_TYPES)}"
        )
    return cleaned


def normalize_techniques(
    event_type: str, techniques: Optional[Iterable[str]]
) -> List[str]:
    """
    Return canonical technique keys for an event type.

    Accepts keys or T-IDs, case-insensitive and trimmed; empty entries are
    ignored and duplicates collapsed, keeping first-seen order.
    """
    if isinstance(techniques, str):
        techniques = [techniques]
    pieces = [str(t).strip().lower() for t in (techniques or [])]
    pieces = [p for p in pieces if p]
    if not pieces:
        return []

    valid = EVENT_TYPES[event_type]["techniques"]
    if not valid:
        raise MISPValidationError("Techniques are only allowed for Artex events")

    result: List[str] = []
    for piece in pieces:
        key = TECHNIQUE_ALIASES.get(piece, piece)
        if key not in valid:
            aliases = ", ".join(a.upper() for a in TECHNIQUE_ALIASES)
            raise MISPValidationError(
                f"Unknown technique '{piece}'. "
                f"Must be one of: {', '.join(valid)} ({aliases})"
            )
        if key not in result:
            result.append(key)
    return result


def missing_tags(expected: Iterable[str], event: Any) -> List[str]:
    """
    Return the expected tags that are not attached to a MISP event.

    A ``misp-galaxy:`` tag only counts when MISP resolved it to a galaxy
    cluster (event.galaxies[*].clusters[*].tag_name); a plain tag with the
    same name does not. Other tags are looked up in event.tags.
    """
    clusters = set()
    for galaxy in (getattr(event, "galaxies", None) or []):
        for cluster in (getattr(galaxy, "clusters", None) or []):
            clusters.add(getattr(cluster, "tag_name", None))
    tags = {getattr(t, "name", None) for t in (getattr(event, "tags", None) or [])}
    return [
        t for t in expected
        if t not in (clusters if t.startswith("misp-galaxy:") else tags)
    ]


def retry_with_backoff(
    max_attempts: int = 3,
    backoff_factor: float = 2.0,
    exceptions: Tuple = (requests.RequestException, PyMISPError)
):
    """
    Decorator for retrying operations with exponential backoff.
    
    Args:
        max_attempts: Maximum number of retry attempts
        backoff_factor: Multiplier for exponential backoff
        exceptions: Tuple of exceptions to catch and retry
    
    Returns:
        Decorated function with retry logic
    """
    def decorator(func: Callable) -> Callable:
        @wraps(func)
        def wrapper(*args, **kwargs):
            attempt = 0
            last_exception = None
            
            while attempt < max_attempts:
                try:
                    return func(*args, **kwargs)
                except exceptions as e:
                    attempt += 1
                    last_exception = e
                    
                    if attempt >= max_attempts:
                        logger.error(
                            f"Max retries ({max_attempts}) exceeded for {func.__name__}",
                            extra={"error": str(e), "error_type": type(e).__name__}
                        )
                        raise MISPConnectionError(
                            f"Failed after {max_attempts} attempts: {str(e)}"
                        ) from e
                    
                    wait_time = backoff_factor ** attempt
                    logger.warning(
                        f"Attempt {attempt}/{max_attempts} failed for {func.__name__}. "
                        f"Retrying in {wait_time}s...",
                        extra={
                            "attempt": attempt,
                            "wait_time": wait_time,
                            "error": str(e)
                        }
                    )
                    time.sleep(wait_time)
            
            # Should never reach here, but just in case
            if last_exception:
                raise last_exception
                
        return wrapper
    return decorator


class MISPClient:
    """
    Secure MISP client with comprehensive error handling and validation.
    
    This client follows security best practices:
    - Validates all inputs at trust boundaries
    - Implements retry logic with exponential backoff
    - Comprehensive error handling and logging
    - Secure defaults for all operations
    
    Security Note:
        - API keys are sensitive credentials - never log or expose them
        - SSL verification can be disabled for self-hosted instances
        - All data is validated before sending to MISP
    """
    
    # MISP DDoS Playbook Constants
    # Using only standard MISP taxonomies that actually exist
    
    LOCAL_WORKFLOW_TAG = "workflow:state=\"draft\""
    
    VALID_TLP_LEVELS = ["clear", "green", "amber", "red"]
    
    # TLS fingerprint types added as MISP Objects (native object support)
    #
    # JA3  → 'ja3'      object  (template uuid 09b45449-..., requires ja3-fingerprint-md5)
    # JA3S → 'ja3s'     object  (template uuid 7f377f66-..., requires ja3s-fingerprint-md5)
    # JA4* → 'ja4-plus' object  (template uuid 2c15c75e-..., requires ja4-fingerprint + ja4-type)
    #
    # attribute_type is passed explicitly so objects work even when the local
    # PyMISP object-template bundle hasn't been updated yet.
    # For ja4-plus the server template stores the fingerprint value in
    # ``ja4-fingerprint`` (type text) and the variant in ``ja4-type`` (type text).

    # Server object-template UUIDs/versions (queried once, used when building objects)
    _TEMPLATE_META = {
        "ja3":      {"uuid": "09b45449-5d6e-492c-a68a-cb2e188cbfac", "version": 4},
        "ja3s":     {"uuid": "7f377f66-d128-4b97-897f-592d06ba2ff7", "version": 5},
        "ja4-plus": {"uuid": "2c15c75e-e7db-4b62-8d17-633e7571818f", "version": 2},
    }

    TLS_OBJECT_FINGERPRINTS = {
        # JA3 ── one object per value; required attribute: ja3-fingerprint-md5
        "ja3":    {"object_name": "ja3",  "attribute_name": "ja3-fingerprint-md5",  "attribute_type": "ja3-fingerprint-md5"},
        # JA3S ── own template; required attribute: ja3s-fingerprint-md5
        "ja3s":   {"object_name": "ja3s", "attribute_name": "ja3s-fingerprint-md5", "attribute_type": "ja3-fingerprint-md5"},
        # JA4 family ── all use the 'ja4-plus' template with ja4-fingerprint + ja4-type
        "ja4":    {"object_name": "ja4-plus", "attribute_name": "ja4-fingerprint", "attribute_type": "text", "ja4_type": "JA4"},
        "ja4s":   {"object_name": "ja4-plus", "attribute_name": "ja4-fingerprint", "attribute_type": "text", "ja4_type": "JA4S"},
        "ja4h":   {"object_name": "ja4-plus", "attribute_name": "ja4-fingerprint", "attribute_type": "text", "ja4_type": "JA4H"},
        "ja4x":   {"object_name": "ja4-plus", "attribute_name": "ja4-fingerprint", "attribute_type": "text", "ja4_type": "JA4X"},
        "ja4t":   {"object_name": "ja4-plus", "attribute_name": "ja4-fingerprint", "attribute_type": "text", "ja4_type": "JA4T"},
        "ja4ts":  {"object_name": "ja4-plus", "attribute_name": "ja4-fingerprint", "attribute_type": "text", "ja4_type": "JA4TS"},
        "ja4ssh": {"object_name": "ja4-plus", "attribute_name": "ja4-fingerprint", "attribute_type": "text", "ja4_type": "JA4SSH"},
    }

    # TLS fingerprint types that remain as flat event attributes
    TLS_ATTRIBUTE_FINGERPRINTS = {
        "jarm": "jarm-fingerprint",             # JARM active server fingerprint (native MISP type)
        "hassh": "hassh-md5",                   # HASSH SSH client fingerprint (native MISP type)
        "hasshserver": "hasshserver-md5",       # HASSH SSH server fingerprint (native MISP type)
    }

    # Combined set of all supported fingerprint type names (used for validation)
    TLS_FINGERPRINT_TYPES = {
        **{k: v["attribute_name"] for k, v in TLS_OBJECT_FINGERPRINTS.items()},
        **TLS_ATTRIBUTE_FINGERPRINTS,
    }
    
    def __init__(
        self,
        url: str,
        api_key: str,
        verify_ssl: bool = True,
        timeout: int = 30,
        max_retries: int = 3
    ):
        """
        Initialize MISP client with secure configuration.
        
        Args:
            url: MISP instance URL (must be https://)
            api_key: MISP API authentication key
            verify_ssl: Whether to verify SSL certificates (disable for self-hosted)
            timeout: Request timeout in seconds
            max_retries: Maximum number of retry attempts
        
        Raises:
            ValueError: If URL or API key validation fails
            MISPConnectionError: If connection to MISP cannot be established
        """
        # Input validation
        if not isinstance(url, str) or not url:
            raise ValueError("URL must be a non-empty string")
        
        if not isinstance(api_key, str) or not api_key:
            raise ValueError("API key must be a non-empty string")
        
        if not url.startswith(("http://", "https://")):
            raise ValueError("URL must start with http:// or https://")
        
        if timeout <= 0:
            raise ValueError(f"Timeout must be positive, got {timeout}")
        
        if max_retries < 0:
            raise ValueError(f"Max retries must be non-negative, got {max_retries}")
        
        self.url = url.rstrip("/")
        self._api_key = api_key  # Private to avoid accidental logging
        self.verify_ssl = verify_ssl
        self.timeout = timeout
        self.max_retries = max_retries
        
        # Suppress SSL warnings if verification is disabled
        if not verify_ssl:
            import urllib3
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
            logger.warning(
                "SSL verification disabled - only use for trusted self-hosted instances"
            )
        
        # Initialize PyMISP client
        try:
            self.client = ExpandedPyMISP(
                url=self.url,
                key=self._api_key,
                ssl=self.verify_ssl,
                timeout=self.timeout
            )
            logger.info(
                "MISP client initialized",
                extra={
                    "url": self.url,
                    "ssl_verify": self.verify_ssl,
                    "timeout": self.timeout
                }
            )
        except Exception as e:
            logger.error(
                "Failed to initialize MISP client",
                extra={"url": self.url, "error": str(e)},
                exc_info=True
            )
            raise MISPConnectionError(f"Failed to initialize MISP client: {str(e)}") from e
        
        # Test connection
        self._test_connection()
    
    @retry_with_backoff(max_attempts=3)
    def _test_connection(self) -> None:
        """
        Test connection to MISP instance.
        
        Raises:
            MISPConnectionError: If connection test fails
        """
        try:
            # Try to get MISP version as a connection test
            version = self.client.misp_instance_version
            logger.info(
                "Successfully connected to MISP",
                extra={"version": version.get("version", "unknown") if isinstance(version, dict) else str(version)}
            )
        except Exception as e:
            logger.error(
                "Connection test failed",
                extra={"error": str(e)},
                exc_info=True
            )
            raise MISPConnectionError(f"Failed to connect to MISP: {str(e)}") from e
    
    def _validate_ip_address(self, ip: str) -> bool:
        """
        Validate IP address format.
        
        Args:
            ip: IP address string to validate
        
        Returns:
            True if valid, False otherwise
        """
        import ipaddress
        try:
            ipaddress.ip_address(ip)
            return True
        except ValueError:
            return False
    
    def _validate_port(self, port: int) -> bool:
        """
        Validate port number.
        
        Args:
            port: Port number to validate
        
        Returns:
            True if valid (1-65535), False otherwise
        """
        return isinstance(port, int) and 1 <= port <= 65535
    
    def _sanitize_tag(self, tag: str) -> str:
        """
        Sanitize tag input to prevent injection.
        
        Args:
            tag: Tag string to sanitize
        
        Returns:
            Sanitized tag string
        """
        if not isinstance(tag, str):
            raise MISPValidationError(f"Tag must be string, got {type(tag)}")
        
        # Remove potentially dangerous characters
        sanitized = tag.strip()
        
        # Validate tag format (alphanumeric, hyphens, colons, equals, quotes)
        import re
        if not re.match(r'^[a-zA-Z0-9:="\-_.]+$', sanitized):
            raise MISPValidationError(
                f"Tag contains invalid characters: {tag}"
            )
        
        return sanitized
    
    def _validate_tls_fingerprint(self, fingerprint_type: str, fingerprint_value: str) -> bool:
        """
        Validate TLS fingerprint format based on type.
        
        Args:
            fingerprint_type: Type of fingerprint (ja3, ja4, jarm, etc.)
            fingerprint_value: The fingerprint value to validate
        
        Returns:
            True if valid, False otherwise
        """
        import re
        
        if not fingerprint_value or not isinstance(fingerprint_value, str):
            return False
        
        fingerprint_value = fingerprint_value.strip()
        fingerprint_type = fingerprint_type.lower()
        
        # JA3/JA3S: 32 character MD5 hash (hexadecimal)
        if fingerprint_type in ("ja3", "ja3s"):
            return bool(re.match(r'^[a-fA-F0-9]{32}$', fingerprint_value))
        
        # JA4 family: Format varies but typically alphanumeric with underscores
        # JA4: t{d|i}{version}d{ciphers}_{extensions}_{alpn}
        # Example: t13d1516h2_8daaf6152771_b0da82dd1658
        if fingerprint_type.startswith("ja4"):
            # JA4 fingerprints are typically 36 chars with underscores
            return bool(re.match(r'^[a-zA-Z0-9_]{10,50}$', fingerprint_value))
        
        # JARM: 62 character fingerprint (hexadecimal)
        if fingerprint_type == "jarm":
            return bool(re.match(r'^[a-fA-F0-9]{62}$', fingerprint_value))
        
        # HASSH/HASSH-Server: 32 character MD5 hash
        if fingerprint_type in ("hassh", "hasshserver"):
            return bool(re.match(r'^[a-fA-F0-9]{32}$', fingerprint_value))
        
        # Unknown type - allow any non-empty alphanumeric string
        return bool(re.match(r'^[a-zA-Z0-9_\-:]+$', fingerprint_value))
    
    def create_ddos_event(
        self,
        event_name: str,
        event_date: str,
        attacker_ips: List[str],
        destination_ips: Optional[List[str]] = None,
        destination_ports: Optional[List[int]] = None,
        annotation_text: str = "",
        tlp: str = "green",
        tls_fingerprints: Optional[Dict[str, List[str]]] = None
    ) -> Dict[str, Any]:
        """Create a DDoS event (see create_event for arguments and return value)."""
        return self.create_event(
            event_name=event_name,
            event_date=event_date,
            attacker_ips=attacker_ips,
            destination_ips=destination_ips,
            destination_ports=destination_ports,
            annotation_text=annotation_text,
            tlp=tlp,
            tls_fingerprints=tls_fingerprints,
            event_type="ddos",
        )

    @retry_with_backoff(max_attempts=3)
    def create_event(
        self,
        event_name: str,
        event_date: str,
        attacker_ips: List[str],
        destination_ips: Optional[List[str]] = None,
        destination_ports: Optional[List[int]] = None,
        annotation_text: str = "",
        tlp: str = "green",
        tls_fingerprints: Optional[Dict[str, List[str]]] = None,
        event_type: str = "ddos",
        techniques: Optional[List[str]] = None
    ) -> Dict[str, Any]:
        """
        Create an event in MISP following the Streamlined DDoS Playbook.
        
        Args:
            event_name: Name/title of the event
            event_date: Date of the event (YYYY-MM-DD or YYYY-MM-DD HH:MM:SS)
            attacker_ips: List of attacker/source IP addresses
            destination_ips: Optional list of destination IP addresses being targeted
            destination_ports: Optional list of destination ports
            annotation_text: Annotation text with detailed information about the attack
            tlp: Traffic Light Protocol level (clear, green, amber, red)
            tls_fingerprints: Optional dict of TLS fingerprints {type: [values]}
                              Supported types: ja3, ja3s, ja4, ja4s, ja4h, ja4x, ja4t,
                              ja4ts, ja4ssh, jarm, hassh, hasshserver
            event_type: "ddos" (default) or "artex"
            techniques: Optional technique keys or T-IDs (Artex events only):
                        scanning/T1595, exploitation/T1190, brute-force/T1110
        
        Returns:
            Dictionary containing the created event details (including event_type)
        
        Raises:
            MISPValidationError: If input validation fails
            MISPTagCheckError: If the event was created but MISP did not attach
                every expected galaxy tag as a galaxy cluster (the event exists
                as a draft; carries event_id, url and missing)
            MISPConnectionError: If event creation fails
        
        Note:
            Events are automatically tagged with:
            - tlp:{level} (user's choice)
            - workflow:state="draft" (LLM will review and update)
            - the event type's fixed galaxy tag (T1498 for ddos, ARTEX for artex)
            - one galaxy tag per selected technique (Artex only)
        
        Examples:
            >>> client = MISPClient(url, api_key)
            >>> event = client.create_event(
            ...     event_name="DDoS Attack on Web Server",
            ...     event_date="2024-01-15",
            ...     attacker_ips=["203.0.113.10", "203.0.113.11"],
            ...     annotation_text="Large-scale DDoS attack from botnet"
            ... )
        """
        start_time = time.time()
        logger.info(
            "Creating event",
            extra={
                "event_type": event_type,
                "event_name": event_name,
                "event_date": event_date,
                "attacker_count": len(attacker_ips)
            }
        )
        
        # Input validation
        event_type = normalize_event_type(event_type)
        technique_keys = normalize_techniques(event_type, techniques)
        type_config = EVENT_TYPES[event_type]
        
        if not isinstance(event_name, str) or not event_name.strip():
            raise MISPValidationError("Event name must be a non-empty string")
        
        if not isinstance(event_date, str) or not event_date.strip():
            raise MISPValidationError("Event date must be a non-empty string")
        
        if not isinstance(attacker_ips, list) or not attacker_ips:
            raise MISPValidationError("Attacker IPs must be a non-empty list")
        
        # Validate all attacker IPs
        for ip in attacker_ips:
            if not isinstance(ip, str) or not self._validate_ip_address(ip):
                raise MISPValidationError(f"Invalid attacker IP address: {ip}")
        
        # Validate destination IPs if provided
        if destination_ips:
            if not isinstance(destination_ips, list):
                raise MISPValidationError("Destination IPs must be a list")
            for ip in destination_ips:
                if not isinstance(ip, str) or not self._validate_ip_address(ip):
                    raise MISPValidationError(f"Invalid destination IP address: {ip}")
        
        # Validate TLP level
        tlp_lower = tlp.lower()
        if tlp_lower not in self.VALID_TLP_LEVELS:
            raise MISPValidationError(
                f"Invalid TLP level: {tlp}. Must be one of {self.VALID_TLP_LEVELS}"
            )
        
        # Validate TLS fingerprints if provided
        if tls_fingerprints:
            if not isinstance(tls_fingerprints, dict):
                raise MISPValidationError("TLS fingerprints must be a dictionary")
            
            for fp_type, fp_values in tls_fingerprints.items():
                fp_type_lower = fp_type.lower()
                if fp_type_lower not in self.TLS_FINGERPRINT_TYPES:
                    raise MISPValidationError(
                        f"Unknown TLS fingerprint type: {fp_type}. "
                        f"Supported types: {list(self.TLS_FINGERPRINT_TYPES.keys())}"
                    )
                
                if not isinstance(fp_values, list):
                    raise MISPValidationError(
                        f"TLS fingerprint values for '{fp_type}' must be a list"
                    )
                
                for fp_value in fp_values:
                    if not self._validate_tls_fingerprint(fp_type_lower, fp_value):
                        raise MISPValidationError(
                            f"Invalid {fp_type} fingerprint format: {fp_value}"
                        )
        
        try:
            # Create MISP event
            event = MISPEvent()
            event.info = event_name
            event.date = event_date
            
            # Add TLP tag (user's choice - standard taxonomy)
            event.add_tag(f"tlp:{tlp_lower}")
            
            # Add the event type's fixed galaxy tags, then technique tags
            expected_tags = list(type_config["fixed_tags"])
            expected_tags += [type_config["techniques"][k] for k in technique_keys]
            for galaxy_tag in expected_tags:
                event.add_tag(galaxy_tag)
            logger.debug("Added galaxy tags", extra={"tags": expected_tags})
            
            # Add workflow tag (automatically set to "draft" - LLM will review and update later)
            event.add_tag(self.LOCAL_WORKFLOW_TAG)
            
            # Create annotation object for annotation text
            if annotation_text:
                annotation = MISPObject("annotation")
                annotation.add_attribute("text", value=annotation_text)
                event.add_object(annotation)
            
            # Create ONE big ip-port object with all attacker IPs
            ip_port_obj = MISPObject("ip-port")
            
            # Add all attacker IPs as ip-src attributes
            for attacker_ip in attacker_ips:
                ip_port_obj.add_attribute("ip-src", value=attacker_ip)
            
            # Add destination IPs if provided
            if destination_ips:
                for idx, dest_ip in enumerate(destination_ips):
                    ip_port_obj.add_attribute("ip-dst", value=dest_ip)
                    
                    # Add port if available for this IP
                    if destination_ports and idx < len(destination_ports):
                        port = destination_ports[idx]
                        if self._validate_port(port):
                            ip_port_obj.add_attribute("dst-port", value=str(port))
            
            ip_port_obj.comment = "Attacker IPs" + (" and Destination IPs/Ports" if destination_ips else "")
            event.add_object(ip_port_obj)
            
            # Add TLS fingerprints if provided
            if tls_fingerprints:
                for fp_type, fp_values in tls_fingerprints.items():
                    fp_type_lower = fp_type.lower()
                    
                    if fp_type_lower in self.TLS_OBJECT_FINGERPRINTS:
                        # Add as MISP object (ja3/ja3s/ja4-plus family)
                        obj_info = self.TLS_OBJECT_FINGERPRINTS[fp_type_lower]
                        obj_name = obj_info["object_name"]
                        for fp_value in fp_values:
                            # Use strict=False so objects work even when the
                            # local PyMISP template bundle is not yet updated.
                            fp_obj = MISPObject(obj_name, strict=False)

                            # Pin the server-side template UUID/version so the
                            # MISP server accepts the object even though PyMISP
                            # may not ship the template locally.
                            tmeta = self._TEMPLATE_META.get(obj_name)
                            if tmeta:
                                fp_obj.template_uuid = tmeta["uuid"]
                                fp_obj.template_version = tmeta["version"]

                            fp_obj.add_attribute(
                                obj_info["attribute_name"],
                                value=fp_value.strip(),
                                type=obj_info["attribute_type"],
                                to_ids=True
                            )

                            # ja4-plus objects require a ja4-type attribute
                            if "ja4_type" in obj_info:
                                fp_obj.add_attribute(
                                    "ja4-type",
                                    value=obj_info["ja4_type"],
                                    type="text",
                                    disable_correlation=True
                                )

                            fp_obj.comment = f"{fp_type.upper()} TLS fingerprint"
                            event.add_object(fp_obj)
                    elif fp_type_lower in self.TLS_ATTRIBUTE_FINGERPRINTS:
                        # Add as flat event attribute (jarm, hassh, hasshserver)
                        misp_attr_type = self.TLS_ATTRIBUTE_FINGERPRINTS[fp_type_lower]
                        for fp_value in fp_values:
                            attr = MISPAttribute()
                            attr.type = misp_attr_type
                            attr.value = fp_value.strip()
                            attr.comment = f"{fp_type.upper()} TLS fingerprint"
                            attr.to_ids = True  # Mark as indicator
                            event.add_attribute(**attr.to_dict())
                
                logger.debug(
                    f"Added TLS fingerprints to event",
                    extra={"fingerprint_types": list(tls_fingerprints.keys())}
                )
            
            # Add event to MISP
            response = self.client.add_event(event, pythonify=True)
            
            duration = time.time() - start_time
            logger.info(
                "Event created successfully",
                extra={
                    "event_type": event_type,
                    "event_id": response.id,
                    "event_name": event_name,
                    "duration_seconds": duration
                }
            )
            
            event_id = response.id
            event_uuid = response.uuid
            
        except PyMISPError as e:
            logger.error(
                "Failed to create MISP event",
                extra={
                    "event_name": event_name,
                    "error": str(e),
                    "error_type": type(e).__name__
                },
                exc_info=True
            )
            raise MISPConnectionError(f"Failed to create event: {str(e)}") from e
        
        except Exception as e:
            logger.error(
                "Unexpected error creating MISP event",
                extra={
                    "event_name": event_name,
                    "error": str(e),
                    "error_type": type(e).__name__
                },
                exc_info=True
            )
            raise MISPClientError(f"Unexpected error: {str(e)}") from e
        
        # Tag check sits outside the try/except above so the error is neither
        # re-wrapped as MISPClientError nor retried (the event already exists).
        event_url = f"{self.url}/events/view/{event_id}"
        missing = self._check_tags(event_id, expected_tags, response)
        if missing:
            raise MISPTagCheckError(
                f"Event {event_id} was created as a draft ({event_url}) but MISP "
                f"did not apply tag(s) as galaxy clusters: {missing}. Update "
                f"galaxies on the MISP server and check the API user has tagger "
                f"rights, then fix the tags in MISP. Do not upload this event again.",
                event_id=event_id, url=event_url, missing=missing,
            )
        
        return {
            "success": True,
            "event_id": event_id,
            "event_uuid": event_uuid,
            "event_name": event_name,
            "event_type": event_type,
            "url": event_url
        }
    
    def _check_tags(self, event_id: Any, expected: List[str], response: Any) -> List[str]:
        """
        Return expected tags missing from the created event.

        Checks the add_event response first; if anything is missing there,
        re-reads the event once (the response may not carry resolved galaxies).
        Never retries and never raises for the re-read.
        """
        missing = missing_tags(expected, response)
        if not missing:
            return missing
        logger.info("Tag check: re-reading event %s from MISP", event_id)
        try:
            stored = self.client.get_event(event_id, pythonify=True)
        except Exception as e:
            logger.warning(
                "Tag check: could not re-read event",
                extra={"event_id": event_id, "error": str(e)}
            )
            return missing
        return missing_tags(expected, stored)
    
    def get_event(self, event_id: int) -> Optional[Dict[str, Any]]:
        """
        Retrieve an event from MISP by ID.
        
        Args:
            event_id: MISP event ID
        
        Returns:
            Event dictionary or None if not found
        
        Raises:
            MISPConnectionError: If retrieval fails
        """
        if not isinstance(event_id, int) or event_id <= 0:
            raise MISPValidationError(f"Event ID must be positive integer, got {event_id}")
        
        try:
            event = self.client.get_event(event_id, pythonify=True)
            return event.to_dict() if event else None
        except Exception as e:
            logger.error(
                "Failed to retrieve event",
                extra={"event_id": event_id, "error": str(e)},
                exc_info=True
            )
            raise MISPConnectionError(f"Failed to retrieve event {event_id}: {str(e)}") from e
    
    def search_events(
        self,
        tags: Optional[List[str]] = None,
        date_from: Optional[str] = None,
        date_to: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """
        Search for events in MISP.
        
        Args:
            tags: List of tags to filter by
            date_from: Start date (YYYY-MM-DD)
            date_to: End date (YYYY-MM-DD)
        
        Returns:
            List of event dictionaries
        
        Raises:
            MISPConnectionError: If search fails
        """
        try:
            events = self.client.search(
                tags=tags,
                date_from=date_from,
                date_to=date_to,
                pythonify=True
            )
            return [event.to_dict() for event in events] if events else []
        except Exception as e:
            logger.error(
                "Failed to search events",
                extra={"tags": tags, "error": str(e)},
                exc_info=True
            )
            raise MISPConnectionError(f"Failed to search events: {str(e)}") from e
    
    @retry_with_backoff(max_attempts=3)
    def export_all_events(self) -> List[Dict[str, Any]]:
        """
        Export all MISP events with full details including all attributes and objects.
        
        This method retrieves all events from the MISP instance with complete information
        including attributes, objects, tags, galaxies, and related metadata. The output
        is designed to be compatible with SIEM ingestion and cross-organization sharing.
        
        Returns:
            List of complete event dictionaries with all attributes and objects
        
        Raises:
            MISPConnectionError: If export fails
        
        Security Note:
            - This retrieves ALL events visible to the API key
            - Ensure proper filtering if only certain TLP levels should be exported
            - Large MISP instances may take time to export
        
        Performance Note:
            - May be slow for large MISP instances (1000+ events)
            - Consider using pagination for very large exports
            - Memory usage scales with number of events
        
        Example:
            >>> client = MISPClient(url, api_key)
            >>> events = client.export_all_events()
            >>> len(events)
            42
        """
        start_time = time.time()
        
        try:
            logger.info("Starting full event export from MISP")
            
            # Use search with minimal filters to get all events
            # The 'all' parameter ensures we get complete event details
            events = self.client.search(
                controller='events',
                return_format='json',
                pythonify=False,  # Get raw dict for complete data
                metadata=False,   # Get full events, not just metadata
                published=None,   # Include both published and unpublished
                to_ids=None,      # Include all attributes regardless of to_ids flag
                enforce_warninglist=False  # Don't filter based on warninglists
            )
            
            # Handle different response formats from PyMISP
            if isinstance(events, dict):
                # Response is a dict with 'response' key containing events
                if 'response' in events:
                    event_list = events['response']
                elif 'Event' in events:
                    # Single event returned
                    event_list = [events]
                else:
                    event_list = [events]
            elif isinstance(events, list):
                event_list = events
            else:
                logger.warning(
                    f"Unexpected response type from MISP: {type(events)}",
                    extra={"response_type": str(type(events))}
                )
                event_list = []
            
            # Extract events from wrapper if needed
            processed_events = []
            for event in event_list:
                if isinstance(event, dict):
                    # If event is wrapped in 'Event' key, extract it
                    if 'Event' in event:
                        processed_events.append(event['Event'])
                    else:
                        processed_events.append(event)
            
            duration = time.time() - start_time
            logger.info(
                "Successfully exported all MISP events",
                extra={
                    "event_count": len(processed_events),
                    "duration_seconds": duration
                }
            )
            
            return processed_events
            
        except PyMISPError as e:
            logger.error(
                "Failed to export MISP events",
                extra={
                    "error": str(e),
                    "error_type": type(e).__name__
                },
                exc_info=True
            )
            raise MISPConnectionError(f"Failed to export events: {str(e)}") from e
        
        except Exception as e:
            logger.error(
                "Unexpected error exporting MISP events",
                extra={
                    "error": str(e),
                    "error_type": type(e).__name__
                },
                exc_info=True
            )
            raise MISPClientError(f"Unexpected error during export: {str(e)}") from e
