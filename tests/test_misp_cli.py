"""
Test Suite for MISP DDoS CLI

Comprehensive tests covering:
- Security validation
- Input validation
- CSV processing
- MISP client operations
- Error handling
- CLI commands (interactive, bulk, export, template, test-connection)
- Update check module
- Configuration edge cases
- TLS fingerprint handling
"""

import json
import subprocess
import pytest
from pathlib import Path
from unittest.mock import Mock, patch, MagicMock, call
from datetime import datetime
from io import StringIO
from click.testing import CliRunner

from src.misp_client import (
    MISPClient, MISPValidationError, MISPConnectionError, MISPClientError,
    retry_with_backoff, normalize_event_type, normalize_techniques,
    EVENT_TYPES, TECHNIQUE_ALIASES,
)
from src.csv_processor import CSVProcessor, DDoSEventValidator, CSVValidationError
from src.config import Config, ConfigurationError, setup_logging
from src.update_check import check_for_update, UpdateStatus
from src.cli_interactive import InteractiveCLI
from src.cli_bulk import BulkUploadCLI


def _echo_add_event(client, event_id=100, uuid="uuid-100"):
    """Stub client.client.add_event to echo back the submitted event's tags.

    The response carries the same tags as the event passed in, and every
    misp-galaxy: tag also as a resolved galaxy cluster, mimicking a MISP
    server whose galaxies know every tag.
    """
    def _add_event(event, **kwargs):
        resp = MagicMock()
        resp.id = event_id
        resp.uuid = uuid
        resp.tags = event.tags
        resp.galaxies = [Mock(clusters=[
            Mock(tag_name=t.name) for t in event.tags
            if t.name.startswith("misp-galaxy:")
        ])]
        return resp

    client.client.add_event = MagicMock(side_effect=_add_event)
    return client.client.add_event


class TestMISPClient:
    """Tests for MISPClient class."""
    
    def test_init_valid_config(self):
        """Test MISPClient initialization with valid configuration."""
        with patch('src.misp_client.ExpandedPyMISP') as mock_pymisp:
            client = MISPClient(
                url="https://misp.example.com",
                api_key="test_api_key_123456",
                verify_ssl=False,
                timeout=30
            )
            assert client.url == "https://misp.example.com"
            assert client.verify_ssl is False
            assert client.timeout == 30
    
    def test_init_invalid_url(self):
        """Test MISPClient rejects invalid URLs."""
        with pytest.raises(ValueError, match="URL must start with"):
            MISPClient(
                url="ftp://invalid.com",
                api_key="test_key"
            )
    
    def test_init_empty_api_key(self):
        """Test MISPClient rejects empty API key."""
        with pytest.raises(ValueError, match="API key must be"):
            MISPClient(
                url="https://misp.example.com",
                api_key=""
            )
    
    def test_init_invalid_timeout(self):
        """Test MISPClient rejects invalid timeout."""
        with pytest.raises(ValueError, match="Timeout must be positive"):
            MISPClient(
                url="https://misp.example.com",
                api_key="test_key",
                timeout=-1
            )
    
    def test_validate_ip_address_valid(self):
        """Test IP address validation with valid IPs."""
        with patch('src.misp_client.ExpandedPyMISP'):
            client = MISPClient(
                url="https://misp.example.com",
                api_key="test_key"
            )
            assert client._validate_ip_address("192.168.1.1") is True
            assert client._validate_ip_address("10.0.0.1") is True
            assert client._validate_ip_address("2001:db8::1") is True
    
    def test_validate_ip_address_invalid(self):
        """Test IP address validation with invalid IPs."""
        with patch('src.misp_client.ExpandedPyMISP'):
            client = MISPClient(
                url="https://misp.example.com",
                api_key="test_key"
            )
            assert client._validate_ip_address("invalid") is False
            assert client._validate_ip_address("999.999.999.999") is False
            assert client._validate_ip_address("") is False
    
    def test_validate_port_valid(self):
        """Test port validation with valid ports."""
        with patch('src.misp_client.ExpandedPyMISP'):
            client = MISPClient(
                url="https://misp.example.com",
                api_key="test_key"
            )
            assert client._validate_port(80) is True
            assert client._validate_port(443) is True
            assert client._validate_port(65535) is True
    
    def test_validate_port_invalid(self):
        """Test port validation with invalid ports."""
        with patch('src.misp_client.ExpandedPyMISP'):
            client = MISPClient(
                url="https://misp.example.com",
                api_key="test_key"
            )
            assert client._validate_port(0) is False
            assert client._validate_port(-1) is False
            assert client._validate_port(65536) is False
    
    def test_sanitize_tag_valid(self):
        """Test tag sanitization with valid tags."""
        with patch('src.misp_client.ExpandedPyMISP'):
            client = MISPClient(
                url="https://misp.example.com",
                api_key="test_key"
            )
            assert client._sanitize_tag("tlp:green") == "tlp:green"
            assert client._sanitize_tag("workflow:state=new") == "workflow:state=new"
    
    def test_sanitize_tag_invalid(self):
        """Test tag sanitization rejects malicious input."""
        with patch('src.misp_client.ExpandedPyMISP'):
            client = MISPClient(
                url="https://misp.example.com",
                api_key="test_key"
            )
            with pytest.raises(MISPValidationError, match="invalid characters"):
                client._sanitize_tag("tag; DROP TABLE events;")
    
    def test_create_ddos_event_invalid_event_name(self):
        """Test event creation rejects invalid event names."""
        with patch('src.misp_client.ExpandedPyMISP'):
            client = MISPClient(
                url="https://misp.example.com",
                api_key="test_key"
            )
            with pytest.raises(MISPValidationError, match="Event name must be"):
                client.create_ddos_event(
                    event_name="",
                    event_date="2024-01-01",
                    attacker_ips=["192.168.1.1"],
                    annotation_text="Test annotation"
                )
    
    def test_create_ddos_event_invalid_attacker_ip(self):
        """Test event creation rejects invalid attacker IPs."""
        with patch('src.misp_client.ExpandedPyMISP'):
            client = MISPClient(
                url="https://misp.example.com",
                api_key="test_key"
            )
            with pytest.raises(MISPValidationError, match="Invalid attacker IP"):
                client.create_ddos_event(
                    event_name="Test Event",
                    event_date="2024-01-01",
                    attacker_ips=["invalid_ip"],
                    annotation_text="Test annotation"
                )
    
    def test_create_ddos_event_path_traversal_prevention(self):
        """Test that event creation prevents path traversal in inputs."""
        with patch('src.misp_client.ExpandedPyMISP'):
            client = MISPClient(
                url="https://misp.example.com",
                api_key="test_key"
            )
            # Should handle strings safely without path traversal
            # Event name with suspicious patterns should still be accepted as string
            # (path traversal is only relevant for file operations)


class TestDDoSEventValidator:
    """Tests for DDoSEventValidator class."""
    
    def setup_method(self):
        """Setup validator for each test."""
        self.validator = DDoSEventValidator()
    
    def test_validate_ip_address_valid(self):
        """Test IP validation with valid addresses."""
        assert self.validator._validate_ip_address("192.168.1.1") is True
        assert self.validator._validate_ip_address("10.0.0.1") is True
        assert self.validator._validate_ip_address("2001:db8::1") is True
    
    def test_validate_ip_address_invalid(self):
        """Test IP validation with invalid addresses."""
        assert self.validator._validate_ip_address("invalid") is False
        assert self.validator._validate_ip_address("999.999.999.999") is False
    
    def test_validate_port_valid(self):
        """Test port validation with valid ports."""
        assert self.validator._validate_port("80") is True
        assert self.validator._validate_port("443") is True
        assert self.validator._validate_port("65535") is True
    
    def test_validate_port_invalid(self):
        """Test port validation with invalid ports."""
        assert self.validator._validate_port("0") is False
        assert self.validator._validate_port("-1") is False
        assert self.validator._validate_port("65536") is False
        assert self.validator._validate_port("invalid") is False
    
    def test_validate_date_valid(self):
        """Test date validation with valid dates."""
        assert self.validator._validate_date("2024-01-15") is True
        assert self.validator._validate_date("2024-01-15 14:30:00") is True
    
    def test_validate_date_invalid(self):
        """Test date validation with invalid dates."""
        assert self.validator._validate_date("invalid") is False
        assert self.validator._validate_date("15-01-2024") is False
        assert self.validator._validate_date("2024/01/15") is False
    
    def test_validate_row_valid(self):
        """Test row validation with valid data."""
        row = {
            "date": "2024-01-15",
            "event_name": "Test DDoS",
            "attacker_ips": "192.168.1.100;192.168.1.101",
            "destination_ips": "10.0.0.50",
            "destination_ports": "443",
            "annotation_text": "Test attack description",
            "tlp": "green"
        }
        
        result = self.validator.validate_row(row, 1)
        assert result["event_name"] == "Test DDoS"
        assert len(result["attacker_ips"]) == 2
        assert result["destination_ports"] == [443]
    
    def test_validate_row_missing_required_field(self):
        """Test row validation rejects missing required fields."""
        row = {
            "date": "2024-01-15",
            # Missing event_name
            "attacker_ips": "192.168.1.100",
            "annotation_text": "Test"
        }
        
        with pytest.raises(CSVValidationError, match="Missing required field"):
            self.validator.validate_row(row, 1)
    
    def test_validate_row_invalid_tlp(self):
        """Test row validation rejects invalid TLP levels."""
        row = {
            "date": "2024-01-15",
            "event_name": "Test",
            "attacker_ips": "192.168.1.100",
            "annotation_text": "Test",
            "tlp": "invalid_tlp"
        }
        
        with pytest.raises(CSVValidationError, match="Invalid TLP level"):
            self.validator.validate_row(row, 1)
    
    def test_validate_row_sql_injection_attempt(self):
        """Test row validation handles SQL injection attempts safely."""
        row = {
            "date": "2024-01-15",
            "event_name": "'; DROP TABLE events; --",
            "attacker_ips": "192.168.1.100",
            "annotation_text": "Test"
        }
        
        # Should not raise exception - string is safely validated
        result = self.validator.validate_row(row, 1)
        # Event name should be preserved as-is (it's just a string)
        assert "DROP TABLE" in result["event_name"]


class TestCSVProcessor:
    """Tests for CSVProcessor class."""
    
    def setup_method(self):
        """Setup processor for each test."""
        self.processor = CSVProcessor()
    
    def test_validate_file_path_nonexistent(self):
        """Test file validation rejects nonexistent files."""
        with pytest.raises(FileNotFoundError):
            self.processor._validate_file_path("nonexistent.csv")
    
    def test_validate_file_path_not_csv(self, tmp_path):
        """Test file validation rejects non-CSV files."""
        test_file = tmp_path / "test.txt"
        test_file.write_text("test")
        
        with pytest.raises(ValueError, match="Not a CSV file"):
            self.processor._validate_file_path(str(test_file))
    
    def test_validate_file_path_empty_file(self, tmp_path):
        """Test file validation rejects empty files."""
        test_file = tmp_path / "empty.csv"
        test_file.write_text("")
        
        with pytest.raises(ValueError, match="File is empty"):
            self.processor._validate_file_path(str(test_file))
    
    def test_process_csv_valid(self, tmp_path):
        """Test CSV processing with valid data."""
        csv_content = """date,event_name,attacker_ips,annotation_text
2024-01-15,Test DDoS,192.168.1.100,Test attack description
"""
        test_file = tmp_path / "test.csv"
        test_file.write_text(csv_content)
        
        result = self.processor.process_csv(str(test_file))
        
        assert result["total_rows"] == 1
        assert len(result["valid_events"]) == 1
        assert len(result["invalid_rows"]) == 0
    
    def test_process_csv_missing_headers(self, tmp_path):
        """Test CSV processing rejects files with missing required headers."""
        csv_content = """date,event_name
2024-01-15,Test
"""
        test_file = tmp_path / "test.csv"
        test_file.write_text(csv_content)
        
        with pytest.raises(CSVValidationError, match="missing required columns"):
            self.processor.process_csv(str(test_file))


class TestCsvEventTypeColumns:
    """event_type / techniques columns in the CSV validator and processor."""

    def setup_method(self):
        self.validator = DDoSEventValidator()

    def _row(self, **extra):
        row = {"date": "2024-01-01", "event_name": "E",
               "attacker_ips": "192.0.2.1", "annotation_text": "A"}
        row.update(extra)
        return row

    def test_event_type_column_absent_defaults_ddos(self):
        data = self.validator.validate_row(self._row(), 2)
        assert data["event_type"] == "ddos"
        assert data["techniques"] is None

    def test_event_type_blank_defaults_ddos(self):
        data = self.validator.validate_row(self._row(event_type="  ", techniques=""), 2)
        assert data["event_type"] == "ddos"
        assert data["techniques"] is None

    def test_event_type_case_and_spaces(self):
        data = self.validator.validate_row(self._row(event_type=" ARTEX "), 2)
        assert data["event_type"] == "artex"

    def test_unknown_event_type_row_error(self):
        with pytest.raises(CSVValidationError) as exc:
            self.validator.validate_row(self._row(event_type="artx"), 2)
        assert "Row 2" in str(exc.value)
        assert "artx" in str(exc.value)

    def test_techniques_messy_cell(self):
        data = self.validator.validate_row(
            self._row(event_type="artex",
                      techniques=" Scanning ; ;T1595;exploitation "), 2)
        assert data["techniques"] == ["scanning", "exploitation"]

    def test_techniques_on_ddos_row_error(self):
        with pytest.raises(CSVValidationError) as exc:
            self.validator.validate_row(self._row(techniques="scanning"), 4)
        assert "Row 4" in str(exc.value)

    def test_unknown_technique_row_error(self):
        with pytest.raises(CSVValidationError) as exc:
            self.validator.validate_row(
                self._row(event_type="artex", techniques="nope"), 5)
        assert "Row 5" in str(exc.value)

    def test_utf8_bom_csv_reads(self, tmp_path):
        f = tmp_path / "bom.csv"
        f.write_text(
            "\ufeffdate,event_name,attacker_ips,annotation_text,event_type\n"
            "2024-01-01,E,192.0.2.1,Ann,artex\n",
            encoding="utf-8")
        result = CSVProcessor().process_csv(str(f))
        assert len(result["valid_events"]) == 1
        assert result["valid_events"][0]["event_type"] == "artex"


class TestConfig:
    """Tests for Config class."""
    
    def test_config_missing_required_var(self, monkeypatch):
        """Test config rejects missing required variables."""
        monkeypatch.delenv("MISP_URL", raising=False)
        monkeypatch.delenv("MISP_API_KEY", raising=False)
        monkeypatch.delenv("MISP_VERIFY_SSL", raising=False)
        monkeypatch.delenv("MISP_TIMEOUT", raising=False)
        
        # Prevent load_dotenv from re-populating env vars from the .env file
        with patch('src.config.load_dotenv'):
            with pytest.raises(ConfigurationError, match="Required environment variable"):
                Config()
    
    def test_config_invalid_url(self, monkeypatch):
        """Test config rejects invalid MISP URLs."""
        monkeypatch.setenv("MISP_URL", "ftp://invalid.com")
        monkeypatch.setenv("MISP_API_KEY", "test_key_12345")
        
        with pytest.raises(ConfigurationError, match="must start with http"):
            Config()
    
    def test_config_short_api_key(self, monkeypatch):
        """Test config rejects suspiciously short API keys."""
        monkeypatch.setenv("MISP_URL", "https://misp.example.com")
        monkeypatch.setenv("MISP_API_KEY", "short")
        
        with pytest.raises(ConfigurationError, match="appears to be invalid"):
            Config()
    
    def test_config_valid(self, monkeypatch):
        """Test config accepts valid configuration."""
        monkeypatch.setenv("MISP_URL", "https://misp.example.com")
        monkeypatch.setenv("MISP_API_KEY", "valid_api_key_12345")
        monkeypatch.setenv("MISP_VERIFY_SSL", "false")
        monkeypatch.setenv("MISP_TIMEOUT", "30")
        
        config = Config()
        assert config.misp_url == "https://misp.example.com"
        assert config.misp_verify_ssl is False
        assert config.misp_timeout == 30

    def test_check_updates_default_true(self, monkeypatch):
        monkeypatch.setenv("MISP_URL", "https://misp.example.com")
        monkeypatch.setenv("MISP_API_KEY", "valid_api_key_12345")
        monkeypatch.delenv("MISP_CHECK_UPDATES", raising=False)
        assert Config().check_updates is True

    def test_check_updates_false(self, monkeypatch):
        monkeypatch.setenv("MISP_URL", "https://misp.example.com")
        monkeypatch.setenv("MISP_API_KEY", "valid_api_key_12345")
        monkeypatch.setenv("MISP_CHECK_UPDATES", "false")
        assert Config().check_updates is False


class TestTLSFingerprints:
    """Tests for TLS fingerprint handling (JA3/JA4 as objects, JARM/HASSH as attributes)."""

    def _make_client(self):
        """Helper to create a mocked MISPClient."""
        with patch('src.misp_client.ExpandedPyMISP'):
            return MISPClient(
                url="https://misp.example.com",
                api_key="test_key"
            )

    # -- validation -----------------------------------------------------------

    def test_validate_ja3_valid(self):
        client = self._make_client()
        assert client._validate_tls_fingerprint("ja3", "a0e9f5d64349fb13f5e0cd8c6e6e6e6e") is True

    def test_validate_ja3_invalid(self):
        client = self._make_client()
        assert client._validate_tls_fingerprint("ja3", "too_short") is False

    def test_validate_ja4_valid(self):
        client = self._make_client()
        assert client._validate_tls_fingerprint("ja4", "t13d190900_9dc949149365_97f8aa674fd9") is True

    def test_validate_ja4_invalid(self):
        client = self._make_client()
        assert client._validate_tls_fingerprint("ja4", "short") is False

    def test_validate_jarm_valid(self):
        client = self._make_client()
        assert client._validate_tls_fingerprint(
            "jarm", "2ad2ad16d2ad2ad22c2ad2ad2ad2ad6b2ad2ad2ad2ad2ad2ad2ad2ad2ad2ad"
        ) is True

    def test_validate_hassh_valid(self):
        client = self._make_client()
        assert client._validate_tls_fingerprint("hassh", "b12c77b52b4c289748acb9b10fb10976") is True

    def test_validate_unknown_type_rejected(self):
        client = self._make_client()
        with pytest.raises(MISPValidationError, match="Unknown TLS fingerprint type"):
            client.create_ddos_event(
                event_name="Test",
                event_date="2024-01-01",
                attacker_ips=["192.168.1.1"],
                annotation_text="Test",
                tls_fingerprints={"unknown_fp": ["value"]}
            )

    # -- object vs attribute routing ------------------------------------------

    def test_ja3_added_as_object(self):
        """JA3 fingerprints must be added as MISP objects, not flat attributes."""
        client = self._make_client()
        # Mock add_event to capture the event being submitted
        _echo_add_event(client, event_id=1, uuid="test-uuid")

        client.create_ddos_event(
            event_name="JA3 Test",
            event_date="2024-01-01",
            attacker_ips=["192.168.1.1"],
            annotation_text="Testing JA3 object",
            tls_fingerprints={"ja3": ["a0e9f5d64349fb13f5e0cd8c6e6e6e6e"]}
        )

        # Inspect the MISPEvent that was passed to add_event
        call_args = client.client.add_event.call_args
        event = call_args[0][0] if call_args[0] else call_args[1].get("event")

        # Should have objects: ip-port + annotation + ja3
        ja3_objects = [o for o in event.objects if o.name == "ja3"]
        assert len(ja3_objects) == 1
        attrs = ja3_objects[0].attributes
        assert any(a.type == "ja3-fingerprint-md5" for a in attrs)

    def test_ja4_added_as_object(self):
        """JA4 fingerprints must be added as ja4-plus MISP objects with ja4-type."""
        client = self._make_client()
        _echo_add_event(client, event_id=2, uuid="test-uuid-2")

        client.create_ddos_event(
            event_name="JA4 Test",
            event_date="2024-01-01",
            attacker_ips=["10.0.0.1"],
            annotation_text="Testing JA4 object",
            tls_fingerprints={"ja4": ["t13d190900_9dc949149365_97f8aa674fd9"]}
        )

        call_args = client.client.add_event.call_args
        event = call_args[0][0] if call_args[0] else call_args[1].get("event")

        ja4_objects = [o for o in event.objects if o.name == "ja4-plus"]
        assert len(ja4_objects) == 1

        # Should have the fingerprint value attribute
        fp_attrs = [a for a in ja4_objects[0].attributes if a.object_relation == "ja4-fingerprint"]
        assert len(fp_attrs) == 1
        assert fp_attrs[0].value == "t13d190900_9dc949149365_97f8aa674fd9"

        # Should have the ja4-type attribute set to "JA4"
        type_attrs = [a for a in ja4_objects[0].attributes if a.object_relation == "ja4-type"]
        assert len(type_attrs) == 1
        assert type_attrs[0].value == "JA4"

        # Template UUID should be set
        assert ja4_objects[0].template_uuid == "2c15c75e-e7db-4b62-8d17-633e7571818f"

    def test_jarm_added_as_attribute(self):
        """JARM fingerprints must remain as flat event attributes."""
        client = self._make_client()
        _echo_add_event(client, event_id=3, uuid="test-uuid-3")

        jarm_value = "2ad2ad16d2ad2ad22c2ad2ad2ad2ad6b2ad2ad2ad2ad2ad2ad2ad2ad2ad2ad"
        client.create_ddos_event(
            event_name="JARM Test",
            event_date="2024-01-01",
            attacker_ips=["10.0.0.2"],
            annotation_text="Testing JARM attribute",
            tls_fingerprints={"jarm": [jarm_value]}
        )

        call_args = client.client.add_event.call_args
        event = call_args[0][0] if call_args[0] else call_args[1].get("event")

        # JARM should NOT appear as an object
        jarm_objects = [o for o in event.objects if o.name == "jarm"]
        assert len(jarm_objects) == 0
        # It should be a flat attribute on the event
        jarm_attrs = [a for a in event.attributes if a.type == "jarm-fingerprint"]
        assert len(jarm_attrs) == 1
        assert jarm_attrs[0].value == jarm_value

    def test_mixed_fingerprints(self):
        """JA3 and JARM in the same event: JA3 as object, JARM as attribute."""
        client = self._make_client()
        _echo_add_event(client, event_id=4, uuid="test-uuid-4")

        jarm_value = "2ad2ad16d2ad2ad22c2ad2ad2ad2ad6b2ad2ad2ad2ad2ad2ad2ad2ad2ad2ad"
        client.create_ddos_event(
            event_name="Mixed FP Test",
            event_date="2024-01-01",
            attacker_ips=["10.0.0.3"],
            annotation_text="Mixed fingerprints",
            tls_fingerprints={
                "ja3": ["a0e9f5d64349fb13f5e0cd8c6e6e6e6e"],
                "jarm": [jarm_value]
            }
        )

        call_args = client.client.add_event.call_args
        event = call_args[0][0] if call_args[0] else call_args[1].get("event")

        ja3_objects = [o for o in event.objects if o.name == "ja3"]
        assert len(ja3_objects) == 1
        jarm_attrs = [a for a in event.attributes if a.type == "jarm-fingerprint"]
        assert len(jarm_attrs) == 1

    def test_multiple_ja3_values_create_multiple_objects(self):
        """Each JA3 fingerprint value gets its own MISP object."""
        client = self._make_client()
        _echo_add_event(client, event_id=5, uuid="test-uuid-5")

        client.create_ddos_event(
            event_name="Multi JA3",
            event_date="2024-01-01",
            attacker_ips=["10.0.0.4"],
            annotation_text="Two JA3 values",
            tls_fingerprints={
                "ja3": [
                    "a0e9f5d64349fb13f5e0cd8c6e6e6e6e",
                    "e7d705a3286e19ea42f587b344ee6865"
                ]
            }
        )

        call_args = client.client.add_event.call_args
        event = call_args[0][0] if call_args[0] else call_args[1].get("event")

        ja3_objects = [o for o in event.objects if o.name == "ja3"]
        assert len(ja3_objects) == 2

    # -- CSV fingerprint parsing ----------------------------------------------

    def test_csv_row_with_ja3_fingerprint(self):
        """CSV row with ja3 column is parsed into tls_fingerprints dict."""
        validator = DDoSEventValidator()
        row = {
            "date": "2024-01-15",
            "event_name": "CSV FP Test",
            "attacker_ips": "192.168.1.1",
            "annotation_text": "Test with JA3",
            "ja3": "a0e9f5d64349fb13f5e0cd8c6e6e6e6e"
        }
        result = validator.validate_row(row, 1)
        assert "ja3" in result["tls_fingerprints"]
        assert result["tls_fingerprints"]["ja3"] == ["a0e9f5d64349fb13f5e0cd8c6e6e6e6e"]

    def test_csv_row_with_ja4_fingerprint(self):
        """CSV row with ja4 column is parsed into tls_fingerprints dict."""
        validator = DDoSEventValidator()
        row = {
            "date": "2024-01-15",
            "event_name": "CSV JA4 Test",
            "attacker_ips": "192.168.1.1",
            "annotation_text": "Test with JA4",
            "ja4": "t13d190900_9dc949149365_97f8aa674fd9"
        }
        result = validator.validate_row(row, 1)
        assert "ja4" in result["tls_fingerprints"]

    def test_csv_process_with_fingerprints(self, tmp_path):
        """Full CSV processing with fingerprint columns."""
        csv_content = (
            "date,event_name,attacker_ips,annotation_text,ja3,jarm\n"
            "2024-01-15,FP Event,192.168.1.1,Test,"
            "a0e9f5d64349fb13f5e0cd8c6e6e6e6e,"
            "2ad2ad16d2ad2ad22c2ad2ad2ad2ad6b2ad2ad2ad2ad2ad2ad2ad2ad2ad2ad\n"
        )
        test_file = tmp_path / "fp_test.csv"
        test_file.write_text(csv_content)

        processor = CSVProcessor()
        result = processor.process_csv(str(test_file))

        assert result["total_rows"] == 1
        assert len(result["valid_events"]) == 1
        event = result["valid_events"][0]
        assert "ja3" in event["tls_fingerprints"]
        assert "jarm" in event["tls_fingerprints"]


# ===========================================================================
# Event types (ddos / artex), technique tags and post-upload tag check
# ===========================================================================

ARTEX_TAG = 'misp-galaxy:tool="ARTEX"'
T1498_TAG = 'misp-galaxy:mitre-attack-pattern="Network Denial of Service - T1498"'
T1595_TAG = 'misp-galaxy:mitre-attack-pattern="Active Scanning - T1595"'
T1190_TAG = 'misp-galaxy:mitre-attack-pattern="Exploit Public-Facing Application - T1190"'
T1110_TAG = 'misp-galaxy:mitre-attack-pattern="Brute Force - T1110"'


class TestEventTypes:
    """Event-type table, technique normalisation and create_event tagging."""

    def _make_client(self):
        with patch('src.misp_client.ExpandedPyMISP'):
            return MISPClient(url="https://misp.example.com", api_key="test_key")

    def _create(self, client, **kwargs):
        return client.create_event(
            event_name="E", event_date="2024-06-01",
            attacker_ips=["192.0.2.1"], annotation_text="Note", **kwargs
        )

    def _submitted_tags(self, client):
        event = client.client.add_event.call_args[0][0]
        return [t.name for t in event.tags]

    def test_event_type_table(self):
        assert set(EVENT_TYPES) == {"ddos", "artex"}
        assert EVENT_TYPES["ddos"]["fixed_tags"] == [T1498_TAG]
        assert EVENT_TYPES["ddos"]["techniques"] == {}
        assert EVENT_TYPES["artex"]["fixed_tags"] == [ARTEX_TAG]
        assert EVENT_TYPES["artex"]["techniques"] == {
            "scanning": T1595_TAG,
            "exploitation": T1190_TAG,
            "brute-force": T1110_TAG,
        }
        assert TECHNIQUE_ALIASES == {
            "t1595": "scanning", "t1190": "exploitation", "t1110": "brute-force",
        }

    def test_normalize_event_type(self):
        assert normalize_event_type(None) == "ddos"
        assert normalize_event_type("") == "ddos"
        assert normalize_event_type("  ") == "ddos"
        assert normalize_event_type(" Artex ") == "artex"
        assert normalize_event_type("ARTEX") == "artex"
        with pytest.raises(MISPValidationError, match="Unknown event type 'artx'"):
            normalize_event_type("artx")

    def test_normalize_techniques_keys_aliases_dedupe(self):
        result = normalize_techniques(
            "artex", [" Scanning ", "", "T1595", "exploitation"]
        )
        assert result == ["scanning", "exploitation"]

    def test_normalize_techniques_none_is_empty(self):
        assert normalize_techniques("artex", None) == []
        assert normalize_techniques("ddos", None) == []

    def test_normalize_techniques_rejects_unknown(self):
        with pytest.raises(MISPValidationError, match="recon"):
            normalize_techniques("artex", ["recon"])

    def test_techniques_on_ddos_rejected(self):
        with pytest.raises(
            MISPValidationError, match="Techniques are only allowed for Artex events"
        ):
            normalize_techniques("ddos", ["scanning"])
        client = self._make_client()
        with pytest.raises(MISPValidationError):
            self._create(client, event_type="ddos", techniques=["scanning"])

    def test_artex_event_tags(self):
        client = self._make_client()
        _echo_add_event(client)
        result = self._create(
            client, event_type="artex", techniques=["scanning", "T1110"], tlp="amber"
        )
        tags = self._submitted_tags(client)
        assert ARTEX_TAG in tags
        assert T1595_TAG in tags
        assert T1110_TAG in tags
        assert T1190_TAG not in tags
        assert "tlp:amber" in tags
        assert 'workflow:state="draft"' in tags
        assert not any("T1498" in t for t in tags)
        assert result["event_type"] == "artex"

    def test_artex_without_techniques(self):
        client = self._make_client()
        _echo_add_event(client)
        self._create(client, event_type="artex")
        tags = self._submitted_tags(client)
        assert ARTEX_TAG in tags
        assert not any("mitre-attack-pattern" in t for t in tags)

    def test_ddos_wrapper_unchanged(self):
        client = self._make_client()
        _echo_add_event(client)
        result = client.create_ddos_event(
            event_name="E", event_date="2024-06-01",
            attacker_ips=["192.0.2.1"], annotation_text="Note",
        )
        tags = self._submitted_tags(client)
        assert T1498_TAG in tags
        assert ARTEX_TAG not in tags
        assert result["event_type"] == "ddos"
        assert result["success"] is True

    def test_objects_same_for_artex(self):
        client = self._make_client()
        _echo_add_event(client)
        self._create(client, event_type="artex", destination_ips=["198.51.100.5"],
                     destination_ports=[443])
        event = client.client.add_event.call_args[0][0]
        names = [o.name for o in event.objects]
        assert "ip-port" in names
        assert "annotation" in names
        ip_port = [o for o in event.objects if o.name == "ip-port"][0]
        assert any(a.value == "192.0.2.1" for a in ip_port.attributes)

    def test_missing_type_tag_after_upload_raises(self):
        client = self._make_client()
        resp = MagicMock()
        resp.id = 100
        resp.uuid = "uuid-100"
        resp.tags = []
        resp.galaxies = []
        client.client.add_event = MagicMock(return_value=resp)
        with pytest.raises(MISPValidationError) as exc:
            self._create(client, event_type="artex")
        message = str(exc.value)
        assert "100" in message
        assert "/events/view/100" in message
        assert ARTEX_TAG in message
        assert "galaxies" in message
        assert client.client.add_event.call_count == 1

    def test_tag_found_via_galaxies_passes(self):
        client = self._make_client()
        resp = MagicMock()
        resp.id = 100
        resp.uuid = "uuid-100"
        resp.tags = []
        resp.galaxies = [Mock(clusters=[Mock(tag_name=ARTEX_TAG)])]
        client.client.add_event = MagicMock(return_value=resp)
        result = self._create(client, event_type="artex")
        assert result["success"] is True
        assert result["event_id"] == 100


# ===========================================================================
# MISPClient — create_ddos_event success paths & edge cases
# ===========================================================================

class TestMISPClientCreateEvent:
    """Tests for MISPClient.create_ddos_event full success & edge paths."""

    def _make_client(self):
        with patch('src.misp_client.ExpandedPyMISP'):
            return MISPClient(url="https://misp.example.com", api_key="test_key")

    def _mock_add_event(self, client):
        return _echo_add_event(client)

    # --- success path -------------------------------------------------------

    def test_create_event_success_minimal(self):
        """Event with only required fields succeeds."""
        client = self._make_client()
        self._mock_add_event(client)

        result = client.create_ddos_event(
            event_name="Minimal",
            event_date="2024-06-01",
            attacker_ips=["10.0.0.1"],
            annotation_text="Test"
        )
        assert result["success"] is True
        assert result["event_id"] == 100
        assert result["event_uuid"] == "uuid-100"
        assert "url" in result

    def test_create_event_with_destination_ips_and_ports(self):
        """Event with destination IPs and ports populates ip-port object."""
        client = self._make_client()
        self._mock_add_event(client)

        result = client.create_ddos_event(
            event_name="Full event",
            event_date="2024-06-01",
            attacker_ips=["10.0.0.1"],
            destination_ips=["192.168.1.1", "192.168.1.2"],
            destination_ports=[443, 80],
            annotation_text="Detailed",
            tlp="amber"
        )
        assert result["success"] is True

        event = client.client.add_event.call_args[0][0]
        ip_port_objs = [o for o in event.objects if o.name == "ip-port"]
        assert len(ip_port_objs) == 1
        # Check destination IPs and ports were added
        attrs = ip_port_objs[0].attributes
        dst_ips = [a for a in attrs if a.object_relation == "ip-dst"]
        dst_ports = [a for a in attrs if a.object_relation == "dst-port"]
        assert len(dst_ips) == 2
        assert len(dst_ports) == 2

    def test_create_event_tags_applied(self):
        """Event gets TLP, MITRE, and workflow tags."""
        client = self._make_client()
        self._mock_add_event(client)

        client.create_ddos_event(
            event_name="Tag test",
            event_date="2024-06-01",
            attacker_ips=["10.0.0.1"],
            annotation_text="Tags",
            tlp="red"
        )
        event = client.client.add_event.call_args[0][0]
        tag_names = [t.name for t in event.tags]
        assert "tlp:red" in tag_names
        assert any("T1498" in t for t in tag_names)
        assert any("workflow" in t for t in tag_names)

    def test_create_event_annotation_object(self):
        """Annotation text creates an annotation MISPObject."""
        client = self._make_client()
        self._mock_add_event(client)

        client.create_ddos_event(
            event_name="Ann",
            event_date="2024-06-01",
            attacker_ips=["10.0.0.1"],
            annotation_text="My annotation"
        )
        event = client.client.add_event.call_args[0][0]
        ann_objs = [o for o in event.objects if o.name == "annotation"]
        assert len(ann_objs) == 1
        assert any(a.value == "My annotation" for a in ann_objs[0].attributes)

    # --- TLP validation -----------------------------------------------------

    def test_create_event_invalid_tlp(self):
        client = self._make_client()
        with pytest.raises(MISPValidationError, match="Invalid TLP level"):
            client.create_ddos_event(
                event_name="E",
                event_date="2024-01-01",
                attacker_ips=["10.0.0.1"],
                annotation_text="T",
                tlp="purple"
            )

    def test_create_event_all_valid_tlp_levels(self):
        """All four TLP levels are accepted."""
        client = self._make_client()
        for tlp in ("clear", "green", "amber", "red"):
            self._mock_add_event(client)
            result = client.create_ddos_event(
                event_name=f"TLP {tlp}",
                event_date="2024-01-01",
                attacker_ips=["10.0.0.1"],
                annotation_text="T",
                tlp=tlp
            )
            assert result["success"] is True

    # --- empty / invalid inputs ---------------------------------------------

    def test_create_event_empty_attacker_list(self):
        client = self._make_client()
        with pytest.raises(MISPValidationError, match="Attacker IPs must be"):
            client.create_ddos_event(
                event_name="E",
                event_date="2024-01-01",
                attacker_ips=[],
                annotation_text="T"
            )

    def test_create_event_invalid_destination_ip(self):
        client = self._make_client()
        with pytest.raises(MISPValidationError, match="Invalid destination IP"):
            client.create_ddos_event(
                event_name="E",
                event_date="2024-01-01",
                attacker_ips=["10.0.0.1"],
                destination_ips=["bad_ip"],
                annotation_text="T"
            )

    def test_create_event_empty_date(self):
        client = self._make_client()
        with pytest.raises(MISPValidationError, match="Event date must be"):
            client.create_ddos_event(
                event_name="E",
                event_date="",
                attacker_ips=["10.0.0.1"],
                annotation_text="T"
            )

    def test_create_event_destination_ips_not_list(self):
        client = self._make_client()
        with pytest.raises(MISPValidationError, match="Destination IPs must be"):
            client.create_ddos_event(
                event_name="E",
                event_date="2024-01-01",
                attacker_ips=["10.0.0.1"],
                destination_ips="10.0.0.2",
                annotation_text="T"
            )

    def test_create_event_tls_not_dict(self):
        client = self._make_client()
        with pytest.raises(MISPValidationError, match="must be a dictionary"):
            client.create_ddos_event(
                event_name="E",
                event_date="2024-01-01",
                attacker_ips=["10.0.0.1"],
                annotation_text="T",
                tls_fingerprints="not_a_dict"
            )

    def test_create_event_tls_values_not_list(self):
        client = self._make_client()
        with pytest.raises(MISPValidationError, match="must be a list"):
            client.create_ddos_event(
                event_name="E",
                event_date="2024-01-01",
                attacker_ips=["10.0.0.1"],
                annotation_text="T",
                tls_fingerprints={"ja3": "single_value"}
            )

    def test_create_event_invalid_tls_value(self):
        client = self._make_client()
        with pytest.raises(MISPValidationError, match="Invalid ja3 fingerprint"):
            client.create_ddos_event(
                event_name="E",
                event_date="2024-01-01",
                attacker_ips=["10.0.0.1"],
                annotation_text="T",
                tls_fingerprints={"ja3": ["too_short"]}
            )

    # --- PyMISP error propagation -------------------------------------------

    def test_create_event_pymisp_error(self):
        """PyMISPError during add_event raises MISPConnectionError."""
        from pymisp import PyMISPError
        client = self._make_client()
        client.client.add_event = MagicMock(side_effect=PyMISPError("fail"))
        with pytest.raises(MISPConnectionError, match="Failed to create event"):
            client.create_ddos_event(
                event_name="E",
                event_date="2024-01-01",
                attacker_ips=["10.0.0.1"],
                annotation_text="T"
            )

    def test_create_event_unexpected_error(self):
        """Generic exception during add_event raises MISPClientError."""
        client = self._make_client()
        client.client.add_event = MagicMock(side_effect=RuntimeError("boom"))
        with pytest.raises(MISPClientError, match="Unexpected error"):
            client.create_ddos_event(
                event_name="E",
                event_date="2024-01-01",
                attacker_ips=["10.0.0.1"],
                annotation_text="T"
            )


# ===========================================================================
# MISPClient — get_event, search_events, export_all_events
# ===========================================================================

class TestMISPClientQueries:
    """Tests for event retrieval, search, and export."""

    def _make_client(self):
        with patch('src.misp_client.ExpandedPyMISP'):
            return MISPClient(url="https://misp.example.com", api_key="test_key")

    # --- get_event ----------------------------------------------------------

    def test_get_event_success(self):
        client = self._make_client()
        mock_event = MagicMock()
        mock_event.to_dict.return_value = {"id": 1, "info": "test"}
        client.client.get_event = MagicMock(return_value=mock_event)

        result = client.get_event(1)
        assert result["id"] == 1
        client.client.get_event.assert_called_once_with(1, pythonify=True)

    def test_get_event_invalid_id(self):
        client = self._make_client()
        with pytest.raises(MISPValidationError, match="positive integer"):
            client.get_event(0)

    def test_get_event_negative_id(self):
        client = self._make_client()
        with pytest.raises(MISPValidationError, match="positive integer"):
            client.get_event(-5)

    def test_get_event_connection_error(self):
        client = self._make_client()
        client.client.get_event = MagicMock(side_effect=Exception("timeout"))
        with pytest.raises(MISPConnectionError, match="Failed to retrieve"):
            client.get_event(1)

    # --- search_events ------------------------------------------------------

    def test_search_events_success(self):
        client = self._make_client()
        mock_e1 = MagicMock()
        mock_e1.to_dict.return_value = {"id": 1}
        mock_e2 = MagicMock()
        mock_e2.to_dict.return_value = {"id": 2}
        client.client.search = MagicMock(return_value=[mock_e1, mock_e2])

        results = client.search_events(tags=["tlp:green"])
        assert len(results) == 2

    def test_search_events_empty(self):
        client = self._make_client()
        client.client.search = MagicMock(return_value=[])
        assert client.search_events() == []

    def test_search_events_none(self):
        client = self._make_client()
        client.client.search = MagicMock(return_value=None)
        assert client.search_events() == []

    def test_search_events_error(self):
        client = self._make_client()
        client.client.search = MagicMock(side_effect=Exception("err"))
        with pytest.raises(MISPConnectionError, match="Failed to search"):
            client.search_events()

    # --- export_all_events --------------------------------------------------

    def test_export_all_events_list_response(self):
        client = self._make_client()
        client.client.search = MagicMock(return_value=[
            {"Event": {"id": "1", "info": "e1"}},
            {"Event": {"id": "2", "info": "e2"}},
        ])
        result = client.export_all_events()
        assert len(result) == 2
        assert result[0]["id"] == "1"

    def test_export_all_events_dict_response(self):
        client = self._make_client()
        client.client.search = MagicMock(return_value={
            "response": [{"Event": {"id": "1"}}]
        })
        result = client.export_all_events()
        assert len(result) == 1

    def test_export_all_events_single_event_dict(self):
        client = self._make_client()
        client.client.search = MagicMock(return_value={
            "Event": {"id": "99", "info": "solo"}
        })
        result = client.export_all_events()
        assert len(result) == 1
        assert result[0]["id"] == "99"

    def test_export_all_events_empty(self):
        client = self._make_client()
        client.client.search = MagicMock(return_value=[])
        assert client.export_all_events() == []

    def test_export_all_events_connection_error(self):
        from pymisp import PyMISPError
        client = self._make_client()
        client.client.search = MagicMock(side_effect=PyMISPError("fail"))
        with pytest.raises(MISPConnectionError, match="Failed to export"):
            client.export_all_events()

    def test_export_all_events_unexpected_error(self):
        client = self._make_client()
        client.client.search = MagicMock(side_effect=RuntimeError("boom"))
        with pytest.raises(MISPClientError, match="Unexpected error"):
            client.export_all_events()


# ===========================================================================
# MISPClient — TLS fingerprint object details (ja3s template, ja4 variants)
# ===========================================================================

class TestTLSObjectDetails:
    """Verify correct MISP object template mapping for TLS fingerprints."""

    def _make_client(self):
        with patch('src.misp_client.ExpandedPyMISP'):
            return MISPClient(url="https://misp.example.com", api_key="test_key")

    def _submit_event(self, client, fp_dict):
        _echo_add_event(client, event_id=1, uuid="u")
        client.create_ddos_event(
            event_name="T", event_date="2024-01-01",
            attacker_ips=["10.0.0.1"], annotation_text="T",
            tls_fingerprints=fp_dict
        )
        return client.client.add_event.call_args[0][0]

    def test_ja3s_uses_ja3s_template(self):
        """JA3S must use the 'ja3s' object template, not 'ja3'."""
        client = self._make_client()
        event = self._submit_event(client, {"ja3s": ["a0e9f5d64349fb13f5e0cd8c6e6e6e6e"]})
        ja3s_objs = [o for o in event.objects if o.name == "ja3s"]
        assert len(ja3s_objs) == 1
        assert ja3s_objs[0].template_uuid == "7f377f66-d128-4b97-897f-592d06ba2ff7"

    def test_ja4_variants_set_correct_type(self):
        """Each JA4 variant sets the matching ja4-type on the ja4-plus object."""
        client = self._make_client()
        variants = {
            "ja4": "JA4", "ja4s": "JA4S", "ja4h": "JA4H", "ja4x": "JA4X",
            "ja4t": "JA4T", "ja4ts": "JA4TS", "ja4ssh": "JA4SSH",
        }
        for fp_key, expected_type in variants.items():
            event = self._submit_event(client, {fp_key: ["t13d190900_9dc949149365_97f8aa674fd9"]})
            jp_objs = [o for o in event.objects if o.name == "ja4-plus"]
            assert len(jp_objs) == 1, f"Expected 1 ja4-plus object for {fp_key}"
            type_attrs = [a for a in jp_objs[0].attributes if a.object_relation == "ja4-type"]
            assert len(type_attrs) == 1
            assert type_attrs[0].value == expected_type, f"{fp_key} should set ja4-type={expected_type}"

    def test_ja3_template_uuid(self):
        """JA3 object has correct template UUID pinned."""
        client = self._make_client()
        event = self._submit_event(client, {"ja3": ["a0e9f5d64349fb13f5e0cd8c6e6e6e6e"]})
        ja3_objs = [o for o in event.objects if o.name == "ja3"]
        assert ja3_objs[0].template_uuid == "09b45449-5d6e-492c-a68a-cb2e188cbfac"

    def test_hassh_added_as_attribute(self):
        """HASSH fingerprints are flat event attributes, not objects."""
        client = self._make_client()
        event = self._submit_event(client, {"hassh": ["b12c77b52b4c289748acb9b10fb10976"]})
        hassh_attrs = [a for a in event.attributes if a.type == "hassh-md5"]
        assert len(hassh_attrs) == 1

    def test_hasshserver_added_as_attribute(self):
        """HASSH-server fingerprints are flat event attributes."""
        client = self._make_client()
        event = self._submit_event(client, {"hasshserver": ["b12c77b52b4c289748acb9b10fb10976"]})
        attrs = [a for a in event.attributes if a.type == "hasshserver-md5"]
        assert len(attrs) == 1


# ===========================================================================
# MISPClient — TLS fingerprint validation edge cases
# ===========================================================================

class TestTLSFingerprintValidation:
    """Validate TLS fingerprint format checking across all types."""

    def _make_client(self):
        with patch('src.misp_client.ExpandedPyMISP'):
            return MISPClient(url="https://misp.example.com", api_key="test_key")

    def test_ja3_exact_32_hex(self):
        c = self._make_client()
        assert c._validate_tls_fingerprint("ja3", "a" * 32) is True
        assert c._validate_tls_fingerprint("ja3", "a" * 31) is False
        assert c._validate_tls_fingerprint("ja3", "a" * 33) is False

    def test_ja3s_same_as_ja3(self):
        c = self._make_client()
        assert c._validate_tls_fingerprint("ja3s", "abcdef1234567890abcdef1234567890") is True

    def test_jarm_exact_62_hex(self):
        c = self._make_client()
        assert c._validate_tls_fingerprint("jarm", "a" * 62) is True
        assert c._validate_tls_fingerprint("jarm", "a" * 61) is False

    def test_hassh_32_hex(self):
        c = self._make_client()
        assert c._validate_tls_fingerprint("hassh", "0" * 32) is True

    def test_hasshserver_32_hex(self):
        c = self._make_client()
        assert c._validate_tls_fingerprint("hasshserver", "f" * 32) is True
        assert c._validate_tls_fingerprint("hasshserver", "f" * 31) is False

    def test_ja4_family_10_to_50_alnum(self):
        c = self._make_client()
        assert c._validate_tls_fingerprint("ja4", "t13d190900_9dc949149365_97f8aa674fd9") is True
        assert c._validate_tls_fingerprint("ja4s", "abcdefghij") is True       # 10 chars
        assert c._validate_tls_fingerprint("ja4h", "short") is False           # < 10
        assert c._validate_tls_fingerprint("ja4x", "a" * 51) is False          # > 50

    def test_empty_value_rejected(self):
        c = self._make_client()
        assert c._validate_tls_fingerprint("ja3", "") is False
        assert c._validate_tls_fingerprint("ja3", None) is False

    def test_unknown_type_alphanumeric_accepted(self):
        c = self._make_client()
        assert c._validate_tls_fingerprint("future_fp", "abc-123_XYZ") is True
        assert c._validate_tls_fingerprint("future_fp", "has space") is False


# ===========================================================================
# CSVProcessor — advanced scenarios
# ===========================================================================

class TestCSVProcessorAdvanced:
    """Advanced CSV processing tests."""

    def test_multiple_rows_valid(self, tmp_path):
        csv = (
            "date,event_name,attacker_ips,annotation_text,tlp\n"
            "2024-01-01,Event A,10.0.0.1,Ann A,green\n"
            "2024-01-02,Event B,10.0.0.2;10.0.0.3,Ann B,amber\n"
            "2024-01-03,Event C,10.0.0.4,Ann C,red\n"
        )
        f = tmp_path / "multi.csv"
        f.write_text(csv)
        result = CSVProcessor().process_csv(str(f))
        assert result["total_rows"] == 3
        assert len(result["valid_events"]) == 3
        # Second event has 2 attacker IPs
        assert len(result["valid_events"][1]["attacker_ips"]) == 2

    def test_skip_invalid_rows(self, tmp_path):
        csv = (
            "date,event_name,attacker_ips,annotation_text\n"
            "2024-01-01,Good,10.0.0.1,OK\n"
            "bad-date,Bad,999.999.999.999,Nope\n"
            "2024-01-03,Also Good,10.0.0.2,Fine\n"
        )
        f = tmp_path / "skip.csv"
        f.write_text(csv)
        result = CSVProcessor().process_csv(str(f), skip_invalid=True)
        assert len(result["valid_events"]) == 2
        assert len(result["invalid_rows"]) == 1

    def test_fail_fast_on_invalid(self, tmp_path):
        csv = (
            "date,event_name,attacker_ips,annotation_text\n"
            "bad-date,Bad,10.0.0.1,Nope\n"
            "2024-01-03,Good,10.0.0.2,Fine\n"
        )
        f = tmp_path / "failfast.csv"
        f.write_text(csv)
        with pytest.raises(CSVValidationError, match="Invalid date"):
            CSVProcessor().process_csv(str(f), skip_invalid=False)

    def test_comment_lines_skipped(self, tmp_path):
        csv = (
            "# This is a comment\n"
            "date,event_name,attacker_ips,annotation_text\n"
            "# Another comment\n"
            "2024-01-01,Event,10.0.0.1,Ann\n"
        )
        f = tmp_path / "comments.csv"
        f.write_text(csv)
        result = CSVProcessor().process_csv(str(f))
        assert result["total_rows"] == 1
        assert len(result["valid_events"]) == 1

    def test_file_too_large(self, tmp_path):
        f = tmp_path / "big.csv"
        f.write_text("x" * (11 * 1024 * 1024))  # 11 MB
        with pytest.raises(ValueError, match="File too large"):
            CSVProcessor(max_file_size_mb=10)._validate_file_path(str(f))

    def test_directory_rejected(self, tmp_path):
        with pytest.raises(ValueError, match="Not a file"):
            CSVProcessor()._validate_file_path(str(tmp_path))

    def test_csv_with_destination_ports(self, tmp_path):
        csv = (
            "date,event_name,attacker_ips,annotation_text,destination_ips,destination_ports\n"
            "2024-01-01,E,10.0.0.1,Ann,192.168.1.1;192.168.1.2,443;80\n"
        )
        f = tmp_path / "ports.csv"
        f.write_text(csv)
        result = CSVProcessor().process_csv(str(f))
        ev = result["valid_events"][0]
        assert ev["destination_ports"] == [443, 80]
        assert len(ev["destination_ips"]) == 2

    def test_invalid_destination_port_rejected(self, tmp_path):
        csv = (
            "date,event_name,attacker_ips,annotation_text,destination_ports\n"
            "2024-01-01,E,10.0.0.1,Ann,99999\n"
        )
        f = tmp_path / "badport.csv"
        f.write_text(csv)
        with pytest.raises(CSVValidationError, match="Invalid destination port"):
            CSVProcessor().process_csv(str(f))

    def test_invalid_tls_in_csv_rejected(self, tmp_path):
        csv = (
            "date,event_name,attacker_ips,annotation_text,ja3\n"
            "2024-01-01,E,10.0.0.1,Ann,short\n"
        )
        f = tmp_path / "badfp.csv"
        f.write_text(csv)
        with pytest.raises(CSVValidationError, match="Invalid JA3 fingerprint"):
            CSVProcessor().process_csv(str(f))

    def test_multiple_fingerprints_semicolon_separated(self, tmp_path):
        csv = (
            "date,event_name,attacker_ips,annotation_text,ja3\n"
            "2024-01-01,E,10.0.0.1,Ann,"
            "a0e9f5d64349fb13f5e0cd8c6e6e6e6e;e7d705a3286e19ea42f587b344ee6865\n"
        )
        f = tmp_path / "multifp.csv"
        f.write_text(csv)
        result = CSVProcessor().process_csv(str(f))
        assert len(result["valid_events"][0]["tls_fingerprints"]["ja3"]) == 2


# ===========================================================================
# DDoSEventValidator — edge cases
# ===========================================================================

class TestDDoSEventValidatorAdvanced:
    """Edge-case tests for DDoSEventValidator."""

    def setup_method(self):
        self.v = DDoSEventValidator()

    def test_long_event_name_rejected(self):
        row = {
            "date": "2024-01-01",
            "event_name": "A" * 256,
            "attacker_ips": "10.0.0.1",
            "annotation_text": "T"
        }
        with pytest.raises(CSVValidationError, match="exceeds 255"):
            self.v.validate_row(row, 1)

    def test_long_annotation_rejected(self):
        row = {
            "date": "2024-01-01",
            "event_name": "E",
            "attacker_ips": "10.0.0.1",
            "annotation_text": "X" * 5001
        }
        with pytest.raises(CSVValidationError, match="exceeds 5000"):
            self.v.validate_row(row, 1)

    def test_too_many_attacker_ips_rejected(self):
        ips = ";".join(f"10.0.{i//256}.{i%256}" for i in range(1001))
        row = {
            "date": "2024-01-01",
            "event_name": "E",
            "attacker_ips": ips,
            "annotation_text": "T"
        }
        with pytest.raises(CSVValidationError, match="Too many attacker IPs"):
            self.v.validate_row(row, 1)

    def test_default_tlp_is_green(self):
        row = {
            "date": "2024-01-01",
            "event_name": "E",
            "attacker_ips": "10.0.0.1",
            "annotation_text": "T"
        }
        result = self.v.validate_row(row, 1)
        assert result["tlp"] == "green"

    def test_empty_destination_ips_gives_none(self):
        row = {
            "date": "2024-01-01",
            "event_name": "E",
            "attacker_ips": "10.0.0.1",
            "annotation_text": "T",
            "destination_ips": ""
        }
        result = self.v.validate_row(row, 1)
        assert result["destination_ips"] is None

    def test_invalid_attacker_ip_in_row(self):
        row = {
            "date": "2024-01-01",
            "event_name": "E",
            "attacker_ips": "bad_ip",
            "annotation_text": "T"
        }
        with pytest.raises(CSVValidationError, match="Invalid attacker IP"):
            self.v.validate_row(row, 1)

    def test_invalid_destination_ip_in_row(self):
        row = {
            "date": "2024-01-01",
            "event_name": "E",
            "attacker_ips": "10.0.0.1",
            "annotation_text": "T",
            "destination_ips": "not_an_ip"
        }
        with pytest.raises(CSVValidationError, match="Invalid destination IP"):
            self.v.validate_row(row, 1)

    def test_tls_fingerprint_in_row(self):
        row = {
            "date": "2024-01-01",
            "event_name": "E",
            "attacker_ips": "10.0.0.1",
            "annotation_text": "T",
            "jarm": "a" * 62
        }
        result = self.v.validate_row(row, 1)
        assert "jarm" in result["tls_fingerprints"]

    def test_no_tls_gives_none(self):
        row = {
            "date": "2024-01-01",
            "event_name": "E",
            "attacker_ips": "10.0.0.1",
            "annotation_text": "T"
        }
        result = self.v.validate_row(row, 1)
        assert result["tls_fingerprints"] is None


# ===========================================================================
# Config — edge cases
# ===========================================================================

class TestConfigAdvanced:
    """Additional Config tests for branch coverage."""

    def test_get_bool_various_truthy(self, monkeypatch):
        monkeypatch.setenv("MISP_URL", "https://x.com")
        monkeypatch.setenv("MISP_API_KEY", "key_1234567890")
        for val in ("true", "1", "yes", "on", "True", "YES"):
            monkeypatch.setenv("MISP_VERIFY_SSL", val)
            config = Config()
            assert config.misp_verify_ssl is True

    def test_get_bool_various_falsy(self, monkeypatch):
        monkeypatch.setenv("MISP_URL", "https://x.com")
        monkeypatch.setenv("MISP_API_KEY", "key_1234567890")
        for val in ("false", "0", "no", "off"):
            monkeypatch.setenv("MISP_VERIFY_SSL", val)
            config = Config()
            assert config.misp_verify_ssl is False

    def test_get_bool_invalid_falls_back(self, monkeypatch):
        monkeypatch.setenv("MISP_URL", "https://x.com")
        monkeypatch.setenv("MISP_API_KEY", "key_1234567890")
        monkeypatch.setenv("MISP_VERIFY_SSL", "maybe")
        config = Config()
        # Default for MISP_VERIFY_SSL is True
        assert config.misp_verify_ssl is True

    def test_get_int_invalid_falls_back(self, monkeypatch):
        monkeypatch.setenv("MISP_URL", "https://x.com")
        monkeypatch.setenv("MISP_API_KEY", "key_1234567890")
        monkeypatch.setenv("MISP_TIMEOUT", "abc")
        config = Config()
        assert config.misp_timeout == 30  # default

    def test_invalid_log_level_falls_back(self, monkeypatch):
        monkeypatch.setenv("MISP_URL", "https://x.com")
        monkeypatch.setenv("MISP_API_KEY", "key_1234567890")
        monkeypatch.setenv("LOG_LEVEL", "VERBOSE")
        config = Config()
        assert config.log_level == "INFO"

    def test_negative_timeout_rejected(self, monkeypatch):
        monkeypatch.setenv("MISP_URL", "https://x.com")
        monkeypatch.setenv("MISP_API_KEY", "key_1234567890")
        monkeypatch.setenv("MISP_TIMEOUT", "-5")
        with pytest.raises(ConfigurationError, match="must be positive"):
            Config()

    def test_negative_max_retries_rejected(self, monkeypatch):
        monkeypatch.setenv("MISP_URL", "https://x.com")
        monkeypatch.setenv("MISP_API_KEY", "key_1234567890")
        monkeypatch.setenv("MISP_MAX_RETRIES", "-1")
        with pytest.raises(ConfigurationError, match="must be non-negative"):
            Config()

    def test_env_file_not_found(self):
        with pytest.raises(ConfigurationError, match=".env file not found"):
            Config(env_file="/nonexistent/.env")

    def test_setup_logging_with_log_file(self, monkeypatch, tmp_path):
        monkeypatch.setenv("MISP_URL", "https://x.com")
        monkeypatch.setenv("MISP_API_KEY", "key_1234567890")
        log_file = tmp_path / "test.log"
        monkeypatch.setenv("LOG_FILE", str(log_file))
        config = Config()
        setup_logging(config)
        # No error means success

    def test_setup_logging_bad_log_file(self, monkeypatch):
        monkeypatch.setenv("MISP_URL", "https://x.com")
        monkeypatch.setenv("MISP_API_KEY", "key_1234567890")
        monkeypatch.setenv("LOG_FILE", "/nonexistent/dir/test.log")
        config = Config()
        setup_logging(config)  # Should warn but not crash


# ===========================================================================
# Update Check Module
# ===========================================================================

def _git_result(returncode=0, stdout=""):
    return MagicMock(returncode=returncode, stdout=stdout, stderr="")


# `git rev-parse --show-toplevel` output for TestUpdateCheck.REPO
_TOPLEVEL = str(Path("/some/repo").resolve()) + "\n"


class TestUpdateCheck:
    """Tests for the check-only update_check module."""

    REPO = Path("/some/repo")

    def _run(self, side_effect):
        with patch('src.update_check.subprocess.run', side_effect=side_effect):
            return check_for_update(self.REPO)

    def test_behind_reports_count(self):
        status = self._run([_git_result(0, _TOPLEVEL), _git_result(0), _git_result(0, "3\n")])
        assert status.state == "behind"
        assert status.behind == 3
        assert "git pull" in status.message

    def test_up_to_date(self):
        status = self._run([_git_result(0, _TOPLEVEL), _git_result(0), _git_result(0, "0\n")])
        assert status.state == "up_to_date"
        assert status.behind == 0

    def test_no_git_skips(self):
        assert self._run(FileNotFoundError).state == "skipped"

    def test_not_a_repo_skips(self):
        assert self._run([_git_result(128)]).state == "skipped"

    def test_fetch_failure_skips(self):
        assert self._run([_git_result(0, _TOPLEVEL), _git_result(1)]).state == "skipped"

    def test_missing_origin_main_skips(self):
        status = self._run([_git_result(0, _TOPLEVEL), _git_result(0), _git_result(128)])
        assert status.state == "skipped"

    def test_timeout_skips(self):
        assert self._run(subprocess.TimeoutExpired("git", 10)).state == "skipped"

    def test_unparseable_count_skips(self):
        status = self._run([_git_result(0, _TOPLEVEL), _git_result(0), _git_result(0, "oops")])
        assert status.state == "skipped"

    def test_runs_in_repo_dir_and_never_pulls(self):
        with patch('src.update_check.subprocess.run',
                   side_effect=[_git_result(0, _TOPLEVEL), _git_result(0), _git_result(0, "1\n")]) as mock_run:
            check_for_update(self.REPO)
        assert mock_run.call_count == 3
        for c in mock_run.call_args_list:
            assert c.kwargs["cwd"] == self.REPO
            assert "pull" not in c.args[0]
            assert c.kwargs["env"]["GIT_TERMINAL_PROMPT"] == "0"


# ===========================================================================
# InteractiveCLI
# ===========================================================================

class TestInteractiveCLI:
    """Tests for InteractiveCLI class."""

    def _make_client(self):
        with patch('src.misp_client.ExpandedPyMISP'):
            return MISPClient(url="https://misp.example.com", api_key="test_key")

    def test_init_invalid_type(self):
        with pytest.raises(TypeError, match="must be a MISPClient"):
            InteractiveCLI("not_a_client")

    def test_validate_ip(self):
        cli = InteractiveCLI(self._make_client())
        assert cli._validate_ip("10.0.0.1") is True
        assert cli._validate_ip("invalid") is False

    def test_validate_port(self):
        cli = InteractiveCLI(self._make_client())
        assert cli._validate_port("443") is True
        assert cli._validate_port("0") is False
        assert cli._validate_port("abc") is False

    def test_validate_date(self):
        cli = InteractiveCLI(self._make_client())
        assert cli._validate_date("2024-01-15") is True
        assert cli._validate_date("2024-01-15 14:30:00") is True
        assert cli._validate_date("15/01/2024") is False

    def test_validate_tls_fingerprint(self):
        cli = InteractiveCLI(self._make_client())
        assert cli._validate_tls_fingerprint("ja3", "a" * 32) is True
        assert cli._validate_tls_fingerprint("ja3", "short") is False
        assert cli._validate_tls_fingerprint("jarm", "a" * 62) is True
        assert cli._validate_tls_fingerprint("ja4", "t13d190900_9dc949149365_97f8aa674fd9") is True


    def test_run_success(self):
        """Interactive run succeeds with mocked prompts."""
        client = self._make_client()
        _echo_add_event(client, event_id=99, uuid="u-99")

        cli = InteractiveCLI(client)

        with patch.object(cli, 'prompt_event_details', return_value={
            "event_name": "Test",
            "event_date": "2024-01-01",
            "attacker_ips": ["10.0.0.1"],
            "destination_ips": None,
            "destination_ports": None,
            "annotation_text": "Ann",
            "tlp": "green",
            "tls_fingerprints": None,
        }):
            with patch('src.cli_interactive.Confirm.ask', return_value=True):
                result = cli.run()
                assert result["event_id"] == 99

    def test_run_cancelled(self):
        """User cancels at confirmation prompt."""
        client = self._make_client()
        cli = InteractiveCLI(client)

        with patch.object(cli, 'prompt_event_details', return_value={
            "event_name": "Test", "event_date": "2024-01-01",
            "attacker_ips": ["10.0.0.1"], "destination_ips": None,
            "destination_ports": None, "annotation_text": "A",
            "tlp": "green", "tls_fingerprints": None,
        }):
            with patch('src.cli_interactive.Confirm.ask', return_value=False):
                result = cli.run()
                assert result is None

    def test_run_validation_error(self):
        """Validation error is caught and returns None."""
        client = self._make_client()
        cli = InteractiveCLI(client)

        with patch.object(cli, 'prompt_event_details', side_effect=MISPValidationError("bad")):
            result = cli.run()
            assert result is None

    def test_run_connection_error(self):
        client = self._make_client()
        cli = InteractiveCLI(client)
        with patch.object(cli, 'prompt_event_details', side_effect=MISPConnectionError("down")):
            result = cli.run()
            assert result is None

    def test_run_keyboard_interrupt(self):
        client = self._make_client()
        cli = InteractiveCLI(client)
        with patch.object(cli, 'prompt_event_details', side_effect=KeyboardInterrupt):
            result = cli.run()
            assert result is None

    def test_run_unexpected_error(self):
        client = self._make_client()
        cli = InteractiveCLI(client)
        with patch.object(cli, 'prompt_event_details', side_effect=RuntimeError("boom")):
            result = cli.run()
            assert result is None

    def test_display_summary_with_fingerprints(self):
        """display_summary doesn't crash with TLS fingerprints present."""
        client = self._make_client()
        cli = InteractiveCLI(client)
        data = {
            "event_name": "Test",
            "event_date": "2024-01-01",
            "attacker_ips": ["10.0.0.1"],
            "destination_ips": ["192.168.1.1"],
            "annotation_text": "Short",
            "tlp": "green",
            "tls_fingerprints": {"ja3": ["a" * 32], "jarm": ["b" * 62]},
        }
        # Should not raise
        cli.display_summary(data)

    # --- event type / technique prompts -----------------------------------

    def _script(self, type_answer, technique_answers=None):
        """Prompt answers for a full session; technique_answers only for Artex."""
        answers = [type_answer, "Name", "2024-01-01", "Ann", "192.0.2.1", "", "", "2"]
        if technique_answers is not None:
            answers.extend(technique_answers)
        answers.append("")  # no fingerprint type
        return answers

    def _run_prompts(self, answers):
        cli = InteractiveCLI(self._make_client())
        with patch('src.cli_interactive.Prompt.ask', side_effect=answers) as ask:
            data = cli.prompt_event_details()
        return data, ask

    def test_prompts_event_type_first(self):
        data, ask = self._run_prompts(self._script("2", [""]))
        assert data["event_type"] == "artex"
        assert "Event type" in ask.call_args_list[0].args[0]

    def test_prompts_event_type_default_ddos(self):
        data, ask = self._run_prompts(self._script("1"))
        assert data["event_type"] == "ddos"
        assert ask.call_args_list[0].kwargs["default"] == "1"

    def test_invalid_event_type_reprompts(self):
        answers = ["9"] + self._script("2", [""])
        data, _ = self._run_prompts(answers)
        assert data["event_type"] == "artex"

    def test_artex_techniques_prompt(self):
        data, _ = self._run_prompts(self._script("2", ["1,3"]))
        assert data["techniques"] == ["scanning", "brute-force"]

    def test_artex_techniques_empty_is_none(self):
        data, _ = self._run_prompts(self._script("2", [""]))
        assert data["techniques"] is None

    def test_artex_techniques_invalid_reprompts(self):
        data, _ = self._run_prompts(self._script("2", ["5", "2"]))
        assert data["techniques"] == ["exploitation"]

    def test_artex_techniques_dedupes_and_tolerates_spaces(self):
        data, _ = self._run_prompts(self._script("2", [" 3 , 1,3,"]))
        assert data["techniques"] == ["brute-force", "scanning"]

    def test_ddos_skips_techniques_prompt(self):
        data, ask = self._run_prompts(self._script("1"))
        assert data["techniques"] is None
        assert not any("echnique" in str(c.args[0]) for c in ask.call_args_list)

    def test_annotation_hint_uses_label(self, capsys):
        self._run_prompts(self._script("2", [""]))
        assert "about the Artex activity" in capsys.readouterr().out

    def test_summary_shows_type_and_techniques(self, capsys):
        cli = InteractiveCLI(self._make_client())
        cli.display_summary({
            "event_name": "T", "event_date": "2024-01-01",
            "attacker_ips": ["192.0.2.1"], "annotation_text": "A", "tlp": "green",
            "event_type": "artex", "techniques": ["scanning", "brute-force"],
        })
        out = capsys.readouterr().out
        assert "Event Type" in out
        assert "Artex" in out
        assert "Active Scanning" in out
        assert "Brute Force" in out

    def test_summary_ddos_has_no_techniques_row(self, capsys):
        cli = InteractiveCLI(self._make_client())
        cli.display_summary({
            "event_name": "T", "event_date": "2024-01-01",
            "attacker_ips": ["192.0.2.1"], "annotation_text": "A", "tlp": "green",
            "event_type": "ddos", "techniques": None,
        })
        out = capsys.readouterr().out
        assert "DDoS" in out
        assert "Techniques" not in out

    def test_run_calls_create_event(self):
        client = self._make_client()
        client.create_event = MagicMock(return_value={
            "event_id": 5, "event_uuid": "u-5", "url": "u", "event_type": "artex"})
        cli = InteractiveCLI(client)
        data = {
            "event_name": "T", "event_date": "2024-01-01",
            "attacker_ips": ["192.0.2.1"], "destination_ips": None,
            "destination_ports": None, "annotation_text": "A", "tlp": "green",
            "tls_fingerprints": None, "event_type": "artex",
            "techniques": ["scanning"],
        }
        with patch.object(cli, 'prompt_event_details', return_value=data):
            with patch('src.cli_interactive.Confirm.ask', return_value=True):
                result = cli.run()
        client.create_event.assert_called_once_with(**data)
        assert result["event_id"] == 5


# ===========================================================================
# BulkUploadCLI
# ===========================================================================

class TestBulkUploadCLI:
    """Tests for BulkUploadCLI class."""

    def _make_client(self):
        with patch('src.misp_client.ExpandedPyMISP'):
            return MISPClient(url="https://misp.example.com", api_key="test_key")

    def test_init_invalid_type(self):
        with pytest.raises(TypeError, match="must be a MISPClient"):
            BulkUploadCLI("not_a_client")

    def test_validate_csv_success(self, tmp_path):
        csv = (
            "date,event_name,attacker_ips,annotation_text\n"
            "2024-01-01,E,10.0.0.1,Ann\n"
        )
        f = tmp_path / "ok.csv"
        f.write_text(csv)
        client = self._make_client()
        bulk = BulkUploadCLI(client)
        result = bulk.validate_csv(str(f))
        assert len(result["valid_events"]) == 1

    def test_validate_csv_file_not_found(self):
        client = self._make_client()
        bulk = BulkUploadCLI(client)
        with pytest.raises(FileNotFoundError):
            bulk.validate_csv("/nonexistent/file.csv")

    def test_upload_events_all_succeed(self):
        client = self._make_client()
        _echo_add_event(client, event_id=10, uuid="u-10")

        bulk = BulkUploadCLI(client)
        events = [
            {"event_name": "E1", "event_date": "2024-01-01",
             "attacker_ips": ["10.0.0.1"], "annotation_text": "A", "tlp": "green"},
            {"event_name": "E2", "event_date": "2024-01-02",
             "attacker_ips": ["10.0.0.2"], "annotation_text": "B", "tlp": "green"},
        ]
        result = bulk.upload_events(events)
        assert len(result["successful"]) == 2
        assert len(result["failed"]) == 0

    def test_upload_events_partial_failure(self):
        client = self._make_client()
        echo = _echo_add_event(client, event_id=10, uuid="u-10").side_effect
        outcomes = iter([None, MISPConnectionError("fail"), None])

        def add_event(event, **kwargs):
            outcome = next(outcomes)
            if outcome is not None:
                raise outcome
            return echo(event, **kwargs)

        client.client.add_event = MagicMock(side_effect=add_event)

        bulk = BulkUploadCLI(client)
        events = [
            {"event_name": f"E{i}", "event_date": "2024-01-01",
             "attacker_ips": ["10.0.0.1"], "annotation_text": "A", "tlp": "green"}
            for i in range(3)
        ]
        result = bulk.upload_events(events, continue_on_error=True)
        assert len(result["successful"]) == 2
        assert len(result["failed"]) == 1

    def test_upload_events_stop_on_error(self):
        client = self._make_client()
        client.client.add_event = MagicMock(side_effect=MISPConnectionError("fail"))

        bulk = BulkUploadCLI(client)
        events = [
            {"event_name": f"E{i}", "event_date": "2024-01-01",
             "attacker_ips": ["10.0.0.1"], "annotation_text": "A", "tlp": "green"}
            for i in range(3)
        ]
        result = bulk.upload_events(events, continue_on_error=False)
        assert len(result["failed"]) == 1  # stops after first

    def test_run_dry_run(self, tmp_path):
        csv = (
            "date,event_name,attacker_ips,annotation_text\n"
            "2024-01-01,E,10.0.0.1,Ann\n"
        )
        f = tmp_path / "dry.csv"
        f.write_text(csv)
        client = self._make_client()
        bulk = BulkUploadCLI(client)
        result = bulk.run(str(f), dry_run=True)
        assert result is not None
        assert len(result["valid_events"]) == 1
        # add_event should NOT have been called
        client.client.add_event.assert_not_called()

    def test_run_no_valid_events(self, tmp_path):
        csv = (
            "date,event_name,attacker_ips,annotation_text\n"
            "bad,Bad,not_ip,\n"
        )
        f = tmp_path / "bad.csv"
        f.write_text(csv)
        client = self._make_client()
        bulk = BulkUploadCLI(client)
        result = bulk.run(str(f), skip_invalid=True)
        assert result is None

    def test_run_keyboard_interrupt(self, tmp_path):
        csv = (
            "date,event_name,attacker_ips,annotation_text\n"
            "2024-01-01,E,10.0.0.1,Ann\n"
        )
        f = tmp_path / "kb.csv"
        f.write_text(csv)
        client = self._make_client()
        bulk = BulkUploadCLI(client)
        with patch.object(bulk, 'validate_csv', side_effect=KeyboardInterrupt):
            result = bulk.run(str(f))
            assert result is None

    def test_bulk_calls_create_event_with_type(self, capsys):
        client = self._make_client()
        client.create_event = MagicMock(return_value={
            "event_id": 7, "event_uuid": "uuid-7777", "url": "u",
            "event_name": "E", "event_type": "artex"})
        bulk = BulkUploadCLI(client)
        events = [{"event_name": "E", "event_date": "2024-01-01",
                   "attacker_ips": ["192.0.2.1"], "annotation_text": "A",
                   "tlp": "green", "event_type": "artex",
                   "techniques": ["scanning"]}]
        results = bulk.upload_events(events)
        kwargs = client.create_event.call_args.kwargs
        assert kwargs["event_type"] == "artex"
        assert kwargs["techniques"] == ["scanning"]
        assert results["successful"][0]["event_type"] == "artex"
        bulk.display_results(results)
        assert "Artex" in capsys.readouterr().out

    def test_display_results_no_crash(self):
        client = self._make_client()
        bulk = BulkUploadCLI(client)
        results = {
            "total": 2,
            "successful": [{"event_name": "E1", "event_id": 1, "event_uuid": "u", "url": "u"}],
            "failed": [{"event_name": "E2", "error": "failed", "event_index": 2}],
            "duration_seconds": 1.5,
        }
        bulk.display_results(results)  # should not raise


# ===========================================================================
# CLI Commands (main.py) via CliRunner
# ===========================================================================

class TestCLICommands:
    """Test main.py CLI commands via click's CliRunner."""

    def test_version_flag(self):
        from main import cli
        runner = CliRunner()
        result = runner.invoke(cli, ['--version'])
        assert result.exit_code == 0
        assert "1.0.0" in result.output

    def test_update_notice_printed_when_behind(self):
        from main import cli
        status = UpdateStatus("behind", 2, "Update available: 2 new commit(s) on main.")
        with patch('main.check_for_update', return_value=status):
            with patch('main.Config') as mock_config:
                cfg = MagicMock()
                cfg.check_updates = True
                cfg.log_level = "INFO"
                cfg.log_file = None
                mock_config.return_value = cfg
                result = CliRunner().invoke(cli, ['template'], obj={})
        assert result.exit_code == 0
        assert "Update available" in result.output

    def test_update_check_skipped_when_disabled(self):
        from main import cli
        with patch('main.check_for_update') as mock_check:
            with patch('main.Config') as mock_config:
                cfg = MagicMock()
                cfg.check_updates = False
                cfg.log_level = "INFO"
                cfg.log_file = None
                mock_config.return_value = cfg
                result = CliRunner().invoke(cli, ['template'], obj={})
        assert result.exit_code == 0
        mock_check.assert_not_called()

    def test_update_check_exception_is_swallowed(self):
        from main import cli
        with patch('main.check_for_update', side_effect=RuntimeError("boom")):
            with patch('main.Config') as mock_config:
                cfg = MagicMock()
                cfg.check_updates = True
                cfg.log_level = "INFO"
                cfg.log_file = None
                mock_config.return_value = cfg
                result = CliRunner().invoke(cli, ['template'], obj={})
        assert result.exit_code == 0

    def test_template_command(self):
        from main import cli
        with patch('main.check_for_update', return_value=UpdateStatus("up_to_date", 0, "")):
            runner = CliRunner()
            result = runner.invoke(cli, ['template'], obj={})
            assert result.exit_code == 0
            assert "Required Fields" in result.output
            assert "ja3" in result.output
            assert "ja4" in result.output
            assert "event_type" in result.output
            assert "techniques" in result.output
            assert "T1595" in result.output

    def test_test_connection_success(self):
        from main import cli
        with patch('main.check_for_update', return_value=UpdateStatus("up_to_date", 0, "")):
            with patch('main.Config') as mock_config:
                cfg = MagicMock()
                cfg.misp_url = "https://misp.example.com"
                cfg.misp_api_key = "key123"
                cfg.misp_verify_ssl = False
                cfg.misp_timeout = 30
                cfg.misp_max_retries = 3
                cfg.log_level = "INFO"
                cfg.log_file = None
                mock_config.return_value = cfg

                with patch('main.MISPClient') as mock_client:
                    runner = CliRunner()
                    result = runner.invoke(cli, ['test-connection'], obj={})
                    assert result.exit_code == 0
                    assert "successful" in result.output

    def test_test_connection_failure(self):
        from main import cli
        with patch('main.check_for_update', return_value=UpdateStatus("up_to_date", 0, "")):
            with patch('main.Config') as mock_config:
                cfg = MagicMock()
                cfg.misp_url = "https://misp.example.com"
                cfg.misp_api_key = "key123"
                cfg.misp_verify_ssl = False
                cfg.misp_timeout = 30
                cfg.misp_max_retries = 3
                cfg.log_level = "INFO"
                cfg.log_file = None
                mock_config.return_value = cfg

                with patch('main.MISPClient', side_effect=MISPConnectionError("refused")):
                    runner = CliRunner()
                    result = runner.invoke(cli, ['test-connection'], obj={})
                    assert result.exit_code == 1
                    assert "failed" in result.output.lower() or "refused" in result.output.lower()

    def test_bulk_dry_run(self, tmp_path):
        from main import cli
        csv = (
            "date,event_name,attacker_ips,annotation_text\n"
            "2024-01-01,Test,10.0.0.1,Test annotation\n"
        )
        f = tmp_path / "events.csv"
        f.write_text(csv)

        with patch('main.check_for_update', return_value=UpdateStatus("up_to_date", 0, "")):
            with patch('main.Config') as mock_config:
                cfg = MagicMock()
                cfg.misp_url = "https://misp.example.com"
                cfg.misp_api_key = "key123"
                cfg.misp_verify_ssl = False
                cfg.misp_timeout = 30
                cfg.misp_max_retries = 3
                cfg.log_level = "INFO"
                cfg.log_file = None
                mock_config.return_value = cfg

                with patch('main.MISPClient'):
                    with patch('main.BulkUploadCLI') as mock_bulk_cls:
                        mock_bulk = MagicMock()
                        mock_bulk.run.return_value = {"valid_events": [{}], "invalid_rows": [], "total_rows": 1}
                        mock_bulk_cls.return_value = mock_bulk

                        runner = CliRunner()
                        result = runner.invoke(cli, ['bulk', str(f), '--dry-run'], obj={})
                        assert result.exit_code == 0
                        mock_bulk.run.assert_called_once()

    def test_export_command(self, tmp_path):
        from main import cli
        output_file = tmp_path / "export.json"

        with patch('main.check_for_update', return_value=UpdateStatus("up_to_date", 0, "")):
            with patch('main.Config') as mock_config:
                cfg = MagicMock()
                cfg.misp_url = "https://misp.example.com"
                cfg.misp_api_key = "key123"
                cfg.misp_verify_ssl = False
                cfg.misp_timeout = 30
                cfg.misp_max_retries = 3
                cfg.log_level = "INFO"
                cfg.log_file = None
                mock_config.return_value = cfg

                with patch('main.MISPClient') as mock_client_cls:
                    mock_client = MagicMock()
                    mock_client.export_all_events.return_value = [
                        {"id": "1", "info": "test", "Attribute": [{"type": "ip-src"}], "Object": []}
                    ]
                    mock_client_cls.return_value = mock_client

                    runner = CliRunner()
                    result = runner.invoke(
                        cli,
                        ['export', '-o', str(output_file), '--pretty'],
                        obj={}
                    )
                    assert result.exit_code == 0
                    assert output_file.exists()
                    data = json.loads(output_file.read_text())
                    assert len(data) == 1

    def test_config_error_on_startup(self):
        from main import cli
        with patch('main.check_for_update', return_value=UpdateStatus("up_to_date", 0, "")):
            with patch('main.Config', side_effect=ConfigurationError("missing MISP_URL")):
                runner = CliRunner()
                result = runner.invoke(cli, ['test-connection'], obj={})
                assert result.exit_code == 1
                assert "Configuration Error" in result.output


# ===========================================================================
# Retry decorator
# ===========================================================================

class TestRetryDecorator:
    """Tests for retry_with_backoff decorator."""

    def test_succeeds_first_try(self):
        @retry_with_backoff(max_attempts=3)
        def ok():
            return "done"
        assert ok() == "done"

    def test_retries_then_succeeds(self):
        import requests
        call_count = {"n": 0}

        @retry_with_backoff(max_attempts=3, backoff_factor=0.01)
        def flaky():
            call_count["n"] += 1
            if call_count["n"] < 3:
                raise requests.RequestException("transient")
            return "ok"

        assert flaky() == "ok"
        assert call_count["n"] == 3

    def test_exhausts_retries(self):
        import requests

        @retry_with_backoff(max_attempts=2, backoff_factor=0.01)
        def always_fail():
            raise requests.RequestException("down")

        with pytest.raises(MISPConnectionError):
            always_fail()


# Run tests with: pytest tests/test_misp_cli.py -v


# ---------------------------------------------------------------------------
# Shipped templates and samples
# ---------------------------------------------------------------------------

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"
SHIPPED_SAMPLES = sorted(TEMPLATES_DIR.glob("sample_*.csv")) + [
    TEMPLATES_DIR / "bulk_test_50_events.csv"
]


def _process_sample(path):
    return CSVProcessor().process_csv(str(path), skip_invalid=True)


class TestShippedTemplatesAndSamples:
    """Templates and samples shipped in templates/ must stay valid."""

    def test_expected_files_exist(self):
        for name in (
            "ddos_event_template.csv",
            "artex_event_template.csv",
            "sample_artex_events.csv",
            "sample_mixed_events.csv",
        ):
            assert (TEMPLATES_DIR / name).exists(), name

    @pytest.mark.parametrize("path", SHIPPED_SAMPLES, ids=lambda p: p.name)
    def test_shipped_samples_validate(self, path):
        result = _process_sample(path)
        assert result["invalid_rows"] == []
        assert len(result["valid_events"]) >= 1

    def test_sample_artex_has_artex_rows(self):
        events = _process_sample(TEMPLATES_DIR / "sample_artex_events.csv")["valid_events"]
        assert len(events) == 5
        assert all(e["event_type"] == "artex" for e in events)
        used = set()
        for e in events:
            used.update(e["techniques"] or [])
        assert used == {"scanning", "exploitation", "brute-force"}
        assert any(not e["techniques"] for e in events)

    def test_sample_mixed_has_both_types(self):
        events = _process_sample(TEMPLATES_DIR / "sample_mixed_events.csv")["valid_events"]
        types = [e["event_type"] for e in events]
        assert types.count("ddos") == 3
        assert types.count("artex") == 3

    @pytest.mark.parametrize(
        "path", sorted(TEMPLATES_DIR.glob("*_template.csv")), ids=lambda p: p.name
    )
    def test_templates_header_complete(self, path):
        import csv as _csv
        lines = path.read_text(encoding="utf-8").splitlines()
        header_line = next(l for l in lines if l.strip() and not l.startswith("#"))
        header = next(_csv.reader([header_line]))
        for field in DDoSEventValidator.REQUIRED_FIELDS + ["event_type", "techniques"]:
            assert field in header

    @pytest.mark.parametrize("path", SHIPPED_SAMPLES, ids=lambda p: p.name)
    def test_samples_use_documentation_ips(self, path):
        import ipaddress
        allowed = [ipaddress.ip_network(n) for n in (
            "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"
        )]
        for e in _process_sample(path)["valid_events"]:
            for ip in list(e["attacker_ips"]) + list(e.get("destination_ips") or []):
                addr = ipaddress.ip_address(ip)
                assert addr.is_private or any(addr in n for n in allowed), ip


def _live_header(path):
    lines = path.read_text(encoding="utf-8").splitlines()
    return next(l for l in lines if l.strip() and not l.startswith("#"))


def _process_text(tmp_path, header, rows):
    f = tmp_path / "examples.csv"
    f.write_text("\n".join([header] + rows) + "\n", encoding="utf-8")
    return CSVProcessor().process_csv(str(f), skip_invalid=True)


class TestExampleRowsAlignWithHeaders:
    @pytest.mark.parametrize(
        "path", sorted(TEMPLATES_DIR.glob("*_template.csv")), ids=lambda p: p.name
    )
    def test_template_commented_examples_are_valid(self, path, tmp_path):
        lines = path.read_text(encoding="utf-8").splitlines()
        start = next(i for i, l in enumerate(lines) if "EXAMPLE ROWS" in l)
        rows = []
        for l in lines[start + 1:]:
            if l.startswith("# ") and l[2:3].isdigit():
                rows.append(l[2:])
            elif rows and not l.startswith("# "):
                break
        assert len(rows) == 2
        result = _process_text(tmp_path, _live_header(path), rows)
        assert result["invalid_rows"] == []
        assert len(result["valid_events"]) == 2

    def test_template_command_printed_examples_are_valid(self, tmp_path):
        from main import cli
        with patch('main.check_for_update', return_value=UpdateStatus("up_to_date", 0, "")):
            output = CliRunner().invoke(cli, ['template'], obj={}).output
        # Rich wraps long lines; re-join each example block into one row
        rows = []
        block = None
        for l in output.splitlines():
            if l.startswith("Example"):
                block = []
                rows.append(block)
            elif block is not None and l.strip():
                block.append(l.strip())
            elif block is not None:
                block = None
        rows = [" ".join(b) for b in rows]
        assert len(rows) == 3
        header = _live_header(TEMPLATES_DIR / "ddos_event_template.csv")
        # Printed examples omit trailing empty columns; pad so only the
        # leading column alignment is under test
        width = len(header.split(","))
        rows = [r + "," * (width - len(next(__import__("csv").reader([r])))) for r in rows]
        result = _process_text(tmp_path, header, rows)
        assert result["invalid_rows"] == []
        types = [e["event_type"] for e in result["valid_events"]]
        assert sorted(types) == ["artex", "ddos", "ddos"]
        artex = next(e for e in result["valid_events"] if e["event_type"] == "artex")
        assert artex["techniques"] == ["scanning", "exploitation"]


# ---------------------------------------------------------------------------
# Final review fixes (C1, I1-I4, M1, M2, M5)
# ---------------------------------------------------------------------------

import src.misp_client as mc_mod

LEGACY_SAMPLES = {"sample_events.csv", "bulk_test_50_events.csv"}
_RFC5737 = ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")


def _write_csv(tmp_path, text, name="f.csv"):
    f = tmp_path / name
    f.write_text(text, encoding="utf-8")
    return str(f)


class TestCsvHeaderAndExtraCells:
    """C1: header variants and stray cells must never silently become DDoS."""

    ROW = "2024-01-01,E,192.0.2.1,Ann"

    def test_header_case_variant_is_normalised(self, tmp_path):
        p = _write_csv(tmp_path, "date,event_name,attacker_ips,annotation_text,Event_Type,Techniques\n"
                       + self.ROW + ",artex,scanning\n")
        ev = CSVProcessor().process_csv(p)["valid_events"][0]
        assert ev["event_type"] == "artex"
        assert ev["techniques"] == ["scanning"]

    def test_header_trailing_space_is_normalised(self, tmp_path):
        p = _write_csv(tmp_path, " Date ,event_name,attacker_ips,annotation_text,event_type \n"
                       + self.ROW + ",artex\n")
        assert CSVProcessor().process_csv(p)["valid_events"][0]["event_type"] == "artex"

    @pytest.mark.parametrize("bad", ["type", "Event Type", "attack_type", "technique", "mitre_techniques"])
    def test_lookalike_header_rejected(self, tmp_path, bad):
        p = _write_csv(tmp_path, f"date,event_name,attacker_ips,annotation_text,{bad}\n"
                       + self.ROW + ",artex\n")
        with pytest.raises(CSVValidationError) as exc:
            CSVProcessor().process_csv(p)
        assert bad in str(exc.value)

    def test_duplicate_event_type_header_rejected(self, tmp_path):
        p = _write_csv(tmp_path, "date,event_name,attacker_ips,annotation_text,event_type,Event_Type\n"
                       + self.ROW + ",ddos,artex\n")
        with pytest.raises(CSVValidationError, match="event_type"):
            CSVProcessor().process_csv(p)

    def test_unknown_unrelated_column_allowed(self, tmp_path):
        p = _write_csv(tmp_path, "date,event_name,attacker_ips,annotation_text,analyst\n"
                       + self.ROW + ",bob\n")
        assert len(CSVProcessor().process_csv(p)["valid_events"]) == 1

    def test_extra_non_empty_cells_row_error(self, tmp_path):
        legacy = (TEMPLATES_DIR / "sample_events.csv").read_text(encoding="utf-8")
        lines = [l for l in legacy.splitlines() if l.strip() and not l.startswith("#")]
        p = _write_csv(tmp_path, lines[0] + "\n" + lines[1] + ",artex,scanning\n")
        with pytest.raises(CSVValidationError) as exc:
            CSVProcessor().process_csv(p)
        assert str(exc.value).startswith("Row 2:")
        assert "artex" in str(exc.value)

    def test_extra_non_empty_cells_skipped_with_skip_invalid(self, tmp_path):
        p = _write_csv(tmp_path, "date,event_name,attacker_ips,annotation_text\n"
                       + self.ROW + ",artex\n" + self.ROW + "\n")
        result = CSVProcessor().process_csv(p, skip_invalid=True)
        assert len(result["valid_events"]) == 1
        assert result["invalid_rows"][0][0] == 2

    def test_trailing_empty_cells_allowed(self, tmp_path):
        p = _write_csv(tmp_path, "date,event_name,attacker_ips,annotation_text\n"
                       + self.ROW + ",, ,\n")
        assert len(CSVProcessor().process_csv(p)["valid_events"]) == 1


class TestCsvShortRows:
    """I1: a row shorter than the header is a normal row error, not a crash."""

    HEADER = "date,event_name,attacker_ips,annotation_text,tlp\n"

    def test_short_row_missing_required_is_row_error(self, tmp_path):
        p = _write_csv(tmp_path, self.HEADER + "2024-01-01,E\n")
        with pytest.raises(CSVValidationError) as exc:
            CSVProcessor().process_csv(p)
        assert "Row 2" in str(exc.value)
        assert "Missing required field 'attacker_ips'" in str(exc.value)

    def test_short_row_skipped_and_rest_processed(self, tmp_path):
        p = _write_csv(tmp_path, self.HEADER + "2024-01-01,E\n"
                       "2024-01-02,F,192.0.2.1,Ann,green\n")
        result = CSVProcessor().process_csv(p, skip_invalid=True)
        assert len(result["valid_events"]) == 1
        assert result["invalid_rows"][0][0] == 2

    def test_short_row_missing_only_optional_is_valid(self, tmp_path):
        p = _write_csv(tmp_path, self.HEADER + "2024-01-01,E,192.0.2.1,Ann\n")
        ev = CSVProcessor().process_csv(p)["valid_events"][0]
        assert ev["tlp"] == "green"


def _resp(event_id=100, tags=(), clusters=()):
    resp = MagicMock()
    resp.id = event_id
    resp.uuid = f"uuid-{event_id}"
    resp.tags = []
    for name in tags:
        tag = Mock()
        tag.name = name
        resp.tags.append(tag)
    resp.galaxies = [Mock(clusters=[Mock(tag_name=c) for c in clusters])] if clusters else []
    return resp


class TestStrictGalaxyTagCheck:
    """I2: galaxy tags only count when MISP resolved them to a galaxy cluster."""

    def _client(self):
        with patch('src.misp_client.ExpandedPyMISP'):
            return MISPClient(url="https://misp.example.com", api_key="test_key")

    def _create(self, client, **kwargs):
        return client.create_event(event_name="E", event_date="2024-06-01",
                                   attacker_ips=["192.0.2.1"], annotation_text="N", **kwargs)

    def test_ddos_missing_t1498_raises(self):
        client = self._client()
        client.client.add_event = MagicMock(return_value=_resp(tags=["tlp:green"], clusters=["x"]))
        client.client.get_event = MagicMock(return_value=_resp(tags=["tlp:green"], clusters=["x"]))
        with pytest.raises(mc_mod.MISPTagCheckError) as exc:
            self._create(client)
        assert exc.value.missing == [T1498_TAG]
        assert client.client.add_event.call_count == 1

    def test_requested_technique_missing_raises(self):
        client = self._client()
        r = _resp(tags=[ARTEX_TAG, T1595_TAG], clusters=[ARTEX_TAG])
        client.client.add_event = MagicMock(return_value=r)
        client.client.get_event = MagicMock(return_value=r)
        with pytest.raises(mc_mod.MISPTagCheckError) as exc:
            self._create(client, event_type="artex", techniques=["scanning"])
        assert exc.value.missing == [T1595_TAG]

    def test_plain_lookalike_tag_without_cluster_raises(self):
        client = self._client()
        r = _resp(tags=[ARTEX_TAG])
        client.client.add_event = MagicMock(return_value=r)
        client.client.get_event = MagicMock(return_value=r)
        with pytest.raises(mc_mod.MISPTagCheckError) as exc:
            self._create(client, event_type="artex")
        err = exc.value
        assert isinstance(err, MISPValidationError)
        assert err.event_id == 100
        assert err.url == "https://misp.example.com/events/view/100"
        assert err.missing == [ARTEX_TAG]
        assert err.url in str(err) and ARTEX_TAG in str(err)

    def test_tag_present_as_cluster_passes_without_refetch(self):
        client = self._client()
        client.client.add_event = MagicMock(
            return_value=_resp(tags=[ARTEX_TAG], clusters=[ARTEX_TAG, T1110_TAG]))
        client.client.get_event = MagicMock()
        result = self._create(client, event_type="artex", techniques=["T1110"])
        assert result["success"] is True
        client.client.get_event.assert_not_called()

    def test_response_without_galaxies_falls_back_to_one_get_event(self):
        client = self._client()
        client.client.add_event = MagicMock(return_value=_resp(tags=[ARTEX_TAG]))
        client.client.get_event = MagicMock(
            return_value=_resp(tags=[ARTEX_TAG], clusters=[ARTEX_TAG]))
        result = self._create(client, event_type="artex")
        assert result["event_id"] == 100
        assert client.client.add_event.call_count == 1
        client.client.get_event.assert_called_once()
        assert client.client.get_event.call_args[0][0] == 100

    def test_refetch_failure_is_tag_check_error_not_retried(self):
        from pymisp.exceptions import PyMISPError
        client = self._client()
        client.client.add_event = MagicMock(return_value=_resp(tags=[ARTEX_TAG]))
        client.client.get_event = MagicMock(side_effect=PyMISPError("down"))
        with patch('src.misp_client.time.sleep'):
            with pytest.raises(mc_mod.MISPTagCheckError) as exc:
                self._create(client, event_type="artex")
        assert client.client.add_event.call_count == 1
        assert client.client.get_event.call_count == 1
        assert exc.value.missing == [ARTEX_TAG]

    def test_mitre_cluster_constant_removed(self):
        assert not hasattr(MISPClient, "MITRE_GALAXY_CLUSTER")


class TestNormalizeTechniquesString:
    """M5: a plain string is one technique, not a sequence of characters."""

    def test_str_is_single_item(self):
        assert normalize_techniques("artex", "scanning") == ["scanning"]
        assert normalize_techniques("artex", " T1190 ") == ["exploitation"]

    def test_blank_str_is_empty(self):
        assert normalize_techniques("artex", "  ") == []


def _tag_err(event_id=5, missing=(ARTEX_TAG,)):
    url = f"https://misp.example.com/events/view/{event_id}"
    return mc_mod.MISPTagCheckError(
        f"Event {event_id} was created as a draft ({url}) but MISP did not apply tag(s): {list(missing)}. hint",
        event_id=event_id, url=url, missing=list(missing))


class TestTagsIncompleteBucket:
    """I3 / M6: events created with incomplete tags are their own outcome."""

    def _client(self):
        with patch('src.misp_client.ExpandedPyMISP'):
            return MISPClient(url="https://misp.example.com", api_key="test_key")

    def _events(self, n=2):
        return [{"event_name": f"E{i}", "event_date": "2024-01-01",
                 "attacker_ips": ["192.0.2.1"], "annotation_text": "A", "tlp": "green"}
                for i in range(n)]

    def test_upload_events_buckets_tag_check_errors(self):
        client = self._client()
        long_missing = [ARTEX_TAG, T1190_TAG, T1110_TAG]
        client.create_event = MagicMock(side_effect=[
            _tag_err(5, long_missing),
            {"event_id": 6, "event_uuid": "uuid-6", "url": "u6", "event_type": "ddos"},
        ])
        results = BulkUploadCLI(client).upload_events(self._events())
        assert len(results["successful"]) == 1
        assert results["failed"] == []
        assert len(results["tags_incomplete"]) == 1
        entry = results["tags_incomplete"][0]
        assert entry["event_id"] == 5
        assert entry["url"] == "https://misp.example.com/events/view/5"
        assert entry["missing"] == long_missing

    def test_display_shows_untruncated_url_and_tags(self, capsys):
        client = self._client()
        bulk = BulkUploadCLI(client)
        bulk.console = __import__("rich.console", fromlist=["Console"]).Console(width=400)
        long_url = "https://misp.example.com/" + "x" * 120 + "/events/view/5"
        results = {
            "total": 1, "successful": [], "failed": [],
            "tags_incomplete": [{"event_name": "E0", "event_id": 5, "url": long_url,
                                 "missing": [ARTEX_TAG, T1190_TAG, T1110_TAG],
                                 "error": "x"}],
            "duration_seconds": 1.0,
        }
        bulk.display_results(results)
        out = capsys.readouterr().out
        assert long_url in out
        for tag in (ARTEX_TAG, T1190_TAG, T1110_TAG):
            assert tag in out
        assert "do NOT re-upload" in out

    def test_run_counts_bucket_separately(self, tmp_path, capsys):
        client = self._client()
        client.create_event = MagicMock(side_effect=[
            _tag_err(5),
            {"event_id": 6, "event_uuid": "uuid-6", "url": "u6", "event_type": "ddos"},
        ])
        p = _write_csv(tmp_path, "date,event_name,attacker_ips,annotation_text\n"
                       "2024-01-01,E0,192.0.2.1,A\n2024-01-01,E1,192.0.2.2,A\n")
        bulk = BulkUploadCLI(client)
        results = bulk.run(p)
        assert results["failed"] == []
        assert len(results["tags_incomplete"]) == 1
        out = capsys.readouterr().out
        assert "All 1 events uploaded successfully" not in out
        assert "tags incomplete" in out.lower()

    def test_main_bulk_exits_nonzero_on_tags_incomplete(self, tmp_path):
        from main import cli
        f = tmp_path / "events.csv"
        f.write_text("date,event_name,attacker_ips,annotation_text\n2024-01-01,T,192.0.2.1,A\n")
        with patch('main.check_for_update', return_value=UpdateStatus("up_to_date", 0, "")), \
                patch('main.Config') as mock_config, patch('main.MISPClient'), \
                patch('main.BulkUploadCLI') as mock_bulk_cls:
            cfg = MagicMock(misp_url="https://misp.example.com", misp_api_key="key123",
                            misp_verify_ssl=False, misp_timeout=30, misp_max_retries=3,
                            log_level="INFO", log_file=None)
            mock_config.return_value = cfg
            mock_bulk_cls.return_value.run.return_value = {
                "total": 1, "successful": [], "failed": [],
                "tags_incomplete": [{"event_id": 5}], "duration_seconds": 0.1}
            result = CliRunner().invoke(cli, ['bulk', str(f)], obj={})
        assert result.exit_code == 1

    def test_interactive_tag_check_heading(self, capsys):
        client = self._client()
        client.create_event = MagicMock(side_effect=_tag_err(5))
        cli = InteractiveCLI(client)
        cli.console = __import__("rich.console", fromlist=["Console"]).Console(width=400)
        with patch.object(cli, 'prompt_event_details', return_value=self._events(1)[0]), \
                patch('src.cli_interactive.Confirm.ask', return_value=True):
            assert cli.run() is None
        out = capsys.readouterr().out
        assert "Event created but tags incomplete" in out
        assert "Validation Error" not in out
        assert "https://misp.example.com/events/view/5" in out


class TestUpdateCheckHardening:
    """I4 / M1: no interactive prompts, no pipe waits, no parent-repo checks."""

    REPO = Path("/some/repo")

    def _run(self, results):
        with patch('src.update_check.subprocess.run', side_effect=results) as m:
            status = check_for_update(self.REPO)
        return status, m

    def test_toplevel_used_and_parent_repo_skips(self):
        status, m = self._run([_git_result(0, "/some\n")])
        assert status.state == "skipped"
        assert m.call_args_list[0].args[0] == ["git", "rev-parse", "--show-toplevel"]
        assert m.call_count == 1

    def test_toplevel_matching_repo_proceeds(self):
        status, _ = self._run([_git_result(0, str(self.REPO.resolve()) + "\n"),
                               _git_result(0), _git_result(0, "2\n")])
        assert status.state == "behind"

    def test_toplevel_case_insensitive_on_windows(self):
        import os
        if os.name != "nt":
            pytest.skip("Windows-only path comparison")
        status, _ = self._run([_git_result(0, str(self.REPO.resolve()).upper() + "\n"),
                               _git_result(0), _git_result(0, "0\n")])
        assert status.state == "up_to_date"

    def test_no_stdin_and_fetch_output_discarded(self):
        _, m = self._run([_git_result(0, str(self.REPO.resolve()) + "\n"),
                          _git_result(0), _git_result(0, "0\n")])
        for c in m.call_args_list:
            assert c.kwargs["stdin"] is subprocess.DEVNULL
            env = c.kwargs["env"]
            assert env["GIT_TERMINAL_PROMPT"] == "0"
            assert env["GIT_SSH_COMMAND"] == "ssh -o BatchMode=yes -o ConnectTimeout=5"
            assert env["GCM_INTERACTIVE"] == "never"
            assert env["GIT_HTTP_LOW_SPEED_LIMIT"] == "1000"
            assert env["GIT_HTTP_LOW_SPEED_TIME"] == "5"
            assert "timeout" in c.kwargs
        fetch = m.call_args_list[1]
        assert fetch.args[0][:2] == ["git", "fetch"]
        assert fetch.kwargs["stdout"] is subprocess.DEVNULL
        assert fetch.kwargs["stderr"] is subprocess.DEVNULL
        assert not fetch.kwargs.get("capture_output")


def _template_example_rows(path):
    lines = path.read_text(encoding="utf-8").splitlines()
    start = next(i for i, l in enumerate(lines) if "EXAMPLE ROWS" in l)
    return [l[2:] for l in lines[start + 1:] if l.startswith("# ") and l[2:3].isdigit()]


def _assert_rfc5737(ips):
    import ipaddress
    allowed = [ipaddress.ip_network(n) for n in _RFC5737]
    for ip in ips:
        assert any(ipaddress.ip_address(ip) in n for n in allowed), ip


class TestDocumentationIPsStrict:
    """M2: new samples, template example rows and printed examples use RFC 5737 only."""

    NEW_FILES = sorted(p for p in TEMPLATES_DIR.glob("*.csv") if p.name not in LEGACY_SAMPLES)

    @pytest.mark.parametrize("path", [p for p in sorted(TEMPLATES_DIR.glob("sample_*.csv"))
                                      if p.name not in LEGACY_SAMPLES], ids=lambda p: p.name)
    def test_new_samples_rfc5737_only(self, path):
        for e in _process_sample(path)["valid_events"]:
            _assert_rfc5737(list(e["attacker_ips"]) + list(e.get("destination_ips") or []))

    @pytest.mark.parametrize("path", sorted(TEMPLATES_DIR.glob("*_template.csv")), ids=lambda p: p.name)
    def test_template_example_rows_rfc5737_only(self, path, tmp_path):
        result = _process_text(tmp_path, _live_header(path), _template_example_rows(path))
        assert len(result["valid_events"]) == 2
        for e in result["valid_events"]:
            _assert_rfc5737(list(e["attacker_ips"]) + list(e.get("destination_ips") or []))

    def test_template_command_examples_rfc5737_only(self):
        import re
        from main import cli
        with patch('main.check_for_update', return_value=UpdateStatus("up_to_date", 0, "")):
            output = CliRunner().invoke(cli, ['template'], obj={}).output
        ips = re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", output)
        assert ips
        _assert_rfc5737(ips)

    def test_no_private_ips_in_new_files(self):
        import re
        for path in self.NEW_FILES:
            ips = re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", path.read_text(encoding="utf-8"))
            _assert_rfc5737(ips)


class TestCsvEmptyHeaderNames:
    """C1 residual: values under empty-named header columns are never dropped."""

    REQ = "date,event_name,attacker_ips,annotation_text"
    ROW = "2024-01-01,E,192.0.2.1,Ann"

    @pytest.mark.parametrize("pad,cells", [
        (",", ",artex"),                  # one trailing empty header name
        (",,", ",artex,scanning"),        # two trailing empty header names
        (",,", ",artex,"),                # value only under the first of two empty names
        (",,", ",,scanning"),             # value only under the last of two empty names
    ], ids=["one-empty", "two-empty", "first-of-two", "last-of-two"])
    def test_value_under_empty_header_is_row_error(self, tmp_path, pad, cells):
        p = _write_csv(tmp_path, self.REQ + pad + "\n" + self.ROW + cells + "\n")
        with pytest.raises(CSVValidationError) as exc:
            CSVProcessor().process_csv(p)
        msg = str(exc.value)
        assert msg.startswith("Row 2:")
        for value in [c for c in cells.split(",") if c]:
            assert value in msg

    def test_empty_header_name_in_middle(self, tmp_path):
        p = _write_csv(tmp_path, "date,,event_name,attacker_ips,annotation_text\n"
                       "2024-01-01,artex,E,192.0.2.1,Ann\n")
        with pytest.raises(CSVValidationError, match="Row 2:.*artex"):
            CSVProcessor().process_csv(p)

    @pytest.mark.parametrize("pad", [",", ",,"], ids=["one-empty", "two-empty"])
    def test_empty_values_under_empty_header_are_valid_ddos(self, tmp_path, pad):
        p = _write_csv(tmp_path, self.REQ + pad + "\n" + self.ROW + pad + "\n" + self.ROW + "\n")
        result = CSVProcessor().process_csv(p)
        assert result["invalid_rows"] == []
        assert [(e["event_type"], e["techniques"]) for e in result["valid_events"]] == [("ddos", None)] * 2

    def test_skip_invalid_continues(self, tmp_path):
        p = _write_csv(tmp_path, self.REQ + ",,\n" + self.ROW + ",artex,scanning\n" + self.ROW + ",,\n")
        result = CSVProcessor().process_csv(p, skip_invalid=True)
        assert len(result["valid_events"]) == 1
        assert result["invalid_rows"][0][0] == 2

    def test_validator_direct_empty_key(self):
        row = {"date": "2024-01-01", "event_name": "E", "attacker_ips": "192.0.2.1",
               "annotation_text": "A", "": "artex"}
        with pytest.raises(CSVValidationError, match="Row 3:.*artex"):
            DDoSEventValidator().validate_row(row, 3)
