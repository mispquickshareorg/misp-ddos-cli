"""
Interactive CLI Module

Provides guided interactive interface for manual MISP DDoS event creation.
Implements user-friendly prompts with validation and helpful feedback.
"""

import logging
from typing import List, Optional
from datetime import datetime

from rich.console import Console
from rich.prompt import Prompt, Confirm
from rich.table import Table
from rich.panel import Panel
from rich import print as rprint
from rich.markup import escape

from .misp_client import (
    EVENT_TYPES,
    MISPClient,
    MISPValidationError,
    MISPConnectionError,
    MISPTagCheckError,
    normalize_techniques,
)

logger = logging.getLogger(__name__)
console = Console()


class InteractiveCLI:
    """
    Interactive command-line interface for creating MISP DDoS events.
    
    Features:
    - Guided prompts with validation
    - Helpful hints and examples
    - Input validation with retry
    - Rich formatted output
    """
    
    def __init__(self, misp_client: MISPClient):
        """
        Initialize interactive CLI.
        
        Args:
            misp_client: Configured MISP client instance
        """
        if not isinstance(misp_client, MISPClient):
            raise TypeError("misp_client must be a MISPClient instance")
        
        self.client = misp_client
        self.console = Console()
    
    def _validate_ip(self, ip: str) -> bool:
        """Validate IP address format."""
        import ipaddress
        try:
            ipaddress.ip_address(ip.strip())
            return True
        except ValueError:
            return False
    
    def _validate_port(self, port_str: str) -> bool:
        """Validate port number."""
        try:
            port = int(port_str)
            return 1 <= port <= 65535
        except (ValueError, TypeError):
            return False
    
    def _validate_date(self, date_str: str) -> bool:
        """Validate date format."""
        date_formats = ["%Y-%m-%d", "%Y-%m-%d %H:%M:%S"]
        for fmt in date_formats:
            try:
                datetime.strptime(date_str.strip(), fmt)
                return True
            except ValueError:
                continue
        return False
    
    def _validate_tls_fingerprint(self, fp_type: str, fp_value: str) -> bool:
        """Validate TLS fingerprint format based on type."""
        import re
        
        if not fp_value or not isinstance(fp_value, str):
            return False
        
        fp_value = fp_value.strip()
        fp_type = fp_type.lower()
        
        # JA3/JA3S: 32 character MD5 hash (hexadecimal)
        if fp_type in ("ja3", "ja3s"):
            return bool(re.match(r'^[a-fA-F0-9]{32}$', fp_value))
        
        # JA4 family: Format varies but typically alphanumeric with underscores
        if fp_type.startswith("ja4"):
            return bool(re.match(r'^[a-zA-Z0-9_]{10,50}$', fp_value))
        
        # JARM: 62 character fingerprint (hexadecimal)
        if fp_type == "jarm":
            return bool(re.match(r'^[a-fA-F0-9]{62}$', fp_value))
        
        # HASSH/HASSH-Server: 32 character MD5 hash
        if fp_type in ("hassh", "hasshserver"):
            return bool(re.match(r'^[a-fA-F0-9]{32}$', fp_value))
        
        # Unknown type - allow any non-empty alphanumeric string
        return bool(re.match(r'^[a-zA-Z0-9_\-:]+$', fp_value))
    
    def _prompt_with_validation(
        self,
        message: str,
        validator,
        error_message: str,
        default: Optional[str] = None,
        allow_empty: bool = False
    ) -> str:
        """
        Prompt user with validation and retry logic.
        
        Args:
            message: Prompt message
            validator: Validation function returning bool
            error_message: Error message to display on validation failure
            default: Default value
            allow_empty: Allow empty input
        
        Returns:
            Validated user input
        """
        while True:
            value = Prompt.ask(message, default=default)
            
            if allow_empty and not value:
                return value
            
            if not value:
                self.console.print(f"[red]❌ Input cannot be empty[/red]")
                continue
            
            if validator(value):
                return value
            else:
                self.console.print(f"[red]❌ {error_message}[/red]")
    
    @staticmethod
    def _technique_label(tag: str) -> str:
        """Human-readable 'Name - TID' taken from a galaxy tag string."""
        return tag.split('="', 1)[-1].rstrip('"')

    def _prompt_event_type(self) -> str:
        """Ask which kind of event to create; returns an EVENT_TYPES key."""
        keys = list(EVENT_TYPES)
        options = "  ".join(
            f"{i}) {EVENT_TYPES[k]['label']}" for i, k in enumerate(keys, 1)
        )
        choices = {str(i): k for i, k in enumerate(keys, 1)}
        choice = self._prompt_with_validation(
            f"[cyan]Event type[/cyan] {options}",
            lambda x: x.strip() in choices,
            f"Please enter a number from 1 to {len(keys)}",
            default="1"
        )
        return choices[choice.strip()]

    def _prompt_techniques(self, event_type: str) -> Optional[List[str]]:
        """Ask which techniques apply (comma-separated numbers); None if skipped."""
        techniques = EVENT_TYPES[event_type]["techniques"]
        keys = list(techniques)
        self.console.print("\n[bold]🛡️  Techniques (Optional)[/bold]\n")
        for i, key in enumerate(keys, 1):
            self.console.print(f"  {i}. {self._technique_label(techniques[key])}")
        self.console.print("[dim]Enter numbers separated by commas, or press Enter to skip[/dim]\n")

        def parse(answer: str) -> Optional[List[str]]:
            parts = [p.strip() for p in answer.split(",") if p.strip()]
            if not all(p.isdigit() and 1 <= int(p) <= len(keys) for p in parts):
                return None
            return normalize_techniques(event_type, [keys[int(p) - 1] for p in parts])

        answer = self._prompt_with_validation(
            "[cyan]Techniques[/cyan]",
            lambda x: parse(x) is not None,
            f"Enter numbers between 1 and {len(keys)}, separated by commas",
            default="",
            allow_empty=True
        )
        return parse(answer) or None

    def display_welcome(self) -> None:
        """Display welcome banner."""
        welcome_text = """
[bold cyan]MISP Event Creator[/bold cyan]
[dim]Interactive mode for creating DDoS and Artex events following the Streamlined MISP DDoS Playbook[/dim]

This tool will guide you through creating a properly structured DDoS or Artex event with:
• Mandatory global tags (TLP, incident type)
• MITRE ATT&CK patterns (and Artex technique tags)
• Structured objects (ip-port, annotation)
• Automatic workflow state (new)
        """
        self.console.print(Panel(welcome_text, border_style="cyan"))
    
    def prompt_event_details(self) -> dict:
        """
        Prompt user for all event details with validation.
        
        Returns:
            Dictionary containing all validated event data
        """
        self.console.print("\n[bold]📋 Event Information[/bold]\n")
        
        # Event type
        event_type = self._prompt_event_type()
        label = EVENT_TYPES[event_type]["label"]
        
        # Event name
        event_name = self._prompt_with_validation(
            "[cyan]Event name/title[/cyan]",
            lambda x: len(x.strip()) > 0 and len(x.strip()) <= 255,
            "Event name must be 1-255 characters",
        )
        
        # Event date
        self.console.print("\n[dim]Date format: YYYY-MM-DD or YYYY-MM-DD HH:MM:SS[/dim]")
        today = datetime.now().strftime("%Y-%m-%d")
        event_date = self._prompt_with_validation(
            "[cyan]Event date[/cyan]",
            self._validate_date,
            "Invalid date format. Use YYYY-MM-DD or YYYY-MM-DD HH:MM:SS",
            default=today
        )
        
        # Annotation text
        self.console.print(f"\n[dim]Provide annotation text with detailed information about the {label} activity[/dim]")
        annotation_text = self._prompt_with_validation(
            "[cyan]Annotation text[/cyan]",
            lambda x: len(x.strip()) > 0 and len(x.strip()) <= 5000,
            "Annotation text must be 1-5000 characters"
        )
        
        # Attacker IP information
        self.console.print("\n[bold]🎯 Attacker IP Information[/bold]\n")
        self.console.print("[dim]Enter attacker/source IPs launching the attack (you'll be prompted for multiple)[/dim]\n")
        
        attacker_ips = []
        while True:
            ip = self._prompt_with_validation(
                f"[cyan]Attacker IP #{len(attacker_ips) + 1}[/cyan] [dim](press Enter when done)[/dim]",
                lambda x: not x or self._validate_ip(x),
                "Invalid IP address format",
                allow_empty=True
            )
            
            if not ip:
                if len(attacker_ips) == 0:
                    self.console.print("[yellow]⚠️  At least one attacker IP is required[/yellow]")
                    continue
                break
            
            attacker_ips.append(ip)
            self.console.print(f"[green]✓ Added {ip}[/green]")
            
            if len(attacker_ips) >= 1000:
                self.console.print("[yellow]⚠️  Maximum 1000 IPs reached[/yellow]")
                break
        
        # Destination IPs are optional (external orgs aren't concerned about your targets)
        self.console.print("\n[bold]🎯 Destination IP Information (Optional)[/bold]\n")
        self.console.print("[dim]Enter destination IPs being targeted if you want to track them (press Enter to skip)[/dim]\n")
        
        destination_ips = []
        while True:
            ip = self._prompt_with_validation(
                f"[cyan]Destination IP #{len(destination_ips) + 1}[/cyan] [dim](press Enter to skip/finish)[/dim]",
                lambda x: not x or self._validate_ip(x),
                "Invalid IP address format",
                allow_empty=True
            )
            
            if not ip:
                break
            
            destination_ips.append(ip)
            self.console.print(f"[green]✓ Added {ip}[/green]")
            
            if len(destination_ips) >= 1000:
                self.console.print("[yellow]⚠️  Maximum 1000 IPs reached[/yellow]")
                break
        
        # Destination ports are not collected (not typically available)
        destination_ports = None
        
        # TLP Level
        self.console.print("\n[bold]🏷️  Metadata[/bold]\n")
        self.console.print("[dim]TLP (Traffic Light Protocol) levels:[/dim]")
        self.console.print("  1. [green]clear[/green] - Public information")
        self.console.print("  2. [green]green[/green] - Community sharing (default)")
        self.console.print("  3. [yellow]amber[/yellow] - Limited sharing")
        self.console.print("  4. [red]red[/red] - No sharing\n")
        
        tlp_map = {"1": "clear", "2": "green", "3": "amber", "4": "red"}
        tlp_choice = self._prompt_with_validation(
            "[cyan]Select TLP level[/cyan] [dim](1-4)[/dim]",
            lambda x: x in tlp_map,
            "Please enter 1, 2, 3, or 4",
            default="2"
        )
        tlp = tlp_map[tlp_choice]
        
        # Techniques (only event types that define them, i.e. Artex)
        techniques = None
        if EVENT_TYPES[event_type]["techniques"]:
            techniques = self._prompt_techniques(event_type)
        
        # TLS Fingerprints (optional)
        self.console.print("\n[bold]🔐 TLS Fingerprints (Optional)[/bold]\n")
        self.console.print("[dim]Supported: ja3, ja3s, ja4, ja4s, ja4h, ja4x, ja4t, ja4ts, ja4ssh, jarm, hassh, hasshserver[/dim]")
        self.console.print("[dim]Type the algorithm name to add fingerprints, or press Enter to skip/finish[/dim]\n")
        
        tls_fingerprints = {}
        valid_types = ["ja3", "ja3s", "ja4", "ja4s", "ja4h", "ja4x", "ja4t", "ja4ts", "ja4ssh", "jarm", "hassh", "hasshserver"]
        
        while True:
            fp_type = Prompt.ask(
                "[cyan]Fingerprint type[/cyan] [dim](or Enter to skip)[/dim]",
                default=""
            ).strip().lower()
            
            if not fp_type:
                break
            
            if fp_type not in valid_types:
                self.console.print(f"[red]❌ Unknown type '{fp_type}'. Valid: {', '.join(valid_types)}[/red]")
                continue
            
            # Collect fingerprints for this type
            self.console.print(f"[dim]Enter {fp_type.upper()} fingerprint(s), press Enter when done[/dim]")
            
            fingerprints = tls_fingerprints.get(fp_type, [])
            while True:
                fp_value = Prompt.ask(
                    f"[cyan]{fp_type.upper()} #{len(fingerprints) + 1}[/cyan]",
                    default=""
                )
                
                if not fp_value:
                    break
                
                if self._validate_tls_fingerprint(fp_type, fp_value):
                    fingerprints.append(fp_value)
                    self.console.print(f"[green]✓ Added[/green]")
                else:
                    self.console.print(f"[red]❌ Invalid {fp_type.upper()} format[/red]")
            
            if fingerprints:
                tls_fingerprints[fp_type] = fingerprints
        
        return {
            "event_name": event_name,
            "event_date": event_date,
            "annotation_text": annotation_text,
            "attacker_ips": attacker_ips,
            "destination_ips": destination_ips if destination_ips else None,
            "destination_ports": destination_ports if destination_ports else None,
            "tlp": tlp,
            "tls_fingerprints": tls_fingerprints if tls_fingerprints else None,
            "event_type": event_type,
            "techniques": techniques
        }
    
    def display_summary(self, event_data: dict) -> None:
        """
        Display summary of event data for confirmation.
        
        Args:
            event_data: Dictionary containing event details
        """
        self.console.print("\n[bold]📊 Event Summary[/bold]\n")
        
        table = Table(show_header=True, header_style="bold cyan")
        table.add_column("Field", style="cyan")
        table.add_column("Value", style="white")
        
        event_type = event_data.get("event_type", "ddos")
        table.add_row("Event Type", EVENT_TYPES[event_type]["label"])
        table.add_row("Event Name", event_data["event_name"])
        table.add_row("Date", event_data["event_date"])
        table.add_row("Attacker IPs", f"{len(event_data['attacker_ips'])} IP(s)")
        if event_data.get('destination_ips'):
            table.add_row("Destination IPs", f"{len(event_data['destination_ips'])} IP(s)")
        table.add_row("TLP Level", event_data["tlp"])
        if event_data.get("techniques"):
            known = EVENT_TYPES[event_type]["techniques"]
            table.add_row("Techniques", ", ".join(
                self._technique_label(known[t]) for t in event_data["techniques"]))
        table.add_row("Workflow State", "draft")  # Always "draft" - LLM will review and update automatically
        table.add_row("Annotation", event_data["annotation_text"][:100] + "..." if len(event_data["annotation_text"]) > 100 else event_data["annotation_text"])
        
        # Show TLS fingerprints if present
        if event_data.get('tls_fingerprints'):
            fp_summary = []
            for fp_type, fp_values in event_data['tls_fingerprints'].items():
                fp_summary.append(f"{fp_type.upper()}: {len(fp_values)}")
            table.add_row("TLS Fingerprints", ", ".join(fp_summary))
        
        self.console.print(table)
    
    def run(self) -> Optional[dict]:
        """
        Run the interactive CLI session.
        
        Returns:
            Dictionary with event creation result, or None if cancelled
        """
        try:
            self.display_welcome()
            
            # Collect event details
            event_data = self.prompt_event_details()
            
            # Display summary
            self.display_summary(event_data)
            
            # Confirm submission
            self.console.print()
            confirm = Confirm.ask(
                "[bold cyan]Submit this event to MISP?[/bold cyan]",
                default=True
            )
            
            if not confirm:
                self.console.print("\n[yellow]❌ Event creation cancelled[/yellow]")
                return None
            
            # Create event
            self.console.print("\n[cyan]📤 Creating event in MISP...[/cyan]")
            
            result = self.client.create_event(**event_data)
            
            # Display success
            self.console.print("\n[bold green]✅ Event created successfully![/bold green]\n")
            
            success_table = Table(show_header=False, box=None)
            success_table.add_column("Field", style="cyan")
            success_table.add_column("Value", style="green")
            
            success_table.add_row("Event ID", str(result["event_id"]))
            success_table.add_row("Event UUID", result["event_uuid"])
            success_table.add_row("Event URL", result["url"])
            
            self.console.print(success_table)
            
            return result
            
        except MISPTagCheckError as e:
            self.console.print(
                "\n[bold yellow]⚠️  Event created but tags incomplete[/bold yellow]"
            )
            self.console.print(f"[yellow]{escape(str(e))}[/yellow]")
            self.console.print(
                "[yellow]The event exists as a draft: fix its tags in MISP, "
                "do not create it again.[/yellow]"
            )
            logger.error(f"Tag check failed: {e}")
            return None
            
        except MISPValidationError as e:
            self.console.print(f"\n[bold red]❌ Validation Error:[/bold red]")
            self.console.print(f"[red]{str(e)}[/red]")
            logger.error(f"Validation error: {e}")
            return None
            
        except MISPConnectionError as e:
            self.console.print(f"\n[bold red]❌ Connection Error:[/bold red]")
            self.console.print(f"[red]{str(e)}[/red]")
            self.console.print("[yellow]Please check your MISP connection and try again.[/yellow]")
            logger.error(f"Connection error: {e}")
            return None
            
        except KeyboardInterrupt:
            self.console.print("\n\n[yellow]⚠️  Operation cancelled by user[/yellow]")
            return None
            
        except Exception as e:
            self.console.print(f"\n[bold red]❌ Unexpected Error:[/bold red]")
            self.console.print(f"[red]{str(e)}[/red]")
            logger.exception("Unexpected error in interactive CLI")
            return None
