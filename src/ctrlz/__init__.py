"""CtrlZ (ctrlz-mcp): Transactional Dry-Run, Read-Scoping, Audit Export & Rollback Engine for AI Agents."""

from .connectors.base import ExternalConnector
from .connectors.hubspot_connector import HubSpotConnector
from .connectors.postgres import PostgresConnector
from .connectors.salesforce_connector import SalesforceConnector
from .connectors.sqlite import SQLiteConnector
from .connectors.stripe_connector import StripeConnector
from .core.compliance import build_audit_bundle, export_audit_report
from .core.journal import AuditJournal
from .core.policy import AgentScopePolicy, PolicyConfig
from .core.types import AccessEventRecord, ConflictPolicy, ConnectorInventoryEntry
from .engine.orchestrator import CtrlZEngine
from .engine.saas_orchestrator import SaasCtrlZEngine
from .sql.analyzer import SQLAnalyzer

__version__ = "0.2.0"

__all__ = [
    "__version__",
    "CtrlZEngine",
    "SaasCtrlZEngine",
    "SQLiteConnector",
    "PostgresConnector",
    "ExternalConnector",
    "StripeConnector",
    "HubSpotConnector",
    "SalesforceConnector",
    "AuditJournal",
    "PolicyConfig",
    "AgentScopePolicy",
    "ConflictPolicy",
    "AccessEventRecord",
    "ConnectorInventoryEntry",
    "build_audit_bundle",
    "export_audit_report",
    "SQLAnalyzer",
]
