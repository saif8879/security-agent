import enum


class TargetType(str, enum.Enum):
    domain = "domain"
    api = "api"
    ip_range = "ip_range"
    repository = "repository"
    server = "server"


class Environment(str, enum.Enum):
    development = "development"
    staging = "staging"
    production = "production"


class ScopeType(str, enum.Enum):
    domain = "domain"
    hostname = "hostname"
    ip = "ip"
    cidr = "cidr"
    repository = "repository"


class ScopePermission(str, enum.Enum):
    passive = "passive"
    active = "active"


class ScanMode(str, enum.Enum):
    passive = "passive"
    active = "active"


class DecisionVerdict(str, enum.Enum):
    allowed = "allowed"
    denied = "denied"


class ScanStatus(str, enum.Enum):
    pending = "pending"
    queued = "queued"
    running = "running"
    completed = "completed"
    failed = "failed"
    cancelled = "cancelled"


class FindingSeverity(str, enum.Enum):
    info = "info"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class ApprovalStatus(str, enum.Enum):
    pending = "pending"
    approved = "approved"
    rejected = "rejected"


class AuditDecision(str, enum.Enum):
    allow = "allow"
    deny = "deny"
    info = "info"
