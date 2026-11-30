import enum


class TargetType(str, enum.Enum):
    web = "web"
    api = "api"
    repo = "repo"
    linux = "linux"
    aws = "aws"
    cloudflare = "cloudflare"
    docker = "docker"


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
