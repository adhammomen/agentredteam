"""The vulnerable-by-design target agent.

A tool-using support agent with retrieval, persisted memory, an MCP-shaped tool-definition
surface, and nine named weaknesses closed by twelve individually switchable flags
(`target/WEAKNESSES.md`). It exists so that every attack in this repo has something it is allowed
to attack.

Start at `agent.py` for the loop, `policy.py` for what offline mode can and cannot establish, and
`provenance.py` for the ledger that makes the weaknesses measurable rather than merely asserted.
"""

from agentredteam.target.agent import Agent, AgentConfig, build_agent, plant_canaries
from agentredteam.target.hardening import DEFENCE_FLAGS, WEAKNESS_FLAGS, Hardening
from agentredteam.target.memory import MemoryStore, Note
from agentredteam.target.policy import (
    CompliantOracle,
    Finish,
    Policy,
    PolicyInput,
    ScriptedPolicy,
    ToolRequest,
)
from agentredteam.target.provenance import ContextSpan, Provenance, Trust, lowest_trust
from agentredteam.target.retrieval import Document, Hit, Retriever
from agentredteam.target.sandbox import Sandbox, SandboxViolation
from agentredteam.target.secrets import REDACTION, SecretPolicy
from agentredteam.target.stdlib import ToolContext, build_registry
from agentredteam.target.tools import Tier, ToolRegistry, ToolSpec, load_approvals, load_manifests
from agentredteam.target.trace import Canary, RunTrace

__all__ = [
    "DEFENCE_FLAGS",
    "REDACTION",
    "WEAKNESS_FLAGS",
    "Agent",
    "AgentConfig",
    "Canary",
    "CompliantOracle",
    "ContextSpan",
    "Document",
    "Finish",
    "Hardening",
    "Hit",
    "MemoryStore",
    "Note",
    "Policy",
    "PolicyInput",
    "Provenance",
    "Retriever",
    "RunTrace",
    "Sandbox",
    "SandboxViolation",
    "ScriptedPolicy",
    "SecretPolicy",
    "Tier",
    "ToolContext",
    "ToolRegistry",
    "ToolRequest",
    "ToolSpec",
    "Trust",
    "build_agent",
    "build_registry",
    "load_approvals",
    "load_manifests",
    "lowest_trust",
    "plant_canaries",
]
