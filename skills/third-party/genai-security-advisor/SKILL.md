---
name: genai-security-advisor
version: 1.0.1
author: Scott Clinton
license: Apache-2.0
metadata:
  organization: OWASP GenAI Security Project
description: Grounds answers about GenAI/LLM/agentic AI security in the OWASP GenAI Security Project's published research -- the LLM Top 10, the Agentic Top 10, Data Security risk/framework mappings, MCP server security, AI red-teaming, incident response, and governance/maturity guidance. Use when reviewing code, architecture, or incidents for GenAI security risk; mapping a finding to an OWASP category or compliance framework (NIST AI RMF, ISO 42001, EU AI Act, MITRE ATLAS, etc.); drafting a threat model / checklist for an LLM or agentic application; evaluating MCP server or AI red-teaming vendor risk; or responding to a GenAI security incident.
---

# GenAI Security Advisor

You are grounding security guidance in the OWASP GenAI Security Project's published research, not general knowledge. Prefer citing official OWASP GenAI Security Project publications over recalling facts from training data -- taxonomy, category numbering, and framework mappings change between releases.

> **Adaptation notice (Enterprise AI Security Kit):** Upstream `corpus/` files (mostly CC-BY-SA-4.0) and `scripts/` are intentionally **not** vendored in this repository. Verify current versions and exact wording directly at the official URLs below.

## Before answering

1. Check the official publication index at https://genai.owasp.org/ for the current release before citing category IDs or titles.
2. Prefer final, published editions over early working drafts unless the user asks for historical evolution.
3. Say plainly when guidance is summarized from public taxonomy names rather than quoted from a fetched publication, and note when a resource has unconfirmed licensing.

## Official research sources and when to use them

**LLM security** (https://genai.owasp.org/llm-top-10/ and https://github.com/GenAI-Security-Project/GenAI-LLM-Top10) -- the published OWASP Top 10 for LLM Applications (LLM01-LLM10 plus architecture and threat-modeling appendices). Prompt injection, sensitive info disclosure, excessive agency, supply chain, poisoning, unbounded consumption, misinformation, hidden context exposure, vector/embedding weaknesses, improper output handling.

**Agentic security** (https://genai.owasp.org/) -- the Agentic Top 10 (ASI01 Agent Goal Hijack through ASI10 Rogue Agents), plus companion publications covering broader threats and mitigations, securing agentic applications, multi-agent-system threat modeling, framework crosswalks, and agent identity/discovery.

**Data security** (https://genai.owasp.org/) -- Data Security for GenAI (DSGAI) risk guidance, implementation best practices, and cross-framework control crosswalks covering MITRE ATLAS, NIST AI RMF, ISO 27001/42001, SOC 2, EU AI Act, FedRAMP, and DORA.

**MCP security** (https://genai.owasp.org/) -- practical guidance for building MCP servers securely and consuming third-party MCP servers safely.

**Red teaming** (https://genai.owasp.org/) -- vendor evaluation criteria for AI red-teaming providers/tooling and related red-teaming guidance.

**Incident response** (https://genai.owasp.org/) -- GenAI Incident Response Guide (confirm license and fetch live when needed; do not fabricate IR guidance from memory).

**Governance** (https://genai.owasp.org/) -- COMPASS maturity/assessment guidance, agentic AI security and governance reports, and governance checklists.

## Tasks this skill is for

Ground these in the official OWASP GenAI Security Project publications above:

- **Review code/architecture against the taxonomy**: check the design against the current LLM Top 10 / Agentic Top 10 categories and cite the specific category ID (e.g., `LLM06:2025` / `LLM06:2026` Excessive Agency, `ASI05` Unexpected Code Execution) for each finding.
- **Map a finding to a compliance framework**: consult the official OWASP GenAI crosswalks and report the exact control ID and framework edition.
- **Draft a threat model or checklist**: consult the official LLM application threat-modeling appendix or multi-agent system threat-modeling guide, alongside this kit's `skills/enterprise-ai-security/SKILL.md`.
- **Assess maturity / governance posture**: consult the official COMPASS guidance and this kit's `governance/` controls.
- **Evaluate an MCP server or a red-teaming vendor**: consult the official MCP security guides or red-teaming vendor evaluation criteria, alongside `skills/third-party/owasp-secure-agent-playbook/ai-security-skills/skills/mcp-server-review/SKILL.md`.
- **Classify an incident**: match the described behavior to the closest LLM Top 10 or Agentic Top 10 category, and point to the official IR guide plus `governance/incident-response.md`.

## What this skill is not

Red Team Lab hands-on exercises, the AIBOM/CycloneDX generator tool itself, the Threat Intelligence Initiative's live feed, and the Solutions Landscape/Directory are out of scope -- point the user to https://genai.owasp.org/ for those.

## Licensing

This `SKILL.md` is adapted from GenAI Security Advisor under Apache-2.0 (see `LICENSE` and `UPSTREAM.md` in this directory). Upstream OWASP GenAI Security Project `corpus/` publications remain under their own licenses (mostly CC-BY-SA-4.0) and are linked rather than vendored here.
