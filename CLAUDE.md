# Project: Android Pentest Agent

## Architecture
See IMPLEMENTATION_GUIDE_v2.md for full spec.

## Rules
- All models live in src/models.py. Never define dataclasses in other files.
- All constants live in src/constants.py.
- Every module must have corresponding tests.
- Tests must pass before moving to the next module.
- Use async for all I/O functions.
- Import models from src.models, never define locally.
- Use write_json/read_json helpers, never raw json.dumps in modules.

## Current State
- Phase 1 complete (Modules 1–12).
- Phase 2 complete (Modules 13–18): code_slicer, pattern_scanner, taint_hints, triage, bundle_builder, runner.
- Phase 3 complete (Modules 19–21): categories, analyst (rule-based + LLM-ready), runner.
- Phase 4 complete (Modules 22–24): deduplicator, chain_detector, report_builder, runner.
- MCP servers: orchestrator_server.py + analysis_server.py implemented.
- Prompts: component_analysis_system.md + correlation_system.md written.
- All 447 tests passing.
- Models updated: Finding, FindingEvidence, AttackVector, ExploitabilityScore, ChainStep, DeduplicationResult, ReportSummary, CorrelationResult, AnalysisResult added to models.py.

## Test Commands
- Run all tests: pytest tests/ -v
- Run single module: pytest tests/test_manifest.py -v
```

Claude Code reads this file automatically and it acts as persistent instruction memory across sessions. Update the "Current State" line after each module so the next session knows where you are.

**Step 5: At each checkpoint, run a regression sweep.**

After completing each phase's runner, start a new session:
```
Run the full test suite (pytest tests/ -v). 
Read any failures carefully. Fix them.
Do not add new features, only fix broken tests.