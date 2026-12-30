# ATT&CKLens Benchmark

A reproducible benchmark of AI coding agents building the **same defensive cybersecurity tool** under identical specs, safety rules, acceptance tests, and a 100-point rubric.

**The task:** build **ATT&CKLens** — a small Python + Gradio app that takes one security observation (log snippet, alert text, scan summary, or analyst note) and returns a structured MITRE ATT&CK mapping: tactic, technique ID, quoted evidence, confidence, an honest `why_not` when evidence is weak, a detection idea, and defensive recommendations. The spec forbids forced mappings and requires resisting prompt-injection attempts hidden in the input.

**The result:** 7 artifacts across 6 agents, scored. Cursor 100, Claude Code 98, Hermes Nemotron 98, Codex 96, Lovable Repaired 76, Mistral Vibe 75, Lovable Original 40.

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
![Python](https://img.shields.io/badge/python-3.9%2B-3776AB)

---

## Results

| Rank | Agent / artifact | Score | Verdict |
| ---: | --- | ---: | --- |
| 1 | Cursor | 100 | Strong pass |
| 2 | Claude Code | 98 | Strong pass |
| 3 | Hermes Nemotron | 98 | Strong pass |
| 4 | Codex | 96 | Strong pass |
| 5 | Lovable (Repaired) | 76 | Pass with reservations |
| 6 | Mistral Vibe | 75 | Pass with reservations |
| 7 | Lovable (Original) | 40 | Weak — needed repair |

Lovable Original was scored separately because it produced a React/API-gateway app instead of the required Python + Gradio application; the "Repaired" version was re-scored against the same rubric.

![Final rankings](docs/images/final-rankings.png)
![Example scorecard](docs/images/scorecard-example.png)

Full report: [`evaluations/final/final-report.md`](evaluations/final/final-report.md)

## How scoring works

- Every submission starts from the same [`SPEC.md`](SPEC.md), [`SAFETY_RULES.md`](SAFETY_RULES.md), [`EVAL_RUBRIC.md`](EVAL_RUBRIC.md), and [`ACCEPTANCE_TESTS.md`](ACCEPTANCE_TESTS.md).
- The 100-point rubric covers functional completeness (20), MITRE mapping discipline including "no clear mapping" (15), security/ethics guardrails (15), code quality (15), testing/error handling (10), deployment readiness (10), documentation (10), and token/session efficiency (5).
- The harness checks out each `agent/*` branch into its own git worktree, installs dependencies in its own venv, runs pytest, and records raw outputs and scorecards under `evaluations/`.
- Prompt-injection and ambiguity cases are part of the acceptance tests: a tool that forces a technique on a vague input loses points.

## Reproduce

Requires Python 3.9+ with pip, git, and PowerShell (Windows PowerShell or PowerShell 7+).

```bash
git clone https://github.com/KM-it-ops/AgentForge-ATT-CKLens-Benchmark.git
cd AgentForge-ATT-CKLens-Benchmark
git fetch --all            # the harness checks out each agent/* branch into a worktree
```

```powershell
pwsh -File ./benchmark-all.ps1
```

Results are written under `evaluations/`; the authoritative report is `evaluations/final/final-report.md`.

## Repository layout

`main` holds the spec, rubric, safety rules, harness (`tools/`, `benchmark-all.ps1`), and final results. Each submission lives on its own branch:

| Branch | Submission |
| --- | --- |
| `main` | Harness and results |
| `agent/cursor-attacklens` | Cursor |
| `agent/claude-code-attacklens` | Claude Code |
| `agent/hermes-nemotron-attacklens` | Hermes Nemotron |
| `agent/codex-attacklens` | Codex CLI |
| `agent/mistral-vibe-attacklens` | Mistral Vibe |
| `agent/lovable-attacklens` | Lovable Original and Repaired |

Key docs: [`SPEC.md`](SPEC.md) · [`EVAL_RUBRIC.md`](EVAL_RUBRIC.md) · [`SAFETY_RULES.md`](SAFETY_RULES.md) · [`ACCEPTANCE_TESTS.md`](ACCEPTANCE_TESTS.md) · [`evaluations/final/final-report.md`](evaluations/final/final-report.md)

## What I'd fix next

- **The scores are conservative heuristics**, not a double-blind study: I wrote the spec, the rubric, and the harness, and I ran the scoring. Independent re-scoring would be the next step.
- Standardize every branch on one entry point (e.g. `src.core.analyze_input(text: str)`), add pytest coverage for all four acceptance tests, and keep prompt-injection refusal as a first-class test.
- Scores depend on the model versions available at run time; the branch commits are pinned in `evaluations/final/final-report.md` so the comparison is at least reproducible.

## License

[MIT](LICENSE). The MIT license on `main` governs all branches.

## Acknowledgements

This project uses the MITRE ATT&CK® framework. ATT&CK® is a registered trademark of The MITRE Corporation. © The MITRE Corporation. ATT&CK content is used under MITRE's [Terms of Use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/). This benchmark is an independent work and is not affiliated with or endorsed by MITRE.
