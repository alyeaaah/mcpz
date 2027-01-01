# MCPZ — MCP for VPS via SSH

Your Servers. One MCP. Maintain the MIT-licensed upstream fork, Python centralized MCP + SSH architecture, Docker Compose, and the PRD/roadmap/architecture/issues. Target SUMO 4 GB and three managed VPS without an OpenAI API dependency. No real infrastructure access or deployment in development.

## Security-first workflow

- `main` is stable; `staging` is the integration branch created from `main`. Never push issue work directly to either branch.
- Create one `issue/<number>-<topic>` branch from the latest `staging`; PR back to `staging`. Respect issue dependencies and merge only after local lint, unit tests, applicable security checks, review and recorded evidence. Do not bypass failed gates.
- Use references (`Refs #N`), not closing keywords, in issue PRs. Close only after verified integration into `main` and full acceptance criteria.
- Finish #2, #3/#4/#5, #6, #7, #9, #12, #13 and applicable #26 security regressions before unrelated features. #26 final release acceptance still depends on its actual prerequisite issues.
- The explicitly requested MVP integration PR `feat/mvp-completion` → `staging` must also pass full regression/image scan before merge. No ordinary issue PR needs full CI.
- Run full CI once per batch on `staging` (manual dispatch, or explicit batch request via a PR updating `ci/batch-request.txt`). A new staging commit invalidates earlier evidence. Keep CI read-only; no publish/deploy.
- Before opening `staging` → `main`, confirm full batch CI succeeded on the exact staging SHA and main is an ancestor. Require `release-gate` on main PRs; review the diff and verify all applicable criteria before merging. If main advances, integrate it and validate the new staging SHA again.
- Never use live keys/credentials or private endpoints, privileged mounts, unrestricted shell or Docker socket in tests. Fail closed on uncertain security state; document gaps and do not mark incomplete work done.
