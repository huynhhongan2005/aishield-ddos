---
name: Feature / Module Task
about: Track a deliverable for AIShield DDoS
title: "[Phase X] Short task title"
labels: enhancement
assignees: ""
---

## Track
- **Track:** Track A / Track B / Track C
- **Target Branch:** `feat/pX-short-name`

## Deliverables
- [ ] Implementation file(s)
- [ ] Automated test file(s)

## Acceptance Criteria
- Passes `uv run ruff check src tests scripts`
- Passes `uv run pytest tests/ -m "not privileged" -v`
- Clean PR merged to `main`
