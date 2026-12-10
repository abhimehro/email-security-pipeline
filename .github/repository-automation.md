# Repository Automation Architecture

This repository uses a consolidated automation model with two scheduled agent
workflows:

1. `.github/workflows/repository-automation-daily.yml`
2. `.github/workflows/repository-automation-weekly.yml`

Repo-specific behaviour lives in `.github/repository-automation.yml`, while
shared logic lives in `.github/scripts/repository_automation.py`.

The consolidated daily and weekly workflows are intentionally
**Copilot-independent**. They rely on repository-local scripting plus
the job-scoped GitHub token, so they can run without consuming GitHub Copilot allowances.

## Schedule plan

The current workflow files in this repo use the `email-security-pipeline` slot
from the staggered schedule plan below.

| Repo                      | Daily automation | Weekly automation  | Reasoning                                                                                                                                        |
| ------------------------- | ---------------- | ------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| `ctrld-sync`              | `03:17 UTC`      | `04:11 UTC` Sunday | Leaves a buffer after the live `sync.yml` run at `02:00 UTC`, avoids top-of-hour congestion, and keeps production-sensitive automation isolated. |
| `personal-config`         | `08:23 UTC`      | `09:11 UTC` Sunday | Mid-morning UTC is typically quieter than top-of-hour windows, and the odd-minute offset avoids bunching with common shared cron defaults.       |
| `email-security-pipeline` | `12:41 UTC`      | `13:29 UTC` Sunday | Keeps the third repo well separated from the other two while still landing during a same-day review window.                                      |

Future rollouts to the other repos should reuse the table above so the three
repositories never start their daily or weekly automation at the same moment.

## Guardrails

- Security gates run before every write action.
- Write actions are limited to status issues, weekly retrospective issues, and
  draft PRs for low-risk workflow updates.
- No force-pushes, no automatic merges, and no automatic edits outside
  allow-listed paths.
- Protected paths such as auth, migration, and database areas are surfaced for
  human review instead of silent automation.

## Human-readable output

Every task writes:

- a Markdown report in `.automation-output/<task>/report.md`
- a machine-readable summary in `.automation-output/<task>/result.json`
- a GitHub Actions step summary

Daily and weekly reports are available in the Actions run's artifacts.
The weekly report reads daily run outcomes and can reference previously
published status issues when available.

## Legacy schedules

Older fragmented scheduled workflows are left available for manual dispatch
only. Their schedules were removed so the consolidated daily and weekly
orchestration owns the automation cadence.

## Draft PR authorization

Scheduled and ordinary manual runs have read permissions and produce reports
with the proposed action pins. To authorize a draft PR, dispatch the daily
workflow from the default branch as the repository owner and explicitly
select `publish_workflow_update`. This allows the publishing job to recompute
current action pin changes in the configured allow-list and open a draft PR
for those changes.

Only the publishing job receives the `GH_TOKEN` secret. Use a repository-scoped
credential with Contents, Workflows, and Pull requests write access for the
draft PR. Scheduled runs use the job-scoped GitHub token for read access.
