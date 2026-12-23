"""Tests for daily repository-automation status publication policy."""

import sys
from pathlib import Path
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / ".github" / "scripts"
sys.path.insert(0, str(SCRIPTS))

import repository_automation_tasks as tasks  # noqa: E402


def test_status_issue_publication_defaults_to_enabled() -> None:
    assert tasks.should_publish_status_issue({}, "success") is True


def test_status_issue_publication_can_be_disabled() -> None:
    assert (
        tasks.should_publish_status_issue({"publish_issue": False}, "failure") is False
    )


def test_success_only_suppression_preserves_actionable_reports() -> None:
    section = {"publish_issue": True, "publish_on_success": False}

    assert tasks.should_publish_status_issue(section, "success") is False
    assert tasks.should_publish_status_issue(section, "warning") is True
    assert tasks.should_publish_status_issue(section, "failure") is True


def test_successful_daily_report_skips_issue_creation() -> None:
    config = {
        "reporting": {"daily_issue_prefix": "Daily report"},
        "status_report": {"publish_issue": True, "publish_on_success": False},
    }
    with (
        patch.object(tasks, "load_task_results", return_value=[{"status": "success"}]),
        patch.object(tasks, "daily_report_lines", return_value=["report"]),
        patch.object(tasks, "append_publication_result") as publish,
        patch.object(
            tasks, "write_result", return_value={"status": "success"}
        ) as write,
    ):
        result = tasks.run_daily_status_report(config)

    publish.assert_not_called()
    assert result == {"status": "success"}
    assert "no actionable findings" in write.call_args.args[2]
    assert write.call_args.args[3]["issue_url"] == ""


def test_scheduled_and_manual_preview_jobs_have_read_only_credentials() -> None:
    import yaml

    workflows = SCRIPTS.parent / "workflows"
    for cadence in ("daily", "weekly"):
        data = yaml.load(
            (workflows / f"repository-automation-{cadence}.yml").read_text(),
            Loader=yaml.BaseLoader,
        )
        assert data["env"]["GH_TOKEN"] == "${{ github.token }}"
        assert data["env"]["AUTOMATION_ALLOW_WRITES"] == "false"
        assert set(data["permissions"].values()) == {"read"}
        for name, job in data["jobs"].items():
            if name == "publish_workflow_update":
                continue
            assert "secrets.GH_TOKEN" not in str(job)
            assert "AUTOMATION_ALLOW_WRITES" not in str(job)
            assert set(job.get("permissions", {}).values()) <= {"read"}
            assert job["steps"][0]["with"]["persist-credentials"] == "false"

    daily = yaml.load(
        (workflows / "repository-automation-daily.yml").read_text(),
        Loader=yaml.BaseLoader,
    )
    assert (
        daily["on"]["workflow_dispatch"]["inputs"]["publish_workflow_update"]["default"]
        == "false"
    )
    publisher = daily["jobs"]["publish_workflow_update"]
    assert set(publisher["if"].split(" && ")) == {
        "github.event_name == 'workflow_dispatch'",
        "github.actor == github.repository_owner",
        "github.triggering_actor == github.repository_owner",
        "github.ref_name == github.event.repository.default_branch",
        "inputs.publish_workflow_update",
    }
    privileged_step = next(step for step in publisher["steps"] if "env" in step)
    assert privileged_step["env"] == {
        "GH_TOKEN": "${{ secrets.GH_TOKEN }}",
        "AUTOMATION_ALLOW_WRITES": "true",
    }
    assert privileged_step["run"].endswith(" workflow-updater")


def test_workflow_update_publishes_only_with_explicit_write_authority() -> None:
    updates = [
        {
            "file": ".github/workflows/test.yml",
            "action": "actions/checkout",
            "current": "v6",
            "target": "v7",
        }
    ]
    config = {"workflow_updater": {"create_draft_pr": True}}
    with (
        patch.object(tasks, "workflow_file_plans", return_value=[]),
        patch.object(tasks, "flattened_updates", return_value=updates),
        patch.object(tasks, "apply_workflow_updates") as apply,
        patch.object(tasks, "create_pr_for_current_changes") as publish,
        patch.object(tasks, "write_result"),
        patch.dict("os.environ", {"GH_TOKEN": "fake", "AUTOMATION_ALLOW_WRITES": "false"}),
    ):
        tasks.run_workflow_updater(config)
        apply.assert_not_called()
        publish.assert_not_called()

        with patch.dict("os.environ", {"AUTOMATION_ALLOW_WRITES": "true"}):
            tasks.run_workflow_updater(config)
        apply.assert_called_once()
        publish.assert_called_once()
