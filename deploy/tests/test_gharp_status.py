import importlib.machinery
import importlib.util
import pathlib
import sys
import unittest
from datetime import datetime, timezone

sys.dont_write_bytecode = True
_path = pathlib.Path(__file__).resolve().parents[1] / "bin" / "gharp-status"
_loader = importlib.machinery.SourceFileLoader("gharp_status", str(_path))
status = importlib.util.module_from_spec(importlib.util.spec_from_loader("gharp_status", _loader))
_loader.exec_module(status)

NOW = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)


def state(**changes):
    base = {"slot": "free", "containers": [], "db": {"repos": [], "jobs": [], "runners": []},
            "jobs": [], "hidden": [], "errors": {}}
    base.update(changes)
    return base


def job(running):
    return {"repo": "example-org/app", "workflow": "CI", "job": "test", "running": running,
            "runner": "gharp-pilot-1-a" if running else "", "since": "2026-01-01T11:57:30Z",
            "url": "https://github.com/example-org/app/actions/runs/1/job/2"}


class ReportTest(unittest.TestCase):
    def check(self, expected_status, *expected, **changes):
        text, code = status.report(state(**changes), NOW)
        for part in expected:
            self.assertIn(part, text)
        self.assertEqual(code, expected_status, text)
        return text

    def test_idle(self):
        self.check(0, "IDLE", "Waiting: nothing\n")

    def test_running_and_waiting(self):
        self.check(0, "RUNNING", "running for 2m 30s", "Waiting (1):", "queued for 2m 30s",
                   "runner gharp-pilot-1-a", slot="held", containers=["gharp-pilot-1-a"],
                   jobs=[job(True), job(False)])

    def test_settling_is_not_running(self):
        self.check(0, "SETTLING", slot="held")

    def test_starting(self):
        self.check(0, "STARTING", slot="held",
                   db={"repos": [], "jobs": [], "runners": [{"status": "starting"}]})

    def test_container_without_job(self):
        self.check(0, "BUSY", slot="held", containers=["gharp-pilot-1-a"])

    def test_never_idle_when_something_is_unreadable(self):
        for changes in ({"errors": {"GitHub": "timeout"}},
                        {"slot": None, "errors": {"the slot": "refused"}},
                        {"containers": None, "errors": {"the job containers": "denied"}},
                        {"db": None, "errors": {"gharp's records": "denied"}}):
            text = self.check(1, "UNKNOWN", "Could not read", **changes)
            self.assertNotIn("IDLE", text)
            if "db" in changes or "GitHub" in changes["errors"]:
                self.assertIn("Waiting: unknown", text)

    def test_repository_without_access_is_named(self):
        self.check(0, "IDLE", "Waiting: nothing seen", "No GitHub access to: example-org/app",
                   hidden=["example-org/app"])


class ReadTest(unittest.TestCase):
    def test_labels(self):
        self.assertTrue(status.is_gharp_job(["self-hosted", "Linux", "gharp"]))
        self.assertTrue(status.is_gharp_job(["gharp", "ubuntu"]))
        self.assertFalse(status.is_gharp_job(["ubuntu-latest"]))
        self.assertFalse(status.is_gharp_job(["self-hosted", "linux", "x64"]))
        self.assertFalse(status.is_gharp_job(["linux"]))

    def test_records_cover_only_hidden_repositories(self):
        row = {"id": 2, "repo": "example-org/app", "job_name": "test", "workflow_name": "CI",
               "run_id": 1, "status": "in_progress", "runner_name": "gharp-pilot-1-a",
               "updated_at": "2026-01-01 11:59:00"}
        self.assertEqual(status.recorded_jobs({"jobs": [row]}, set()), [])
        (found,) = status.recorded_jobs({"jobs": [row]}, {"example-org/app"})
        self.assertTrue(found["running"])
        self.assertEqual(status.age(found["since"], NOW), "1m 00s")

    def test_github_jobs(self):
        def answers(path):
            if "runs?" in path:
                return {"workflow_runs": [{"id": 1}]}
            base = {"name": "test", "workflow_name": "CI", "html_url": "u", "labels": ["gharp", "linux"],
                    "created_at": "c", "started_at": "s"}
            return {"jobs": [dict(base, status="in_progress", runner_name="gharp-pilot-1-a"),
                             dict(base, status="in_progress", runner_name="other"),
                             dict(base, status="queued", runner_name=None),
                             dict(base, status="completed", runner_name="gharp-pilot-0-a")]}

        original, status.github = status.github, answers
        try:
            found = status.repo_jobs("example-org/app")
        finally:
            status.github = original
        self.assertEqual([(j["running"], j["since"]) for j in found], [(True, "s"), (False, "c")])


if __name__ == "__main__":
    unittest.main()
