# Scheduler

The scheduler runs scans and crawls automatically on a recurring cron
schedule, so a long engagement can keep re-testing a target. Artemis must be
running, and each run asks for approval before it sends traffic.

## Creating a schedule

From the Scheduler view, or with `scanner.schedule`, create a recurring job:
give it a name, a 5-field cron expression (in UTC) and an action describing
what to run. A crawl starts from a URL. An active scan covers the captured
requests beneath a URL, one per method and path, up to 50. List existing
schedules with `scanner.schedules`.

## Managing schedules

- `scanner.schedule_set_enabled`: pause or resume a schedule without deleting
  it.
- `scanner.schedule_delete`: remove a schedule.

## Notes

Scheduled scans and crawls are still gated by scope: a job will not generate
traffic to a host that is not in scope. A session rule bound to the scanner
keeps authenticated scans logged in across runs.
