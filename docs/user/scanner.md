# Scanner

The scanner looks for vulnerabilities, both passively (by observing traffic
you generate) and actively (by sending crafted probes).

## Passive scanning

Passive checks inspect captured traffic without sending anything new, flagging
things like missing security headers or reflected parameters. Enable passive
observation with `scanner.passive_enable`. Because it only reads existing
traffic it is safe and low-noise.

## Active scanning

Active checks send additional requests to probe an endpoint for issues such as
injection. Run one against a captured exchange with `scanner.active_scan`. This
generates outbound traffic, so the host must be in scope and the operator
approves the call.

## Inspecting the check catalogue and status

List the available passive and active checks with `scanner.list_checks`, and
read the current scan state (what is running, what has completed) with
`scanner.status`.

## Where results go

Everything the scanner finds becomes a finding in the Issues view. See the
Organizer and findings guide for triaging them (`findings.list`,
`findings.get`, `findings.update`).

## Scheduling scans

Active scans and crawls can be run on a recurring cron schedule; see the
Scheduler guide (`scanner.schedule`).
