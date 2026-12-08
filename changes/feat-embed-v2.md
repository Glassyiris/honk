Fixed

- Embedded engines can open and edit a configuration through a symlinked directory. Stopping a tunnel cancels in-flight geodata downloads and distinguishes an exited worker from incomplete cleanup.
- The native provider API accepts a per-subscription download route on creation or edit; clearing it restores the configured default.
- Resuming an embedded tunnel preserves subscription refresh and retry deadlines. Memory snapshots work without a sampler, and traffic history keeps its measured interval across counter resets.
- Native provider responses report the configured subscription update interval, including zero for manual updates.
- The native API reports DNS event counts since the current API instance started, even without DNS log recording.
- Clients can conditionally restore a temporary native log level without overwriting a newer override or reactivated configuration.
- Providers distinguish automatic and manual refreshes from idle state. Refresh events and conflicts identify the corresponding provider or manual operation.
- Hourly and daily usage now include userspace connection counts, even when no bytes were transferred.
- Revision metadata distinguishes the previous head from the historical revision selected for restoration.
- The native API can create a group with explicit members in the writable main configuration and return its committed settings.
- Native probe and download failures can identify the IP the engine actually contacted and whether the OS denied access or reported the network or host unreachable.
- Ordinary event subscribers receive throttled first-hop socket failures even with flow and log recording off.
- Native rules, groups, providers and effective DNS upstreams identify their original source ranges and content hashes. Implicit fallbacks expose insertion points instead of invented declarations.
- The native API can preview share links without importing nodes, making network requests or exposing credentials.
- The native API can create a source and add it to the writable entry with a conditional request; file mode reports partial writes without deleting the child.
- Node detail shows the ten most recent successful probe latencies per health key without enlarging node lists or group responses.
- Full native configuration validation can compare a candidate with the live configuration without exposing rule text or credentials or applying the changes.
- Validation detects node security and tunnel tuning changes; preview hides credentials shared across lines, and creating an included file in a missing directory returns a request error.
