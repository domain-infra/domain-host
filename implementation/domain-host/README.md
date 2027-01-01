# Host operations on Debian-family systems

Use Python 3.12 or later and systemd. Build a pure Python wheel with
`uv build --wheel --no-sources`. A site selects the exact artifact and
owns the unit, resource limits, service identities and storage permissions.
Installing this library grants no access and enables no services.

The base wheel uses only the standard library. Create one
`domain_host.listener.Listener` for each managed service, with its plain
unit name, byte limit, task limit and CPU quota in whole seconds per second.
Use `healthy()` to check the enabled, active unit under
`/etc/systemd/system` and its effective limits. A mismatch returns false.
A failed query raises an exception. Neither result authorizes a change.

## Allocations

The base package also provides `domain_host.leases` and
`domain_host.workspaces`. Give each allocation an owner-only directory.
Initialize the SQLite ledger once. Each transaction receives the owner's
current authenticated bindings. Losing a grant fences the resource.
Reclaim the exact allocation only after independent teardown succeeds.

Select one `leases.Limits` budget per allocation. Supply it consistently
to the owner, observers and maintenance workers in `leases.transaction`
or `workspaces.Pool`. Default limits allow 256 open requests, a two-minute
claim window, one hour of waiting and a four-hour session. The default
16 MiB ledger budget reserves the last quarter for cleanup. Budget for the
SQLite journal separately. Workspace renewal requires the current revision
and a live grant. Preserve valuable data before releasing its slot.

For an elapsed-time test in an isolated Linux guest, install the base
wheel and run `python -sEB -m timing.leases` and
`python -sEB -m timing.workspaces` from `tests/`. These synthetic
checks use separate temporary directories and disposable child processes.

## Temporary storage

Install `domain-host[storage]` on a Linux service host. Run the
[example](examples/reservations.py) with the installed wheel to exercise a
private 2 MiB allocation. It uses synthetic identities and a controlled
clock. The operation is opt-in and stores disposable bytes only.

Give each enrollment its own non-login owner, a private directory (0700)
and a filesystem with reserved capacity. The implementation needs Linux
anonymous temporary files, extended attributes, preallocation, hard links
through the process file descriptor directory and directory sync. Test
these on the selected volume. Budget separately for metadata and the
request ledger. Use a host quota to isolate the service. Keep other writers
out of the directory. Never expose file handles or raw paths to clients.

Supply `reservations.Storage` with the owner, directory, policy reader,
active account check, roster reader, Unix clock and request lifetime.
Call `enroll()` only at creation. The policy fixes the route, eligible
callers, host administrators, review duties, pool capacity, full per-lease
limits and narrower standing limits. Return no policy to disable access.
Resolve accounts from authenticated System observations. Use the full
reviewer roster even for one group. Storage accepts direct reviews from
verified hosted agents only. Wire `Storage.coverage` as the owner endpoint's
System query handler and supply the authenticated account lookup for agent
notifications. The same rule guards proposed memberships, pending requests
and current decisions. A membership-only projection lacks account kinds
and is refused. Authenticate every respondent. A lookup outage must raise
an error. Changing to this reviewer rule changes the offer revision.
Reconcile existing allocations before replacing an installation.
Bind the released directory to its original owner and generation until
outstanding leases have been retired.

1. Discover `lease` on the enrolled target. Bind `scope=host-storage`,
   `mib` and `seconds` within the published limits. Only the requester
   can consume the grant. A policy change requires fresh terms.
2. Use the grantor's request, inspection and decision methods. The
   authenticated direct entry point also checks the administrator set.
   Both paths use the same budget and effect. Leases cannot renew.
3. The owner calls `grantor.fulfill(ticket)` after approval. A full pool
   leaves the ticket approved. Retry on available capacity while the
   approval is current. On interruption check status and use
   `grantor.reconcile(ticket)` for exact independent readback. A missing
   effect stays uncertain until expiry or revocation. Never replay it.
4. Pass the authenticated caller, reference and offset to `transfer`.
   Supply bytes to write or an integer to read, up to 1 MiB per call.
   The fixed `admin run` operation `verify-storage` checks access and
   returns only success. A reference alone grants nothing.
5. Run `reclaim()` on the host after revocation and on a regular timer.
   Access stops at expiry even before reclamation. The host releases
   matching terminal extents and reports the bytes released. Unknown or
   inconsistent evidence requires owner inspection. If a live System lookup
   fails, local expiry can still proceed and the pass reports incomplete
   review. Retry after recovery. Keep the ledger for audit.

## Scheduled reports

Install `domain-host[reporting]` for the Health publisher. Use
`Listener.encode()` to supply the identical check to a separate job.
A deployment using `domain_host.report.main` installs two administrator-owned
inputs under `/usr/local/lib/domain-report`.

* `listener.json` contains the exact bytes returned by the encoder.
* `deployment.json` is a JSON array of the entity UUID, the 40-character
  revision and the activation time in Unix seconds.

Run `activate` once and `report` every 30 seconds under an unprivileged
writer with a private store at `/var/lib/domain-reports/host`. Run
`observe` under a separate reader. A failed check publishes an unhealthy
assessment. Allow ten seconds of scheduling delay. For other layouts use
`report.run(action, policy, store, profile)` with an explicit Health
policy and directory.

## Binding connection

Install `domain-host[binding]` for one delegated, self-scoped binding.
Run an accepted connection per worker under systemd with a pre-enrolled
publisher or controller role. Use a nonprivileged publisher and a controller
that can assume the reserved publisher UID and GID. The controller verifies
the local service identity, socket owner and systemd membership. Both peers
require mutual TLS with exact enrolled certificates. Provide `local.crt`,
`local.key` and `peer.crt` via systemd credentials.

The deployment packages the full host and Delegation distributions with
`binding.json` and an entry point calling `domain_host.binding.main()`.
Supply the role as the only argument. Generate the canonical profile with
`domain_delegation.encode(dataclasses.asdict(profile))` for a validated
`domain_host.binding.Binding`. The profile fixes the owner, generation,
resource, target, operation, revision, service, socket, numeric accounts,
IPv4 address, port and TLS name. Preserve the operation ID after an
interruption and query status before taking any further action.

## Development

Install both extras and the test group with access to domain-health and
domain-delegation. Run as an ordinary Linux user with OpenSSL available. Run `ruff check .`, `ruff format --check .`,
strict `pyright` and `python -IB -m pytest tests` against the installed wheel.
The tests use synthetic profiles and disposable certificates. They never start a service.

## Preserving workspaces

The base package verifies systemd credentials and supplies
`domain_host.retention.PRESERVATION` for a new pool's extra schema.
Define one `Retention(bucket, prefix, seconds)` with a dedicated versioned
bucket, a nonempty directory prefix and a positive lifetime. Use the same
policy for preservation and `domain_host.expiration.expire`. Give the latter
only inventory, version deletion and upload cancellation authority.

Install `domain-host[preservation]` for the writer and independent recovery
reader. Supply the pool, isolated spool, archive tools, public recipient,
writer, authenticated readback callback and policy to
`domain_host.retirement.Worker`. Each job binds the selected policy in
the local ledger. A mismatch holds the allocation for intervention.
The owner must exclude other writers and supply a private mount namespace,
dedicated filesystems, fuser, age and zstd. Only the independent reader
receives a decryption identity. Keep issuance and service enrollment
with the deployment.
