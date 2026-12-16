# Security model

## Scope

The pipeline fetches mail over IMAP, parses headers and attachments, analyzes
risk, and sends alerts. External senders control message inputs. IMAP,
container mounts, and outbound alert destinations are separate trust
boundaries.

## Assets and trust boundaries

Protect mailbox credentials, message contents, alert webhook credentials,
local data and logs, analysis availability, and repository and CI access.

## Security invariants

Use these requirements when reviewing changes.

- Limit decoded header size and parsing work before analysis. Apply a nesting
  limit and cumulative decompression budget to attachments.
- Validate alert destinations and sanitize log and export content.
- Keep mail credentials and webhook tokens outside source control. Redact
  credentials from operational logs.

## GitHub Actions

GitHub Actions is a separate trust boundary. Assume contributors can control
pull request content and any comments or issue text they can submit. Authorize
the actor and verify the source revision before a job can access secrets,
write to a repository, or publish a release. Use scoped, step-local
credentials and reviewed action versions pinned to commit SHAs. Treat PR and
issue content as data when passing it to shells or AI tools.

## Observed controls

`create_secure_ssl_context()` sets the IMAP TLS policy. Alert channel helpers
redact webhook credentials when logging.

## Security reporting

Follow the [security policy](SECURITY.md) to report vulnerabilities.
