# The idea behind pg_extshield

The idea is to check PostgreSQL extensions before installing or upgrading them,
focusing on:

- Security concerns that need closer review.
- Native-library compatibility problems and ABI drift.
- Restrictions on managed PostgreSQL services.

The first part is in place. It reads control files, applies version-specific
overrides, checks default versions, and looks for installation paths using SQL
filenames. It does not read the SQL contents yet.

It is written in Rust and runs as a CLI or an MCP server. Both use the same
scanner. The checks inspect files without executing the extension.

## What comes next

There are three areas to explore:

- SQL checks for problems such as unsafe `search_path` handling in privileged
  functions and installation scripts.
- ABI drift checks to compare native-library symbols and dependencies across
  builds or against a PostgreSQL target. These would catch some mismatches, not
  prove full compatibility.
- Checks against a managed service's restrictions, such as whether it allows
  custom libraries or the privileges an extension needs.

These are not implemented yet. The plan is to add useful checks gradually and
show enough detail in each finding for someone to investigate it.

The tool is there to help with review. A clean report does not mean an extension
is safe.

See [README.md](README.md) for the current checks and usage.
