# Security policy

consentvid handles consent records and video files, so security reports are welcome and are treated as a priority.

## Reporting a vulnerability

Please report privately, not in a public issue:

- **Preferred:** [open a private security advisory](https://github.com/ekazakos/consentvid/security/advisories/new) on this repository.
- **Or** email evangelos.kazakos@cvut.cz with "consentvid security" in the subject.

Include what is affected (the web app at consentvid.org/app, the `consentvid` command-line tool or Python library, the AppView, or the hashtag bot), how to reproduce it, and what an attacker could achieve. You will get an acknowledgement within 7 days. Please give us a reasonable time to fix the issue before disclosing it, and avoid accessing other people's data or accounts beyond what is needed to show the problem.

## Scope

- The consent web app (`app/`, served at https://consentvid.org/app/).
- The Python package and CLI (`src/consentvid/`), including `resync` and the AppView.
- The hashtag bot (`bot/`).
- The lexicons (`src/consentvid/schemas/`) and the site (`web/`).

Out of scope: Bluesky's and other operators' servers (report to them), and reports that need a compromised device or account of the victim.

## Supported versions

Only the latest commit on `main` and the site as currently deployed are supported.
