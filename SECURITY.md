# Security policy

## Reporting a vulnerability

Report vulnerabilities privately through GitHub Private Vulnerability Reporting:

<https://github.com/JoaoVictorVM/gazua/security/advisories/new>

Do not open a public issue, and do not post attack payloads or exploit details in public issues or discussions.

Include in your report:

- The Gazua version (`gazua --version`), the Python version and the operating system.
- The smallest set of steps that reproduces the problem.
- The impact you observed.

Remove secrets, credentials and personal data from anything you send.

## How Gazua coordinates disclosure

Reports about Gazua itself are handled privately through the channel above, and fixes are published before details.

Gazua is also run against open source agents of other projects. That research follows a separate protocol, described in [validation/README.md](validation/README.md):

- it runs only on local copies, private forks or controlled environments, with synthetic data, and only where the project's license and rules allow it;
- findings go first to the other project's own private channel, never to a public issue;
- results are published only after a fix or a reasonable wait, by default 90 days from the confirmed delivery, and only after a person approves the exact public text;
- private reports, contacts, payloads and raw evidence never enter this repository or its releases.

If you maintain a project that Gazua tested and want to discuss a case, use the private channel above.

## Supported versions

Gazua is in pre-release. Only the latest published development version receives security fixes. This project does not commit to a response time.
