# Security Policy

## Supported versions

The latest released version receives security fixes.

## Reporting a vulnerability

Please do not open a public issue for a security problem.

Use GitHub's private vulnerability reporting instead: open the **Security**
tab of this repository and choose **Report a vulnerability**. Include the
version, your platform, and the smallest input or command line that shows the
problem.

You can expect a first response within two weeks. Once a fix is available it
is released and credited in the changelog, unless you prefer otherwise.

## Scope

This tool parses headers of untrusted binaries and zip archives. Crashes,
hangs or excessive memory use caused by a crafted file are in scope, as is any
way to make a mismatched binary pass the check unnoticed.
