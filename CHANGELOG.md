# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.0] - 2026-12-15

### Added
- AI Hulud detection (the December 2026 Shai-Hulud variant that plants AI agent configuration files, reported by AIR Research Lab on 10 Dec 2026)
  - "scan" now also flags operator-created repositories ("Abra Teams Live", deploy-pipeline-action, deploy-hook-action, deploy-utils-action) and code-search hits in agent-config, task, rule and workflow files whose content runs the kit
  - "scan --deep" reads every repository's git tree and matches the published blob hashes and loader sizes, plus workflow and agent-config contents
  - New "scan-path" command scans a local clone, or a folder of clones, before you or your agent open it (no token needed, nothing is executed, exit code 1 on findings, exit code 2 if the path does not exist, "--json" output)
  - New "check-host" command looks for ~/.cheopis and CHEOPIS_BUN_CACHE
- Composite GitHub Action (action.yml) that runs "scan-path" in CI
- Test suite (pytest) and a CI workflow for Python 3.11 to 3.13

### Changed
- The publish workflow now refuses a tag whose commit is not on main or whose version does not match pyproject.toml

## [1.0.4] - 2025-12-14

### Changed
- Improved PyPI keywords with more security, threat detection, and supply chain security domains
- Add OG image to README.md
- Add PyPI downloads badge to README.md

## [1.0.3] - 2025-11-26

### Fixed
- Minor bugfix in git push command in RELEASE.md documentation

### Changed
- Updated links in README.md
- Add delete tag commands in RELEASE.md documentation

## [1.0.2] - 2025-11-26

### Added
- Added GitHub Actions workflow for publishing
- Added CHANGELOG.md file
- Added RELEASE.md file
- Added DEVELOPMENT.md file

## [1.0.0] - 2025-11-26

### Added
- Initial release of Shai Hulud Detector
- CLI tool to scan GitHub users and organizations for Shai Hulud compromises
- Dual detection methods:
  - Repository description pattern matching for "Sha1-Hulud: The Second Coming."
  - Suspicious file detection (e.g., `secrets.json`, `credentials.json`)
- Support for scanning individual users or all members of an organization
- Concurrent scanning with configurable worker threads
- Color-coded output (FLAG/OKAY/ERROR status)
- Verbose mode for detailed output
- GitHub Personal Access Token authentication via environment variable or command-line flag

[1.1.0]: https://github.com/ysskrishna/shai-hulud-detector/compare/v1.0.4...v1.1.0
[1.0.4]: https://github.com/ysskrishna/shai-hulud-detector/compare/v1.0.3...v1.0.4
[1.0.3]: https://github.com/ysskrishna/shai-hulud-detector/compare/v1.0.2...v1.0.3
[1.0.2]: https://github.com/ysskrishna/shai-hulud-detector/compare/v1.0.0...v1.0.2
[1.0.0]: https://github.com/ysskrishna/shai-hulud-detector/releases/tag/v1.0.0

