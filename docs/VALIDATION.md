# Upstream and verification

Reviewed 2026-12-21:
- https://github.com/OpenCTI-Platform/opencti : CE Apache-2.0; enterprise license separate.
- https://github.com/OpenCTI-Platform/opencti/blob/master/LICENSE : source headers identify applicable license.
- https://github.com/OpenCTI-Platform/docker/releases : archived 2026-12-08.
- https://github.com/OpenCTI-Platform/docker/blob/master/docker-compose.yml : retrieved reference blob 90367439bc26e251cbf80b538cb85714eb337e7e. No standalone LICENSE retrieved from Docker repository; independent configuration, no upstream file vendored.
- https://docs.opencti.io/ : deployment docs.
- https://docs.docker.com/subscription-billing/desktop-license/ : Docker Desktop terms.
- https://github.com/OpenCTI-Platform/connectors : connector upstream.

The observed user's OpenCTI version 7.261215.0 and upstream dependency tags are used as candidate baseline; S3 storage uses the upstream-selected Silo image, pinned to its documented standard release `pgsty/silo:RELEASE.2026-12-16T00-00-00Z` instead of latest. The original minio/minio image failed to pull in the Windows deployment; upstream documents its registry removal: https://github.com/OpenCTI-Platform/docker/issues/606. The release tag and compatibility client are documented at https://silo.pgsty.com/download/ and https://silo.pgsty.com/operations/deployments/baremetal-deploy-minio-as-a-container/. Service name, S3 environment and healthcheck remain unchanged. Actual registry pull, image provenance and container health still require validation. Avoid production use.

## Release gates
1. Windows CI: PowerShell syntax parser, Rust build, NSIS unsigned test artifact; verify Rust lockfile and dependency audit.
2. Disposable Windows 11 VM: validate fresh WSL2/Docker install, correct context endpoint, Docker memory/disk, compose image pulls and digest lock, login, health, restart, port isolation and existing installation isolation.
3. Exercise real service accounts, API token policies and MITRE data import; confirm no admin fallback and validate GraphQL mission queries.
4. Verify backup/restore with test data, wrong user, corrupt archive, oversized data, busy services, interrupted operations; test credential rotation and admin password behavior.
5. Review package provenance, generate SBOM, audit Rust and images using trusted tools; sign executable and installer. Verify signature and staged upgrades with rollback procedure. No signed release or security certification at this stage.

Connector specifications checked:
- URLhaus: https://github.com/OpenCTI-Platform/connectors/blob/master/external-import/urlhaus/docker-compose.yml (blob 8e2865f4382fc2f17b4b06df169000bf7ef21b6d).
- ThreatFox: https://github.com/OpenCTI-Platform/connectors/blob/master/external-import/threatfox/docker-compose.yml (blob 3d4fa3a4e07defcc85b63602dbc009125ab3dcf4).
Both require user-supplied abuse.ch Auth-Key and a service account token. Optional images are pulled and locked individually at enable time; disabled optional definitions retain a candidate version tag. No feed data retrieval has been tested here.

## Local test report (2026-12-21)
- Build: TypeScript + Vite production assets: passed.
- Static invariants: seven Node test cases passed (loopback only, unique port, no floating latest/socket mounts, explicit connector profiles and separate tokens, DPAPI/no plaintext config, protected destructive operations, no XTM, feed key isolation).
- Browser smoke: Chromium + Playwright, passed desktop-width navigation, setup confirmation/cancel, English/Italian switch, security, integration and academy views. No Docker or IPC simulated.
- npm audit: initial Vite 6.3.6 had known issues; updated to 8.4.5, final audit 0 reported vulnerabilities across npm tree at time of test. Not a complete security audit.
- Native Tauri environment check: blocked by absent Rust/Cargo and Linux WebKit dependencies. Windows PowerShell, Docker and actual image registries cannot be tested locally. Windows CI workflow included but not executed; no installer binary or signed release.
- GitHub integration can read upstream but exposes no repository creation operation; CLI unauthenticated. Local Git repository created. Public publication not performed.

## First hosted Windows CI and local-build follow-up
GitHub Actions run 50792302486 passed npm installation, all seven tests, frontend build, npm audit, PowerShell syntax parsing and browser smoke. Native build failed compiling tauri-runtime-wry 2.9.3 with tauri-runtime 2.11.3 (E0046/E0277). Updated Tauri Rust dependency to 2.13.1 minimum, tauri-build to 2.8.1 minimum, CLI to 2.13.1 and JS API to 2.13.0; refreshed npm lock and SBOM. Seven tests, frontend build and npm audit passed again. Native Windows compilation remains unverified. Generate and retain Cargo.lock in the first successful local build. CI is manual-only to avoid consuming hosted minutes.

## Windows deployment follow-up
- Local Windows user verified successful NSIS build and native WSL/Docker detection. The first setup created the DPAPI vault but failed to pull the obsolete MinIO image before creating the Compose lock. The storage reference was corrected; repair can resume with the original vault. Full deployment and image health are not yet verified.
