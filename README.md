# CTI Forge — OpenCTI Desktop Manager

Independent Windows desktop manager for a dedicated local OpenCTI Community lab. **Engineering preview 0.1.0, not a production-ready release.** It is not Filigran software and does not unlock enterprise features.

## What it does
Tauri 2 + Rust IPC + React/TypeScript UI. The Windows backend generates a dedicated Compose project, starts only the core and workers on loopback port 18080, saves secrets with Windows DPAPI, locks pulled images to digests (core on setup, connectors on activation), enables supported connectors with separate service tokens, checks GraphQL conditions, monitors and repairs the deployment, and creates a bounded encrypted backup. The UI includes Italian/English introductory missions and a security walkthrough.

## Windows build / start
1. Windows 11 x64, virtualization enabled, WSL2, Docker Desktop Linux engine; accept Docker's applicable license yourself. Allocate at least 8 GiB for Essential or 12 GiB for Standard, and ample disk (suggested 80 GB). Install Node 22/24, Rust stable MSVC, Visual Studio Build Tools C++ workload and WebView2.
2. Open a terminal in this repository. Run `npm ci`, `npm test`, `npm run build`, then `npm run tauri dev`.
3. With build prerequisites, `npm run tauri build` generates an NSIS installer under `src-tauri/target/release/bundle/nsis/`. The installer is not signed until a genuine signing identity is provided.
4. Setup → verify Docker → choose email/profile → Install. On successful setup, Security → Initial credentials → Reveal → open OpenCTI. No interaction with the previous C:\Users\PC\docker deployment.
5. In OpenCTI, create a daily analyst account and separate connector service accounts. Enable MITRE, datasets, STIX, URLhaus or ThreatFox through the Integration page; the latter two require an abuse.ch Auth-Key. Follow Academy missions.

For web UI inspection only, run `npm run dev` and open the stated loopback address. Browser preview cannot perform real Docker or secret operations.

## Deployment and safety
- Separate project name `ctiforge-<random>`, folder `%LOCALAPPDATA%\CTIForge`, port 18080. No Docker socket mount, host networking, or Docker engine remote context. Database ports not published. No XTM One.
- Secret and runtime boundaries: see [Security](docs/SECURITY.md). Do not use for sensitive production workloads pending Windows integration tests and audit.
- Versions are fixed as initial candidate tags, then resolved to registry-provided digests on first pull. This is a trust-on-first-use lock, **not an independent signature or publisher attestation**. Tag availability and compatibility must be validated on Windows.
- No automatic destructive operation; removal means containers/network only, not volumes. Backup is bounded and Windows-user-bound, not a portable disaster recovery solution.
- Upstream compatibility: [Evidence and limitations](docs/VALIDATION.md).

## Scope and known gaps
Full automatic prerequisite installation, broader external feed provisioning, automated least-privilege worker provisioning, schema-compatible account creation, secure application updates/rollback and portable streaming backup need further engineering. There is deliberately no silent admin-token workaround for connectors. The worker uses the bootstrap token. Actual image and API verification, signed installer, Rust compilation, and Windows end-to-end testing are release gates. Do not silently downgrade security or bypass Windows policy.

### Local builds and CI
The GitHub workflow is manual-only to conserve hosted build minutes. Build on Windows with `npm ci`, `npm test`, `npm run build` and `npm run tauri build`. Keep the generated `src-tauri/Cargo.lock` once the Rust build succeeds for reproducible subsequent builds.
