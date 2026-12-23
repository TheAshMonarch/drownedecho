# Dependency Vulnerability Audit

**Audit date:** 2026-12-23  
**Project:** Echoes of the Drowned  
**Scanner:** `govulncheck` (`golang.org/x/vuln/cmd/govulncheck@latest`)  
**Go toolchain scanned:** Go 1.27.0 (`linux/amd64`)

## Summary

`govulncheck ./...` reports **9 vulnerabilities in Go standard-library symbols reachable from this application**. The findings are in Go's HTTP/HTTP/2 and JSON implementation, not in the third-party application modules. Most listed issues are fixed in Go 1.27.2; the newest findings shown are fixed in Go 1.27.5. Upgrade the actual build/runtime toolchain to Go 1.27.5 or later, rebuild, and rerun the scan.

The scan also reported **10 vulnerabilities in imported packages and 2 in required modules that it did not find reachable from application code**. These are not included in the nine reachable findings; use `govulncheck -show verbose ./...` after the toolchain upgrade to review them again.

The recently added frontend feature only changed HTML, CSS, and JavaScript. It did not add Go or npm dependencies or alter `go.mod`/`go.sum`. The existing browser assets are CDN-loaded: xterm 5.3.0, xterm-addon-fit 0.8.0, plus Google Fonts. OSV returned no advisory for the two npm packages queried (xterm and xterm-addon-fit). These external assets are not managed by a package lockfile, so their versions/build provenance are not captured by the Go scan.

## Reachable Go standard-library findings

| ID | Summary | Affected component | Fixed in |
| --- | --- | --- | --- |
| [GO-2026-7052](https://pkg.go.dev/vuln/GO-2026-7052) | Excessive CPU usage in ReverseProxy when forwarding many trailers | `net/http/httputil`, HTTP/2 internals | Go 1.27.5 |
| [GO-2026-7038](https://pkg.go.dev/vuln/GO-2026-7038) | Excessive memory consumption from unused JSON errors during decoding | `encoding/json` | Go 1.27.5 |
| [GO-2026-6859](https://pkg.go.dev/vuln/GO-2026-6859) | HTTP/1 server crash due to MaxBytesReader header race | `net/http` | Go 1.27.4 |
| [GO-2026-6617](https://pkg.go.dev/vuln/GO-2026-6617) | HTTP/2 server crash due to HPACK encoder race | `net/http` HTTP/2 | Go 1.27.2 |
| [GO-2026-6613](https://pkg.go.dev/vuln/GO-2026-6613) | HTTP/1 connection desynchronization after successful CONNECT | `net/http` | Go 1.27.2 |
| [GO-2026-6612](https://pkg.go.dev/vuln/GO-2026-6612) | Double flow-control refund on HTTP/2 server streams | `net/http` HTTP/2 | Go 1.27.2 |
| [GO-2026-6611](https://pkg.go.dev/vuln/GO-2026-6611) | Excessive CPU from repeated initial-window changes | `net/http` HTTP/2 | Go 1.27.2 |
| [GO-2026-6609](https://pkg.go.dev/vuln/GO-2026-6609) | No limit on parsed Range header size | `net/http` | Go 1.27.2 |
| [GO-2026-6603](https://pkg.go.dev/vuln/GO-2026-6603) | HTTP/2 server memory exhaustion from Trailer headers | `net/http` HTTP/2 | Go 1.27.2 |

`govulncheck` produced call traces from application code, including the HTTP server routes, WebSocket handler, and JSON evaluation endpoint. That indicates reachable vulnerable symbols, though it is not proof that a particular deployment is exploitable. The scanner did not provide CVSS ratings in the captured report; severity should not be inferred from this table.

## Remediation and verification

1. **Completed (2026-12-23):** Upgraded `go.mod` to `go 1.27.5` (with `go mod tidy`) and pinned `GO_VERSION=1.27.5` / `GOTOOLCHAIN=auto` in `render.yaml` so local builds and Render deploys use the patched Go 1.27.5 toolchain.
2. **Completed (2026-12-23):** Reran `govulncheck -show verbose ./...` on Go `1.27.5` (`linux/amd64`) across all 5 root packages and 6 modules (`github.com/coder/websocket@v1.8.15`, `golang.org/x/sys@v0.50.0`, `golang.org/x/term@v0.48.0`, `gopkg.in/yaml.v3@v3.0.1`, `mvdan.cc/sh/v3@v3.15.0`, plus the `go1.27.5` standard library). Result: **No vulnerabilities found** (0 reachable, 0 imported-package, and 0 required-module findings).
3. **Completed (2026-12-23):** Bundled pinned `xterm@5.3.0` and `xterm-addon-fit@0.8.0` assets locally under `web/vendor/` with SHA-256 checksums recorded in `web/vendor/VERSIONS.txt`, switched `web/index.html` to serve them locally instead of from jsDelivr CDN, and added E2E HTTP asset serving assertions in `cmd/server/main_test.go`.
4. **Pending deployment:** Commit and push to `main` so Render rebuilds and redeploys with Go 1.27.5 and the vendored assets.

## Scope and limitations

This is a point-in-time automated dependency/code-reachability check, not a full security review or penetration test. It covered the Go packages matched by `./...`, the resolved Go module graph, the Go 1.27.0 standard library, and OSV lookups for the two named npm packages. It did not perform a general audit of the CDN, Google Fonts, deployment configuration, or application logic. Vulnerability databases change; rerun the scan regularly.
