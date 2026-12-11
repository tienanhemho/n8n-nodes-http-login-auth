# n8n-nodes-http-login-auth

n8n community node & credential package that logs into an HTTP service and automatically attaches **Bearer / Token** (header or query parameter), **Cookie**, or **Cookie + CSRF Token** credentials to n8n **HTTP Request** nodes.

## Included

- **Credential**: **HTTP Login Auth API** (`httpLoginAuthApi`)
- **Node**: **HTTP Login Auth** (`httpLoginAuth`)
  - **Get Auth Credentials**: Performs login and outputs `{ headers, qs, expiresAt }` directly so you can reuse the Cookie / Bearer token in any other node (WebSocket, Code, GraphQL, etc.).
  - **Make Authenticated Request**: Sends an HTTP request authenticated with your `HTTP Login Auth API` credential.

## Credential Features

- **Masked Secret Variables**: Store `Username`, `Password`, and `Extra Secret Token` masked in the UI and interpolate them safely via `{{username}}`, `{{password}}`, `{{secretToken}}`, and `{{csrfToken}}` inside Login Body, Headers, or Endpoint.
- **2-Step Login (Pre-Login Step)**: Optionally call a `GET` endpoint (such as `/sanctum/csrf-cookie` or a login page) first to capture initial cookies and extract a CSRF token from cookie (with URL-decode), header, JSON path, or HTML regex.
- **3 Auth Modes**:
  - **Bearer / Token**: Extract token from Response Body (JSON dot-path or Regex) or Response Header, and attach as a **Header** (configurable header name & prefix, without duplicating prefix) or **Query Parameter**.
  - **Cookie**: Deduplicates `Set-Cookie` headers by cookie name, drops expired/deleted cookies (`Max-Age=0`), supports optional **Cookie Allowlist**, and optional **Follow Redirects** to collect cookies across multiple 301/302 hops.
  - **Cookie + CSRF Token**: Attaches both `Cookie` and a CSRF header (e.g. `X-XSRF-TOKEN`) extracted from cookie, header, response body, or the Pre-Login step.
- **Extra Auth Headers**: Map additional fields from the login JSON response to custom headers (e.g. `{"X-Tenant-Id": "data.tenantId"}`).
- **Expiration & Proactive Refresh (`n8n_expires_at`)**: Supports auto-detecting JWT `exp`, reading `expires_in` from response JSON, or setting a fixed TTL with a configurable refresh buffer.
- **Additional Options**: Login Basic Auth (`client_id:client_secret`), Ignore SSL Issues, and optional Test Endpoint.

## Usage in HTTP Request Node

1. Open your **HTTP Request** node in n8n.
2. Set **Authentication** → **Predefined Credential Type**.
3. Set **Credential Type** → **HTTP Login Auth API**.
4. Select or create your credential.
