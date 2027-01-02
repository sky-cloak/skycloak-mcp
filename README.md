# Skycloak

[![Smithery](https://img.shields.io/badge/Smithery-skycloak%2Fkeycloak--mcp-ea580c)](https://smithery.ai/servers/skycloak/keycloak-mcp)

Manage Skycloak from any MCP client: Keycloak clusters, realms, apps, SSO, users, domains, audit events.

> **Status:** early release. Tool coverage is growing; see the changelog for what's available.

## Quick start

```bash
claude mcp add --transport http skycloak https://mcp.skycloak.io
```

No API key, no client ID, no configuration. Your browser opens, you sign in to Skycloak, and the tools appear. Any MCP
client that speaks streamable HTTP works the same way: give it the URL and nothing else.

Then ask for something:

- "Which of my Keycloak clusters are behind on upgrades?"
- "Create a staging realm on the EU cluster with Google and GitHub sign-in."
- "Who was added to the production realm in the last week?"
- "Set up a SIEM destination that forwards admin events to our Datadog webhook."

## Authentication & safety

- **Hosted HTTP, with OAuth (no credential to configure).** Point your client at `https://mcp.skycloak.io` with no header. The server answers `401` with a pointer to its [RFC 9728](https://www.rfc-editor.org/rfc/rfc9728.html) metadata at `/.well-known/oauth-protected-resource`, the client runs the browser authorization-code flow against the Skycloak login realm, and the access token it gets back is exchanged for a short-lived, workspace-scoped API key that the session runs on. The key lasts an hour and is renewed automatically. Nothing is stored in your client configuration.
- **Hosted HTTP, with an API key.** Create a key in the [Skycloak dashboard](https://app.skycloak.io) and send it as `Authorization: Bearer <key>` (or `API-Key: <key>`). Every request carries its own credential and acts only as that credential's workspace. The server keeps no session state, so a request never inherits another caller's. Keys are not verified before use: the Skycloak API is the authority, so an invalid key surfaces as a `401` on the first tool call rather than at connect time.
- **Tools match your role.** Over OAuth, the tool list is trimmed to what the session's scopes allow, so a read-only workspace member is not shown write tools that would answer `403`. With an API key the whole surface is registered, because a key's scopes are not visible to the server, and an unauthorized call surfaces as a `403` from the API.
- **Local stdio.** Run `skycloak-mcp init` and approve in your browser (OAuth 2.0 device authorization flow). It mints a workspace-scoped API key, stores it in your operating-system keychain, and detects your default workspace automatically (pass `--workspace <id>` to pick another). `skycloak-mcp logout` removes the stored key.
- **Headless / CI.** Set the `SKYCLOAK_API_KEY` environment variable (create a key in the [Skycloak dashboard](https://app.skycloak.io)) to skip the browser entirely. It always takes precedence over the keychain. With no key and no reachable keychain — a container, or any host without a Secret Service — the stdio server still starts and lists its tools, so a directory can introspect it; each call then fails with an error naming both ways to supply a credential.
- **Writes are gated by your credential, not by a flag.** The hosted server at `https://mcp.skycloak.io` runs write-capable, and what you can actually change is bounded by your key's scopes and your workspace role: a read-only member cannot mutate anything, whatever the tool list says. Add `?readonly=true` to the URL to force a read-only tool surface. The local binary is the opposite way round and registers no write tools unless started with `--allow-writes`.
- **Cluster credentials are opt-in.** `get_cluster_credentials` returns a cluster's Keycloak admin credentials, which an assistant holding the key would then see, so `init` does not request that scope by default. Use a key that carries it: create one in the dashboard, or over stdio sign in with `skycloak-mcp init --allow-credentials`. Without it the tool returns a 403 that explains both routes.
- **Destructive tools require confirmation:** deleting a realm, for example, needs an explicit `confirm=true` argument.
- Requests are rate limited according to your Skycloak plan; on a `429` response the server surfaces `Retry-After`.

## Tools

146 tools: 64 read-only and 82 write, plus `get_workspace` on OAuth sessions. Read-only tools are always available. On the hosted server the write tools are registered too and gated by your credential's scopes; the local binary registers them only when started with `--allow-writes`.

Tool names carry a `skycloak_` prefix that the table below omits, so `list_clusters` is `skycloak_list_clusters` in your client.

| Area | Read-only | Write (`--allow-writes`) |
|---|---|---|
| Clusters | `list_clusters`, `get_cluster`, `list_cluster_locations`, `list_cluster_types`, `list_cluster_features`, `list_cluster_versions`, `list_cluster_upgrades`, `get_cluster_upgrade_path`, `preview_cluster_upgrade_path`, `get_cluster_upgrade_path_status`, `get_cluster_credentials`, `get_cluster_insights`, `get_cluster_maintenance_window` | `create_cluster`, `update_cluster`, `delete_cluster`, `cancel_cluster_upgrade`, `start_cluster_upgrade_path`, `cancel_cluster_upgrade_path`, `restart_cluster_instances`, `set_cluster_maintenance_window`, `delete_cluster_maintenance_window` |
| Edge security | `get_cluster_security`, `list_cluster_captcha_domains` | `update_cluster_security`, `add_cluster_captcha_domain`, `remove_cluster_captcha_domain` |
| Private link | `get_cluster_private_link` | `update_cluster_private_link` |
| Public access | `get_cluster_public_access` | `set_cluster_public_access` |
| mTLS | `get_cluster_mtls` | `update_cluster_mtls` |
| Realms | `list_realms`, `get_realm` | `create_realm`, `update_realm`, `delete_realm`, `revert_recipe` |
| Applications | `list_applications`, `get_application`, `list_application_roles`, `get_application_role`, `list_application_sessions` | `create_application`, `update_application`, `delete_application`, `create_application_role`, `update_application_role`, `delete_application_role`, `assign_application_role`, `remove_application_role`, `rotate_application_secret` |
| Identity providers | `list_identity_providers`, `get_identity_provider`, `list_identity_provider_templates`, `discover_oidc` | `create_identity_provider` (OIDC), `update_identity_provider`, `delete_identity_provider`, `test_identity_provider` |
| Users, roles & groups | `list_realm_users`, `get_realm_user`, `list_realm_roles`, `get_realm_role`, `list_realm_groups`, `get_realm_group`, `list_realm_group_members`, `list_user_roles`, `list_user_groups` | `create_realm_user`, `update_realm_user`, `delete_realm_user`, `create_realm_role`, `update_realm_role`, `delete_realm_role`, `create_realm_group`, `update_realm_group`, `delete_realm_group`, `assign_realm_user_role`, `remove_realm_user_role`, `add_realm_user_to_group`, `remove_realm_user_from_group` |
| Custom domains | `list_domains`, `get_domain`, `list_domain_routes`, `get_domain_route` | `create_domain`, `verify_domain`, `delete_domain`, `create_domain_route`, `update_domain_route`, `delete_domain_route` |
| Branding & themes | `list_themes`, `get_theme`, `get_theme_assignment`, `get_client_theme_assignment`, `get_login_branding`, `get_email_branding`, `download_theme_content`, `get_theme_settings` | `set_theme_assignment`, `set_client_theme_assignment`, `update_theme`, `update_theme_content`, `update_theme_settings`, `delete_theme`, `upsert_login_branding`, `delete_login_branding`, `upsert_email_branding`, `delete_email_branding` |
| Extensions | `list_extensions`, `list_cluster_extensions` | `install_extension`, `upgrade_extension`, `update_extension`, `uninstall_extension`, `delete_extension` |
| SMTP | `get_smtp` | `upsert_smtp`, `delete_smtp`, `test_smtp` |
| Exports & logs | `list_exports`, `get_export`, `get_logs`, `get_security_logs`, `query_events` | `create_export`, `delete_export`, `export_cluster_events` |
| Realm import & export | `get_realm_export`, `get_realm_import` | `create_realm_export`, `create_realm_import`, `create_realm_import_upload_url` |
| SIEM | `list_siem_destinations`, `get_siem_destination` | `create_siem_destination`, `update_siem_destination`, `delete_siem_destination`, `test_siem_destination` |
| Webhooks | `list_webhook_event_types`, `list_webhook_subscriptions`, `get_webhook_subscription` | `create_webhook_subscription`, `update_webhook_subscription`, `delete_webhook_subscription`, `test_webhook_subscription` |
| OpenFGA | `list_openfga_instances`, `get_openfga_instance` | `create_openfga_instance`, `delete_openfga_instance` |
| Workspace (OAuth sessions only) | `get_workspace` | none |

`revert_recipe` restores sign-in settings for `passkeys` or `mfa`. Give `cluster_id`, `realm`, `recipe` and `confirm=true` after the person agrees. Leave `force` off on the first call. If the revert would overwrite edits or use defaults, it stops and returns `changes` with each current and proposed value and `using_defaults`. Show the list and ask again before retrying with `force=true`. If the cluster is updating, wait and retry with the same force setting.

**Conventions:** destructive tools (`delete_*`, `uninstall_extension`, `cancel_cluster_upgrade`, `cancel_cluster_upgrade_path`, `update_theme_content`, `update_theme_settings`, `restart_cluster_instances`, `revert_recipe`) require `confirm=true`. `update_theme_settings` turns `exact_theme_names` on or off for the workspace; the caller's API key must have been minted for a workspace owner or admin, or it gets `403` even with `themes:write`. Turning it on moves existing themes to their exact served names in the background; a theme whose content was replaced under its exact name reports `restart_required: true` from `get_theme`/`list_themes`/`update_theme_content` until `restart_cluster_instances` rolls that cluster's Keycloak instances. A restart may be deferred to the cluster's maintenance window instead of applying immediately, reported as `deferred: true` and, when known, `next_window`. A stepwise upgrade to a target several versions away is `preview_cluster_upgrade_path` (starts nothing, lists every step and blocker), then `start_cluster_upgrade_path` (`timing` is `now` or `maintenance_window`; it returns the path ID and steps), then `get_cluster_upgrade_path_status` with the `path_id`. `force` defaults to false and accepts breaking changes and major version jumps only, never an incompatible extension or an inactive version; it is refused unless `confirm=true` is set with it, and a forced path says so in its answer. A refused start lists its blockers. `cancel_cluster_upgrade_path` skips steps that have not started, while a running step finishes. `create_cluster` is asynchronous: poll `get_cluster` until the cluster is `available`. `create_domain` returns the DNS records the customer must create; `verify_domain` triggers a DNS check. `set_theme_assignment` activates a custom theme per Keycloak theme type (empty string resets to the built-in default). `update_theme_content` replaces a theme's archive in place (base64 ZIP or Keycloakify JAR in `content_base64`), keeping the theme's ID, name and realm and application assignments, so editing a theme no longer means deleting and re-uploading it; it needs `confirm=true` because the archive it overwrites is not recoverable, and `update_theme` still changes only the name, description and version. See [docs/theme-content-update.md](docs/theme-content-update.md) for how that call is made. `update_cluster_security` leaves CAPTCHA settings untouched. Inside its `ip_access_control`, `enabled` (the API keeps it on while any path rules exist, so `false` sent with path rules is not honored), `path_rules` and `deny_ips_or_cidrs` are each optional and one left out keeps its stored value, so a call that only sets the deny list does not remove allow rules or turn IP access control off. A given `path_rules` or `deny_ips_or_cidrs` list replaces the stored one in full, and an empty deny list clears it. The deny list holds up to 1000 IPv4 or IPv6 addresses and CIDRs (for example `192.0.2.10`, `198.51.100.0/24`, `2001:db8::/32`), blocked on every path, and applies only while `ip_access_control.enabled` is true. `get_cluster_security` returns `enabled` and the deny list. Inside `rate_limiting`, `trusted_ips_or_cidrs` is part of Advanced Rate Limiting: up to 20 IPv4 or IPv6 addresses and CIDRs (IPv4 `/16` or narrower, IPv6 `/32` or narrower, a bare address is one host, no entry twice) whose requests skip every rate limit, including the global ceiling. A given list replaces the stored one in full, an empty list clears it, and leaving it out keeps the stored list. The API refuses with `402` when the plan has no rate limiting feature and names a bad entry; IP access control and geo-blocking still apply to trusted addresses, so list only addresses you control. `get_cluster_security` returns it. Also inside `rate_limiting`, `login_protection` is part of Advanced Rate Limiting and is off until turned on. It limits sign-in, sign-up and reset form posts to `form_rpm` per client IP for each form (default 20) and the authorization endpoint to `authorization_rpm` per client IP (default 120), skips the realms in `excluded_realms`, and is enforced only while `rate_limiting.enabled` is true. A `rate_limiting` that leaves it out keeps the stored setting, a `form_rpm`, `authorization_rpm` or `excluded_realms` left out of a given `login_protection` keeps its stored value (an empty `excluded_realms` clears the list), and the API refuses with `402` when the plan has no rate limiting feature. `get_cluster_security` returns it. Inside `waf`, `exclusions` holds `paths` (with `path_match_type` `prefix`, the default, or `pattern`, where `*` matches exactly one path segment and the pattern must match the whole request path), `rules` (rule IDs, optionally limited to `paths`) and `targets`, which switch rule IDs off for one named parameter, cookie or header only (`target` is `ARGS`, `ARGS_GET`, `ARGS_POST`, `REQUEST_COOKIES`, `REQUEST_COOKIES_NAMES` or `REQUEST_HEADERS`, `name` is matched literally, `paths` are optional). `path_match_type` covers `exclusions.paths` only: each `rules` or `targets` entry sets `match_type` (`prefix`, the default, or `pattern`) for its own `paths`. A field of `exclusions` left out keeps its stored value, a given list replaces the stored one in full and an empty list clears it, and `get_cluster_security` returns all of it. The API refuses a bad entry with `422` and the tool returns the refusal, which names the entry. `get_realm` returns the realm's `frontend_url` when one is set, and `update_realm` sets it or, given an empty string, clears it, leaving the realm's other settings as they are; changing it changes the realm's issuer, its links and its passkey origin. The API refuses with `403` on a cluster that is not dedicated, `422` for the `master` realm or an invalid URL, and `409` for a realm that serves on a custom domain; the tool returns the refusal as it is. `update_cluster_private_link` sets the Azure subscription IDs allowed to connect to a cluster's private link and returns the new state: the list replaces the stored one, an empty list clears it, and omitting it or `enabled` leaves that part as it is. The API refuses with `403` when the plan has no private networking, `422` when the cluster's site has no Azure private link or an ID is not a valid GUID, and `409` when turning private link off while public access is off; the tool returns the refusal as it is. `set_cluster_public_access` turns a cluster's public hostname on or off, and turning it off needs `confirm=true` because the cluster is then reachable only through its private link hostname. The API refuses turning it off with `403` when the plan has no private networking, `422` when the cluster's site has no Azure private link, and `409` unless private link is enabled and ready; the tool returns the refusal with its status and message. Realm import/export moves one realm's configuration and is separate from `create_export`, which dumps a whole cluster's database: both are asynchronous, and the realm archive is always encrypted, so the password used to export it is needed to import it again. A realm can be imported straight from an existing export (`source_export_id`) or from an uploaded archive (`create_realm_import_upload_url`, PUT, then `upload_s3_key`); importing creates a realm and refuses a name collision rather than overwriting, and needs `confirm=true` because it brings users and credentials with it.

**Security logs:** `get_security_logs` takes `limit` (default 50, max 1000), `offset`, and `start_time` and `end_time` (RFC 3339). Without `start_time` the API covers only the last hour. The result carries `has_more` and `next_offset`: to read a full range, call again with `offset` set to `next_offset` until `has_more` is false.

**OpenFGA instances:** every OpenFGA tool takes the `cluster_id`. `create_openfga_instance` binds an OpenFGA instance to one `realm` of the cluster; a realm has at most one. It returns `403` when the workspace's plan does not include OpenFGA or the workspace reached its instance limit, `409` when the realm already has an instance, and `422` when the realm is `master`, does not exist or is disabled. It is asynchronous: poll `get_openfga_instance` until `status` is `ready` or `failed`. The instance accepts only tokens from that realm that carry its audience, and `get_openfga_instance` returns the `api_url`, `issuer` and `audience` to call it with. The audience mapper that puts the audience in the realm's tokens is added in Keycloak. Listing and deleting work without OpenFGA access. `delete_openfga_instance` removes the deployment, route and database, and the authorization data in it cannot be recovered; the instance shows `deleting` until it is gone.

**Cluster locations:** `location` on `create_cluster`, and in what `list_clusters`, `get_cluster` and `list_cluster_locations` return, is one of `us` (US East), `us-west` (US West), `ca` (Canada), `eu` (Europe) or `au` (Australia), in any case. `us` always means US East. `us-west` is only open to workspaces that have been granted access to it: `list_cluster_locations` lists every location with `available` set for your workspace, and creating a cluster in a location you cannot use returns the API's `400` "location not available".

## Prompts

Eight prompts give you a starting point into that tool surface. Clients surface them as slash commands or suggested actions; each one takes arguments (realm, cluster, time window) and walks the model through the right tools in the right order.

| Prompt | What it does |
|---|---|
| `audit_self_registration` | Find every realm that still allows self-registration, across one cluster or all of them |
| `review_upgrades` | Spot clusters behind on their Keycloak version and lay out the upgrade path |
| `triage_failed_logins` | Pull recent failed logins for a realm and group them by source IP |
| `review_identity_providers` | List a realm's SSO connections and check whether a specific one is enabled |
| `review_admin_changes` | Show who changed what in a realm recently, focused on login and security settings |
| `provision_environment` | Create a cluster, add a realm, and wire up an identity provider, confirming each step |
| `set_up_custom_domain` | Add a custom domain, hand back the exact DNS records, verify, and route it to a realm |
| `rotate_client_secret` | Regenerate an application's client secret with the blast radius spelled out first |

Prompts are gated the same way as the tools they name: the three that mutate are only offered to sessions that could call the write tools they reference, and their instructions tell the model to confirm with you before changing anything. The `confirm=true` requirement on destructive tools still applies on top.

## Skills

Where a prompt is a starting point, a skill is a full operational playbook the model loads on demand. The server ships four, served over the draft [SEP-2640 Skills extension](https://github.com/modelcontextprotocol/modelcontextprotocol/pull/2640): it declares `io.modelcontextprotocol/skills` in its capabilities, answers `skills/list` and `skills/get`, and serves each `SKILL.md` as an ordinary resource at `skill://<name>/SKILL.md` with a sha256 digest in its listing entry. OpenAI's plugin directory imports skills in exactly this shape.

| Skill | What it encodes |
|---|---|
| `auth-incident-triage` | Triage "users cannot log in": separate platform outages from attacks and from configuration changes, using events, WAF logs and cluster health. Read-only |
| `enterprise-sso-rollout` | Wire an enterprise IdP into a realm end to end: issuer validation, the upstream app registration, broker config, connection testing, and verification against real login events |
| `keycloak-migration-doctor` | Preflight a Keycloak export, import or migration against the blockers support actually sees (script policies, the legacy `/auth` path, partial-export expectations), and diagnose a failed job by reading its real `error_message` instead of the generic dashboard notice |
| `keycloak-upgrade-readiness` | Assess version drift, work out what the new Keycloak version breaks (extensions, themes), and sequence the rollout across environments with an export as the rollback plan, using the upgrade path tools (preview, start, follow) for multi-version upgrades |

Skills follow the same gating as the tools they name: the three workflows built around write tools are withheld from read-only sessions, and a scoped session is only offered a skill whose tools it actually has. The sources live in [`internal/tools/skills/`](internal/tools/skills/), one directory per skill, in the standard [Agent Skills](https://agentskills.io/) format, so they also work copied straight into a local skills directory.

## Connecting

For hosted HTTP the simplest route is OAuth, which needs no credential at all:

```bash
claude mcp add --transport http skycloak https://mcp.skycloak.io
```

The first call opens your browser, you approve in the Skycloak login page, and the tools appear. If you belong to more than one workspace, the one you own (else the one you joined first) is used; to act on another, name it:

```bash
claude mcp add --transport http skycloak "https://mcp.skycloak.io?workspace=<workspace-id>"
```

Otherwise, create an API key in the Skycloak dashboard and configure your MCP client to send it as a bearer token:

```bash
claude mcp add --transport http skycloak https://mcp.skycloak.io --header "Authorization: Bearer sk_sc_XXX"
```

This adds the following to `.claude.json`:

```json
{
  "mcpServers": {
    "skycloak": {
      "type": "http",
      "url": "https://mcp.skycloak.io",
      "headers": {
        "Authorization": "Bearer sk_sc_XXX"
      }
    }
  }
}
```

**Gemini CLI** installs the hosted server as an extension, from the manifest in this repository:

```bash
gemini extensions install https://github.com/sky-cloak/skycloak-mcp
```

**Antigravity** installs the hosted server as a plugin, from the bundle in [`plugins/skycloak/`](plugins/skycloak/):

```bash
agy plugin install ./plugins/skycloak
```

**Copilot CLI** installs it from the Agent Plugins manifest at the repository root, once the listing is approved:

```bash
copilot plugin install skycloak@awesome-copilot
```

**Claude Code** installs it as a plugin from the marketplace manifest at the repository root:

```bash
/plugin marketplace add sky-cloak/skycloak-mcp
/plugin install skycloak@skycloak-mcp
```

For local stdio, sign in once, then point your client at `skycloak-mcp run`:

```bash
skycloak-mcp init        # one-time browser sign-in; stores a key in your keychain
```

**Claude Desktop / Cursor** (local, stdio):

```jsonc
{
  "mcpServers": {
    "skycloak": {
      "command": "skycloak-mcp",
      "args": ["run", "--transport", "stdio"]
    }
  }
}
```

**Claude Code:**

```bash
claude mcp add skycloak -- skycloak-mcp run --transport stdio
```

For headless / CI (no browser), skip `init` and pass the key instead: add `"env": { "SKYCLOAK_API_KEY": "sk_sc_..." }` to the config, or `claude mcp add skycloak --env SKYCLOAK_API_KEY=sk_sc_... -- skycloak-mcp run --transport stdio`.

Add `--allow-writes` only when you intend to make changes (sign in with `skycloak-mcp init --allow-writes`, or use a write-scoped key).

Add `?readonly=true` to a hosted HTTP URL to expose only read-only tools for that HTTP session, or `?readonly=false` to request the write-capable tool surface. The query parameter defaults to `false`, but write tools are registered only when the server was started with `--allow-writes`.

Add `?workspace=<uuid>` to pick which workspace an OAuth session acts on. Without it the server picks one: your only workspace if you have one, otherwise the workspace you own, otherwise the one you joined first (when you own several, the oldest of them; on a tie, the lowest ID). The pick is the same on every connection while your memberships do not change. Name a workspace to override it; naming one you do not belong to is refused with `403`. The server's connect instructions say which workspace the session acts on and why it was picked, and `get_workspace` returns its name, ID and the reason (`requested`, `only_membership`, `owned`, `oldest_membership` or `picked_at_sign_in`; a project workspace may also report `named` or `only_workspace`, which mean the same as `requested` and `only_membership`). `get_workspace` is offered on OAuth sessions only, because an API key does not report its workspace to the server. With writes on, check the workspace before changing anything.

A sign-in with both products acts on one workspace per product. The connect instructions and `get_workspace` name both and say which tools act on which. In the result, the top-level fields are the Managed Keycloak workspace and `project_workspace` is the project one; a session with only the project product has `project_workspace` alone.

When the sign-in asked you to pick a workspace, the connection is limited to that pick (one per product) for as long as it lasts. Naming another one with `?workspace=` is refused; sign in again to switch. A session answered for any other workspace is never used.

### Running the HTTP transport

```bash
skycloak-mcp run --transport http --http-addr :8080
```

It needs no credential of its own: callers supply theirs per request, so nothing is injected at deploy time. `GET /healthz` and `GET /readyz` are unauthenticated and report only that the process is up; they deliberately do not probe the Skycloak API, so an upstream blip cannot fail every replica's probe at once. The hosted server is stateless (no `Mcp-Session-Id`), so it is safe to run on many replicas with no session affinity. `SIGTERM` stops new connections and drains in-flight calls.

The OAuth path is on whenever `SKYCLOAK_ISSUER` and `SKYCLOAK_DASHBOARD_URL` are set, which they are by default. `GET /.well-known/oauth-protected-resource` is then served unauthenticated, naming the realm as the authorization server. Its `resource` value is taken from `SKYCLOAK_PUBLIC_URL` when set, and otherwise from the request's own `Host` and scheme, so a single-host deployment behind an ingress needs no extra configuration. The scheme comes from `X-Forwarded-Proto` when present, and otherwise defaults to `https` for anything but a loopback host, since TLS terminates upstream and publishing an `http://` identifier would not match the URL the client connected on. Set `SKYCLOAK_PUBLIC_URL` if your ingress rewrites `Host`. The document also lists `openid profile email` as its `scopes_supported`, and the `WWW-Authenticate` challenge repeats them as a `scope` parameter, so a client reading either one asks the realm for them: `openid` is required, because the token exchange makes the dashboard call Keycloak's userinfo endpoint and Keycloak refuses a token granted without it. A token that arrives without it is refused at verification with a `401` and the challenge, rather than carried to an exchange that cannot succeed, so a client still holding a grant from before stops retrying and signs in again. Blanking either of the issuer or dashboard variables turns OAuth off entirely, and the server goes back to challenging for an API key and nothing else.

When `SKYCLOAK_BROKER_URL` is set, the same address and the same metadata document name that broker as the only authorization server instead of the realm. A token is then accepted only if it was signed by the broker, has not expired, was issued for the server address (`SKYCLOAK_PUBLIC_URL`, with or without `/mcp`; the server refuses to start with a broker and no public URL), and carries the `sides` claim. A sign-in whose sides do not include `managed_keycloak` is refused with a `403` and nothing is forwarded for it. Left empty, sign-in is unchanged.

When `SKYCLOAK_BROKER_MODE` is `true` as well as `SKYCLOAK_BROKER_URL`, `/mcp` asks for the `sides` scope along with `openid profile email`, in the metadata document and the challenge (except while the realm is advertised, described below), and serves a token on each side it names. `managed_keycloak` is exchanged at the dashboard and gets the Managed Keycloak tools; `platform` is exchanged at `SKYCLOAK_PLATFORM_ENDPOINT` and gets the project tools, with write tools following the person's role and `--allow-writes`. A token that names both sides is exchanged on both, and one session lists the tools of both; each call runs on its own side's key, and no account link is made between the two. If one exchange fails, the session keeps the other side's tools and the failure is logged without the token; if both fail, the sign-in is refused. When the failed side was picked at sign-in and it did not answer (timeout, network error, `429` or `5xx`), the connect instructions and `get_workspace` say it could not be reached just now and to reconnect in a moment; the next request tries it again. A person in several Platform workspaces who named none keeps the Managed Keycloak tools and gets `skycloak_list_project_workspaces`, which lists them; the connect instructions say to pick one with `?workspace=<id>`. A workspace named that way belongs to one side: once that side accepts it, the other side picks its workspace as if none was named. A token that names neither side gets a `403` saying so, and nothing is exchanged for it. The server refuses to start with the mode on and no broker or no `SKYCLOAK_DASHBOARD_URL`, together with `SKYCLOAK_CONSOLE_ISSUER`, or when the setting is not `true` or `false`. A project exchange that fails before answering is logged with `project_host`, a dashboard one with `dashboard_host`. Unset or false, `/mcp` is as described above, and `/platform` is never affected.

When `SKYCLOAK_TRUST_REALM_ISSUER` is `true` as well as `SKYCLOAK_BROKER_URL`, tokens of the realm issuer are accepted beside the broker's, so people signed in either way keep working. A realm token is checked as it is without a broker, may name the issuer with or without a trailing slash, and is served Managed Keycloak only; a token of any other issuer gets a `401`. With `SKYCLOAK_ADVERTISE_REALM_ISSUER` also `true`, the metadata names the realm instead of the broker while both stay trusted; unset it to name the broker again. The realm can be advertised with `SKYCLOAK_BROKER_MODE` on: the metadata and the challenge then leave out the `sides` scope, realm sign-ins get Managed Keycloak only, and broker tokens are checked and served by side as before. Each setting needs a broker and a realm issuer, and the second needs the first. The server refuses to start on a value that is not `true` or `false`, or when the realm issuer is the same address as `SKYCLOAK_BROKER_URL` (trailing slashes aside). The earlier names `SKYCLOAK_TRUST_HUB_ISSUER` and `SKYCLOAK_ADVERTISE_HUB_ISSUER` are still read; when both names of a setting are set, the `REALM` one wins.

When `SKYCLOAK_CONSOLE_ISSUER` is set, `/mcp` and its metadata document name that issuer as the only authorization server, in place of the realm and any broker. A token is accepted only if it was signed with the issuer's key set (RS256), has not expired, has an issued-at time that is not in the future, was issued by that issuer and for the server address (`SKYCLOAK_PUBLIC_URL`, with or without `/mcp`), carries a subject, and names a key id that is in the key set; other signing algorithms are refused. A token must also carry an `mk_org` claim naming a Managed Keycloak organization, or it gets a `403`; the organization is passed to the session-key exchange so the key is bound to it, and the Managed Keycloak tools are registered only for such a token. Tokens from the earlier sign-in connect again after one new sign-in once the setting is on, and the setting is the way back. A token that passes every check is sent to the dashboard's session-key exchange, which must be set to accept tokens of this issuer; if it refuses one, the client gets a `401` with the challenge. It is checked without calling anyone once the keys are held. Tokens from the earlier sign-in, and any token that fails a check, get a `401` with the challenge. API keys are served as before. The server refuses to start with this setting and no public URL, or with an issuer that is not https (plain http only for a loopback host). Left empty, sign-in is unchanged.

A second signed-in address, `/platform`, serves the project, app and sign-in tools below to a person who signs in with no key. It exists only when `SKYCLOAK_PLATFORM_ISSUER` is set; unset, `/platform` and its metadata answer `404` and `/mcp` is unchanged. A request with no token gets a `401` whose challenge names `/.well-known/oauth-protected-resource/platform`, a document that lists `SKYCLOAK_PLATFORM_ISSUER` as its only authorization server. Unless the live token check described below is on, the token is checked without calling anyone once the issuer's keys are held: its signature against the issuer's key set, its issuer, its audience (`SKYCLOAK_PLATFORM_AUDIENCE`, or `<SKYCLOAK_PUBLIC_URL>/platform` when that is unset) and its expiry. A token that fails any check, a token of the `/mcp` realm and any API key get a `401` with the challenge, and a token of this issuer is refused on `/mcp`. The server then calls `POST /exchange/session-key` at `SKYCLOAK_PLATFORM_ENDPOINT` with the token, keeps the session key it returns until its `expires_at`, and serves the tools with it; write tools need `--allow-writes` and a role that may write, so a role that only reads sees the read tools. A person in several workspaces adds `?workspace=<id>` to the address, which is passed on; without it they get a `400` that lists the workspaces. An email with no workspace gets a `403`, and a tool call the person's role does not allow says an admin must do it.

When `SKYCLOAK_LIVE_TOKEN_CHECK` is `true`, the server also asks a token's issuer, at its userinfo endpoint and at most once a minute per token, that the token is still live before it serves a cached session. Without it a token is trusted until it expires. Only a `401` with a `Bearer` or `DPoP` challenge that refuses the token means the sign-in has ended: the caller then gets the same `401` and challenge as for any refused token, and the session key held for that sign-in is dropped. For a token past its own expiry it means only that the token expired: the caller gets the `401` too, and the key is kept for the token it is refreshed to. Any other answer, a `401` without such a challenge, a redirect or no answer within a second says nothing about the token: the last confirmation counts for 5 minutes, and after that, or for a token never confirmed, the caller gets a `503` with `Retry-After` and not a `401`. One answer is told apart: an endpoint that refuses the token for want of a scope (`403` with `error="insufficient_scope"`), as an OpenID provider does when `openid` was not granted. The caller then gets a `403` whose challenge carries that error and asks for `openid`, so the client can sign in again with it. If the token of that new sign-in is refused for a scope too, the caller gets the `503` instead of another challenge until 10 minutes after the first one, and a token that already names `openid` gets the `503` at once, since signing in again would change nothing. The check covers every sign-in on `/mcp` and `/platform`; API keys have no issuer to ask. The endpoint comes from the issuer's own metadata and must be on the issuer's scheme, host and port; if it is not, no token is sent and sign-ins get the `503`. An issuer that names no userinfo endpoint is not asked, and its tokens are served as without the check. While there is no endpoint, or it is refused or does not answer, the metadata is read again once a minute, so a corrected address is used without a restart. Each replica asks on its own, so allow for one request a minute per token and replica in the issuer's rate limits.

`OPENAI_APPS_CHALLENGE_TOKEN` serves OpenAI's plugin-directory domain verification
token at `/.well-known/openai-apps-challenge`, as plain text and nothing else. Unset,
the route is not registered and the path 404s.

Startup logs one line with the wiring it resolved (`oauth=`, `issuer=`, `dashboard=`, `public_url=`, `endpoint=`, `allow_writes=`), so a misconfigured deployment can be spotted without a redeploy. Every request refused on the OAuth path logs one line naming the stage that failed (`verify`, `live`, `exchange` or `scopes`), the status the caller got, and the underlying error. A verification failure adds the check that rejected the token (`expired`, `wrong_issuer`, `bad_signature`, `unknown_key_id`, `wrong_token_type`, `no_openid_scope`, and so on); an exchange failure adds the dashboard's status and the host called. The caller appears as the token's subject once it is verified, and never as a credential: the access token, the `Authorization` header and the minted API key are never logged.

## What the server sends to the Skycloak API

The hosted server and the local binary send the same headers to the Skycloak API (`SKYCLOAK_ENDPOINT`):

| Header | Value | Why |
|---|---|---|
| `API-Key` | your API key or the session's minted key | authenticates the request |
| `API-Version` | `SKYCLOAK_API_VERSION` | pins the API contract the server was built against |
| `User-Agent` | `skycloak-mcp/<version>` | identifies the client |
| `X-MCP-Tool` | the tool's registered name, for example `skycloak_list_realms` | says which tool made the request |
| `X-MCP-Call-Id` | a random UUID made once per tool call | groups every request of one call |

`X-MCP-Tool` and `X-MCP-Call-Id` are sent only on requests made while serving a tool call. One call can make several requests, once per cluster when `cluster_id` is omitted and again when a `429` or `5xx` is retried, and they all share the call's ID. Skycloak uses the pair to count how often each tool is used, which tells us which tools to improve, document or retire. They carry no arguments, results or anything about you beyond what the API key already identifies, and they go only to the Skycloak API, never to your Keycloak clusters or anywhere else. Requests made outside a tool call, such as signing in and minting API keys, carry neither.

## Configuration

| Env var | Default |
|---|---|
| `SKYCLOAK_API_KEY` | none (optional for stdio; HTTP clients provide `API-Key` headers instead) |
| `SKYCLOAK_ENDPOINT` | `https://api.skycloak.io` |
| `SKYCLOAK_API_VERSION` | current API version |
| `SKYCLOAK_ISSUER` | `https://login.app.skycloak.io/realms/skycloak` (CLI sign-in, and the authorization server the HTTP transport verifies tokens against) |
| `SKYCLOAK_CLIENT_ID` | `skycloak-mcp` (CLI device flow only) |
| `SKYCLOAK_DASHBOARD_URL` | `https://app.skycloak.io` (mints CLI keys and HTTP session keys) |
| `SKYCLOAK_PUBLIC_URL` | none (derived from each request; set it when the ingress rewrites `Host`) |
| `SKYCLOAK_BROKER_URL` | none (when set, the one authorization server the metadata names and tokens are verified against; tokens must be issued for the server address and carry a `sides` claim covering Managed Keycloak) |
| `SKYCLOAK_BROKER_MODE` | off (http only: `true`, with `SKYCLOAK_BROKER_URL`, asks for the `sides` scope on `/mcp` and serves each side a token names; a token naming no side gets a `403`) |
| `SKYCLOAK_TRUST_REALM_ISSUER` | off (http only: `true`, with `SKYCLOAK_BROKER_URL`, also accepts tokens of the realm issuer, served Managed Keycloak only. The earlier name `SKYCLOAK_TRUST_HUB_ISSUER` is still read) |
| `SKYCLOAK_ADVERTISE_REALM_ISSUER` | off (http only: `true`, with `SKYCLOAK_TRUST_REALM_ISSUER`, makes the metadata name the realm instead of the broker. The earlier name `SKYCLOAK_ADVERTISE_HUB_ISSUER` is still read) |
| `SKYCLOAK_LIVE_TOKEN_CHECK` | off (http only: `true` asks a token's issuer, at most once a minute, that the token is still live before a cached session is served. Issuers that name no userinfo endpoint are not asked, but their metadata is read again once a minute) |
| `SKYCLOAK_PLATFORM_ENDPOINT` | stdio: none (with `SKYCLOAK_PLATFORM_API_KEY`, turns on the project, app and sign-in tools below). http: `https://api.skycloak.io`, with no path, where callers holding an `sk_plt_` key are served from and logged at startup. Must be https, plain http only for localhost, 127.0.0.1 or an in-cluster service (a host ending in `.svc.cluster.local`) |
| `SKYCLOAK_CONSOLE_ISSUER` | none (http only: when set, the one authorization server `/mcp` names and the issuer its tokens are verified against; tokens must be issued for the server address. Needs `SKYCLOAK_PUBLIC_URL`) |
| `SKYCLOAK_CONSOLE_URL` | none (also the `--console-url` flag: the address of the console, such as `https://console.example.test`. When set, `skycloak_preview_look` returns a link to the project's Look tab in it. A trailing slash is ignored. Must be an absolute http or https address with no query or fragment, or the server stops at startup. Empty adds no link) |
| `SKYCLOAK_PLATFORM_ISSUER` | none (http only: turns on the signed-in `/platform` address and is the one authorization server its metadata names. Must be https, plain http only for a loopback host. Needs `SKYCLOAK_PUBLIC_URL` or `SKYCLOAK_PLATFORM_AUDIENCE`) |
| `SKYCLOAK_PLATFORM_AUDIENCE` | `<SKYCLOAK_PUBLIC_URL>/platform` (the `aud` a token on `/platform` must carry; set it to the audience the exchange checks) |
| `SKYCLOAK_PLATFORM_SCOPES` | none (space separated scopes that `/platform` names in its challenge and metadata. The issuer's tokens need no `openid` scope there, unless `SKYCLOAK_LIVE_TOKEN_CHECK` is on and the issuer's userinfo endpoint needs it: then include `openid`, or each new sign-in is refused once and has to be done twice) |
| `SKYCLOAK_PLATFORM_API_KEY` | none (stdio only: a project API key, `sk_plt_...`; any other kind of key is refused at startup. The http transport never reads it) |
| `OPENAI_APPS_CHALLENGE_TOKEN` | Serves OpenAI's plugin-directory verification token at `/.well-known/openai-apps-challenge`. Unset, that path 404s. |

### Project, app and sign-in tools

A second, opt-in group of tools manages projects, their apps and their sign-in providers. It is registered on stdio only when `SKYCLOAK_PLATFORM_ENDPOINT` and `SKYCLOAK_PLATFORM_API_KEY` are both set. With neither set nothing changes; setting only one stops the server with an error naming the missing one. The key is sent as a bearer token and never logged.

On the http transport nothing is configured per server: a caller presenting an `sk_plt_` key, as `Authorization: Bearer` or `API-Key`, is shown these tools, calls the endpoint above with that same key, and sees no Managed Keycloak tool. `sk_sc_` keys, realm access tokens and any other credential are served exactly as before, and are never shown these tools. Write tools still need `--allow-writes`. The `workspace` query parameter is ignored for an `sk_plt_` key, which names its own workspace.

| Tool | What it does | Needs `--allow-writes` |
|---|---|---|
| `skycloak_list_projects` | lists the projects the key can see | no |
| `skycloak_get_project` | returns a project's sign-in address and token issuer | no |
| `skycloak_list_regions` | lists the regions a project can be created in, each with its name and the country its data is kept in | no |
| `skycloak_create_project` | creates a project from a name and a region code from `skycloak_list_regions` (which cannot change later) | yes |
| `skycloak_list_project_apps` | lists a project's apps | no |
| `skycloak_create_app` | adds an app from a name, a type (`confidential` or `public`) and redirect URIs (and optionally post-logout redirect URIs), and prints a connection template with the issuer, client ID and redirect URIs; a confidential app's client secret is shown once | yes |
| `skycloak_update_app` | changes an app's redirect URIs, post-logout redirect URIs or both; a list left out stays as it is | yes |
| `skycloak_list_providers` | lists a project's sign-in providers; client secrets are never shown | no |
| `skycloak_add_provider` | adds a sign-in provider of any kind: `oidc`, `google`, `microsoft` or `github`, set with `kind`. Takes the OAuth client ID and secret made at the provider (`oidc` also needs a `name` and an `issuer`) and returns the callback address to register there; or, for `google` and `github` on a development project, `use_dev_keys` with no provider console step and no callback address. With `microsoft`, people of every organization may sign in unless `directory_id` names the one directory whose people may | yes |
| `skycloak_add_google_provider` | deprecated: use `skycloak_add_provider` with `kind` `google`; it goes in the following release. Adds Google sign-in with Skycloak dev keys by default (no client ID or secret, no Google console step, development projects only); give both `client_id` and `client_secret` made at Google to use your own keys instead, which returns the callback address to register there | yes |
| `skycloak_add_github_provider` | adds GitHub sign-in the same way: Skycloak dev keys by default (development projects only), or your own `client_id` and `client_secret` made at GitHub, which returns the callback address to register there; giving only one is refused and the secret is never shown | yes |
| `skycloak_delete_provider` | deletes a sign-in provider; needs `confirm=true` | yes |
| `skycloak_get_broker_setting` | reads whether the project's broker is on: on, the sign-in page asks for an email first and follows the project's rules; off, it is the password sign-in page | no |
| `skycloak_set_broker_setting` | turns the broker on or off; any provider's button shows either way | yes |
| `skycloak_get_link_options` | reads whether the project's sign-in page shows its Forgot password link and its passkey recovery link; both are on by default | no |
| `skycloak_set_link_options` | shows or hides either link; one left out keeps its value. A hidden link still works at its address, so this is not a security setting | yes |
| `skycloak_list_user_sessions` | lists a user's live sessions: device, browser, operating system, sign-in address (when the caller may manage the project's users), city and country, sign-in method, start and last active times, the apps in it, and a marker on the most recently active one; no token is returned | no |
| `skycloak_list_project_sessions` | lists a page of a project's live sessions with the total, the number of people and the countries; filters by sign-in method, country and part of an email address | no |
| `skycloak_end_user_session` | ends one session of a user and its refresh tokens at once; needs `confirm=true` | yes |
| `skycloak_sign_out_user_everywhere` | ends every session and token of a user, who can sign in again; needs `confirm=true` | yes |
| `skycloak_get_look` | reads the live look of the project's hosted sign-in page and emails: colors, font, layout, corners, product name, links, badge, logo and dark logo, and the contrast of the logo the dark page shows | no |
| `skycloak_get_look_background_image` | reads the draft's background image: type, size and dimensions | no |
| `skycloak_get_look_draft` | reads the look draft, how many fields differ from the live look, its light and dark colors and how well they read, and the contrast of the logo the dark page shows | no |
| `skycloak_list_look_changes` | lists each draft field that differs from the live look, with both values | no |
| `skycloak_list_look_presets` | lists the presets a draft can start from: `classic`, `ink`, `paper`, `lagoon` and `bloom` | no |
| `skycloak_match_look` | reads a website you give (https only) and suggests a logo, colors and a bundled font for the project, naming any part the site did not give; nothing is saved and the draft does not change, and a project may match 10 times an hour | no |
| `skycloak_set_look_image` | sets the live logo, square logo icon or favicon for light or dark mode from a base64-encoded PNG, JPEG or SVG of at most 512 KB. Needs `confirm=true` | yes |
| `skycloak_remove_look_image` | removes the live logo, square logo icon or favicon for light or dark mode. Needs `confirm=true` | yes |
| `skycloak_save_look_draft` | changes draft fields (brand color, accent, background and text colors, font, layout, corners, product name, links, badge) and keeps the rest. Set `logo_position` to `inside` (default) or `outside` to place the logo in the card or above it. `show_badge` false asks to hide the badge and the answer holds the value the server kept | yes |
| `skycloak_upload_look_background_image` | sets the draft's background image from base64 bytes of a PNG or JPEG of at most 2 MB; shown by the split and full layouts once the draft is published | yes |
| `skycloak_delete_look_background_image` | takes the background image out of the draft, so publishing removes the live one too | yes |
| `skycloak_revert_look_field` | sets one draft field back to its live value | yes |
| `skycloak_discard_look_draft` | drops the draft, so it is the live look again | yes |
| `skycloak_apply_look_preset` | writes a preset's colors and font into the draft | yes |
| `skycloak_preview_look` | returns a link to the project's Look tab in the console (when a console address is set), a signed draft preview link for the target with its expiry (read-only, shareable, works for 15 minutes), and a one-line summary of the draft: draft or live, layout and contrast result; no HTML, saves nothing | yes |
| `skycloak_publish_look` | makes the draft the live look at once; needs `confirm=true`, given only after the person agrees | yes |
| `skycloak_restore_previous_look` | puts back the look that was live before the last change; needs `confirm=true` | yes |
| `skycloak_remove_project_logo` | removes the project's logo at once, so the hosted pages and emails show the product name or nothing; the stored file is kept; leaves the draft alone; needs `confirm=true`, given only after the person agrees | yes |

Every create, add, delete and set tool is registered only when the server starts with `--allow-writes`; without it the group is read-only.

Setting or removing a logo, logo icon or favicon takes effect at once and leaves the draft alone. The dark logo shows on the hosted sign-in pages only; emails keep the logo. Draft changes take effect only after `skycloak_publish_look`, which asks for the person's go-ahead as `confirm=true`.

Setup for Claude Code and Cursor, and the order to use these tools in, is in [docs/sign-in-setup.md](docs/sign-in-setup.md).

An example flow, asking the assistant in plain words:

1. "Create a project called `acme` in `us`." (`skycloak_create_project`)
2. "Create a confidential app `web` in it with redirect URI `https://app.example.com/callback`." (`skycloak_create_app`; keep the client secret it shows, it is not shown again)
3. To use your own Google OAuth client, create one in the Google Cloud console, then: "Add Google to the project with client ID `...` and secret `...`." (`skycloak_add_provider` with `kind` `google`; `github`, `microsoft` and `oidc` work the same way). Register the callback address it returns, `https://<project sign-in host>/broker/callback`, as an authorized redirect URI at Google. Each custom domain that serves sign-in needs its own entry. The Google button then shows on the project's sign-in page whether the broker setting is on or off, so no setting change is needed; open a sign-in from the app to see it. If it does not show, check that `skycloak_list_providers` lists the Google provider. To try Google sign-in on a development project first, skip the console: "Add Google to the project with dev keys." (`use_dev_keys`, on `google` or `github`, with no client ID or secret). No redirect URI needs registering. Giving only one of the two is refused, and production projects refuse dev keys and use their own.
4. Put the connection template from step 2 (`OIDC_ISSUER`, `OIDC_CLIENT_ID` and `OIDC_REDIRECT_URI`) and the client secret into your app's OIDC settings. Only `skycloak_create_app` prints the full template; later, `skycloak_get_project` returns the issuer and `skycloak_list_project_apps` the client ID.

Commands: `init` (browser sign-in), `run` (serve), `logout` (remove the stored key). `init` accepts `--workspace <id>`, `--allow-writes`, `--allow-credentials`, and `--ttl-days` (default 90).

| Flag | Default | Description |
|---|---|---|
| `--transport` | `stdio` | `stdio` or `http` |
| `--http-addr` | `:8080` | listen address for the HTTP transport |
| `--allow-writes` | `false` | enable mutating tools for stdio and permit HTTP sessions with `readonly=false` to register write tools |

## Development

```bash
make build      # build the server binary
make test       # unit tests
make run        # run on stdio for local testing
make inspector  # MCP Inspector against the local binary
make lint       # golangci-lint
make generate   # regenerate the API clients from their OpenAPI specs
```

The API client under `internal/apiclient` is generated from the Skycloak OpenAPI
specification with [oapi-codegen](https://github.com/oapi-codegen/oapi-codegen).

## Keeping in sync with the API

The client in `internal/apiclient` is generated from `internal/apiclient/openapi.yaml` with [oapi-codegen](https://github.com/oapi-codegen/oapi-codegen); run `make generate` to refresh it. CI fails if the committed generated code drifts from the spec. Its requests are retried on `429`/`5xx` with `Retry-After`-aware backoff.

The Platform client in `internal/platformclient` is generated the same way from `internal/platformclient/openapi.yaml`, a trimmed copy of the Platform API spec that keeps only the operations listed in `internal/platformclient/trimspec/operations.txt` and the components they use. To widen it, add an `operationId` there and run `make platform-spec PLATFORM_SPEC=<full openapi.yaml>`. The Platform client does not retry.

## Distribution

Released as GitHub binaries and a `ghcr.io/sky-cloak/skycloak-mcp` container image on each tag, and published to the [MCP Registry](https://registry.modelcontextprotocol.io) as `io.skycloak/skycloak-mcp`. Most people do not need either: the hosted server needs no install.

### Plugin bundles

[`plugins/skycloak/`](plugins/skycloak/) is one folder that serves two clients: `.antigravity-plugin/plugin.json` with `mcp_config.json` for Antigravity, and `.claude-plugin/plugin.json` for Claude. Both point at the hosted server and ship the four skills, which are byte-for-byte copies of `internal/tools/skills/` because an installer receives only that folder.

The [`plugin.json`](plugin.json) and [`mcp.json`](mcp.json) at the repository root are the [Agent Plugins v1.0.0](https://agent-plugins.org) manifest that GitHub's [awesome-copilot](https://github.com/github/awesome-copilot) marketplace reads. That format allows no logo field, so the listing logo is carried under `extensions["com.github.copilot"]`.

The `version` field in those manifests, and in [`.grok-plugin/plugin.json`](.grok-plugin/plugin.json) and [`gemini-extension.json`](gemini-extension.json), is set from the release tag by CI, because the directory listings track `main`. The [directory updates section](plugins/skycloak/README.md#directory-updates) of the plugin README describes it.

## Security

Please report vulnerabilities privately. See [SECURITY.md](./SECURITY.md).

## Contributors

Built at [Skycloak](https://skycloak.io) by Guilliano Molaire, Neville Omangi and Aphilas. The repository history was
squashed when it was opened up, so the commit log does not reflect who wrote what.

## License

[Apache-2.0](./LICENSE). The OpenAPI description in `internal/apiclient/openapi.yaml` is generated from the Skycloak
platform API and is (c) Skycloak; it is included here so the client can be generated and verified. See [NOTICE](./NOTICE).
