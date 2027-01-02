# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project adheres
to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- The look tools read and set `show_badge`. `skycloak_get_look` and `skycloak_get_look_draft` return `show_badge` (the value the pages show) and the read-only `may_remove_badge`, and `skycloak_save_look_draft` takes `show_badge`. When the server keeps the badge on after `false` is asked, the answer carries `true` and says so. `skycloak_revert_look_field` accepts `showBadge`.
- `SKYCLOAK_LIVE_TOKEN_CHECK` checks with the token issuer's userinfo endpoint, at most once a minute, that a token is still live before serving a cached session. It is off by default. A token the issuer refuses with a `401` and a `Bearer` or `DPoP` challenge gets the sign-in challenge and its session key is dropped; a token that only expired keeps the key for the token it is refreshed to. While the issuer does not answer, the last confirmation counts for 5 minutes, then calls get a `503`. When the issuer needs the `openid` scope to answer and the token lacks it, calls get a `403` with an `insufficient_scope` challenge that asks for it and for the scopes the token has. If the token of the next sign-in is refused for a scope too, calls get a `503` instead of another challenge for 10 minutes. Issuers that name no userinfo endpoint are not asked. While an issuer names none, or one that cannot be used or does not answer, its metadata is read again once a minute.
- The look tools report how well a project's logo reads on the dark sign-in page. The live look and the draft carry `dark_page_logo_contrast` next to `logo_url` and `logo_dark_url`: the ratio, the minimum and whether it passes, for the dark logo when there is one and the logo otherwise. It is left out when there is no logo or its colors cannot be worked out. `skycloak_set_look_image` and `skycloak_remove_look_image` return it too, so a new `logo_dark` is checked in the same call.
- `skycloak_add_provider` adds a sign-in provider of any kind the API lists (`oidc`, `google`, `microsoft`, `github`), chosen with the required `kind`. A provider with its own keys takes `client_id` and `client_secret`, and `oidc` also takes a `name` and an `issuer`; the result has the callback address to register at the provider, with the note about custom domains. With `microsoft`, people of every organization may sign in unless `directory_id` names the one directory whose people may, and `skycloak_list_providers` returns that ID too. `use_dev_keys` works on `google` and `github` of a development project with no keys, and the result then has no callback address and says nothing needs registering. A kind without dev keys, dev keys with a client ID or secret, a field missing for the kind, an issuer on a kind that fixes its own, and a `directory_id` on a kind other than `microsoft` are refused before any API call, naming the field. An API refusal shows its status, code and message, and the client secret never appears in the output. A test compares the accepted kinds with the project API spec. It needs `--allow-writes`.

### Deprecated
- `skycloak_add_google_provider` is deprecated in favour of `skycloak_add_provider` with `kind` `google`. It keeps its inputs and output fields and runs the same code, and it goes in the following release.

### Changed
- With a key whose scopes are known, each Managed Keycloak tool is listed when the key holds the scopes that tool needs, prompts and skills are listed when every tool they name is, and a refused listing of clusters or realms says which scope it needs and what to pass instead.
- `skycloak_set_look_image` and `skycloak_remove_look_image`, given `logo_dark` without `confirm=true`, no longer say that emails would change: the dark logo shows on the hosted sign-in pages only, and emails keep the logo.
- The plugin bundle names its icon only in the Claude manifest, as the Claude plugin directory requires. The Antigravity manifest no longer sets a logo.

### Fixed
- `skycloak_update_cluster_security` keeps the stored `form_rpm`, `authorization_rpm` and `excluded_realms` when a `login_protection` leaves them out, and sends a limit of 0 or below to the API, which refuses it, instead of dropping it.
- In broker mode, `/mcp` serves a sign-in that names both sides again, with the tools of both. 0.40.0 refused it with `403`.
- On the hosted server, a signed-in client no longer keeps failing when the API refuses its Managed Keycloak session key before it lapses. The key is dropped, one new key is asked for with the client's own sign-in, and the refused call is repeated once. If no new key is given, it is for another workspace, or it is refused too, the client gets the `401` as before.

## [0.40.0] - 2026-12-23

Releases `0.22.0` to `0.39.0` were tagged on main without changelog sections of
their own, so the entries below cover changes since `0.21.0` through `0.40.0`,
including cluster private link, cluster public access, and realm `frontend_url`
support.

### Added
- `skycloak_list_regions` lists the regions a project can be created in, each with its name and data country. The `region` of `skycloak_create_project` is now checked against that list from the API, so a region the API adds works with no change here, and a region it does not offer is refused with the codes it does.
- `skycloak_get_cluster_public_access` and `skycloak_set_cluster_public_access`,
  covering the `public_access` field of `GET`/`PATCH /clusters/{cluster_id}`.
  The read tool reports whether the cluster's public hostname is served or the
  cluster is reachable only through its private link hostname. The write tool
  turns it on or off and sends nothing else, so the cluster's other settings
  are untouched; turning it off needs `confirm=true`. The API's refusals come
  back as tool errors with its status and message: `403` when the plan has no
  private networking, `422` when the cluster's site has no Azure private link,
  and `409` unless private link is enabled and ready on the cluster. The tools
  use the `clusters:read` and `clusters:write` scopes.
- A sign-in can be limited to one workspace per product, picked when signing in. The token then carries a `workspaces` claim and the server asks each product for that workspace only: `?workspace=<id>` naming another one is refused with a message to sign in again to switch, the connect instructions and `skycloak_get_workspace` name the picked workspace, a product with no pick is left out, and a claim that is not an object of workspace IDs is refused with `401`, as is the claim on a token from a sign-in that never picks, and a session key answered for any workspace other than the pick is never used. Two connections of one person with different picks never share a session key or a tool list. A token without the claim behaves as before.
- A sign-in with both products whose person belongs to several project workspaces, and who named none, gets `skycloak_list_project_workspaces` and connect instructions that say to pick one with `?workspace=<id>`. Before, the project tools were missing with no explanation. Naming a workspace of one product no longer drops the other product's tools.
- `skycloak_revert_recipe` restores Passkeys or MFA settings with `confirm=true`. A refused revert lists the settings it would overwrite and whether it would use defaults. Retry with `force=true` only after the person approves those changes.
- `skycloak_set_look_image` and `skycloak_remove_look_image` set or clear one image of a project's live look: the logo, the square logo icon or the favicon, each for light or dark mode. A file is a PNG, JPEG or SVG of at most 512 KB, sent as base64. Dark mode falls back to the light image, the logo icon to the logo and the favicon to the logo icon. Both take effect at once, leave the look draft alone, need `confirm=true` given only after the person agrees, and need `--allow-writes`.
- `skycloak_preview_look` also returns a signed draft preview link for the target asked for, as text and as `draft_preview_url` and `draft_preview_expires_at`, next to the one Look tab link it already returns. The link shows the draft read-only, needs no sign-in, can be shared, and works for 15 minutes. If the link cannot be made, the rest of the answer is unchanged and says so. The API client is regenerated for the preview-link operation.
- `skycloak_list_cluster_extensions` returns the build's error line beside a failed extension: an `error` field in the structured result and an indented `error:` line under the extension in the text, both folded onto one line and cut to 500 characters. Install and upgrade results share the shape and carry the field when the API sets it. The API client is regenerated for the new field.
- `skycloak_get_security_logs` takes `offset`, `start_time` and `end_time` (RFC 3339) and passes them to the API, and `limit` may be up to 1000. The result carries `has_more` and `next_offset`, and the tool description tells agents to page with `offset` to read a full range. A start or end time that is not RFC 3339 is refused rather than dropped.
- The HTTP transport can trust a second token issuer. With `SKYCLOAK_BROKER_URL` set, `SKYCLOAK_TRUST_REALM_ISSUER=true` also accepts tokens of the realm issuer (Managed Keycloak only), and `SKYCLOAK_ADVERTISE_REALM_ISSUER=true` makes the metadata name the realm instead of the broker while both stay trusted. Tokens of any other issuer get a `401`. Both are off by default.
- `skycloak_preview_cluster_upgrade_path`, `skycloak_start_cluster_upgrade_path`, `skycloak_get_cluster_upgrade_path_status` and `skycloak_cancel_cluster_upgrade_path` run a stepwise upgrade to a target Keycloak version: preview lists every step and blocker and starts nothing, start takes `timing` (`now` or `maintenance_window`) and returns the path ID and steps, status reads the path and each step, and cancel needs `confirm=true`. `force` accepts breaking changes and major version jumps and is refused unless `confirm=true` comes with it. The `keycloak-upgrade-readiness` skill now uses them for multi-version upgrades: preview, then start, then follow the path.
- `skycloak_list_user_sessions` and `skycloak_list_project_sessions` list live sessions: device, browser, operating system, sign-in address (only when the caller may manage the project's users), city and country, sign-in method, start and last active times, the apps in the session, and a marker on the most recently active one. The project list is paged, with the total, the number of people and the countries, and filters by sign-in method, country and part of an email address. No token is returned.
- `skycloak_end_user_session` ends one session of a user and its refresh tokens at once, and `skycloak_sign_out_user_everywhere` ends every session and token of a user. Both need `--allow-writes` and do nothing unless `confirm=true`.
- `skycloak_get_security_logs` entries now carry the request context when the API has it: `client_id`, `user_agent`, `referer` (no query or fragment), `origin`, `forwarded_for`, a `has_*` flag for each of the `AUTH_SESSION_ID`, `KEYCLOAK_SESSION`, `KEYCLOAK_IDENTITY` and `KC_RESTART` cookies (values are never stored), `keycloak_status` (absent when the edge blocked the request), `asn` and `asn_org`. A field the API did not record stays out of the entry rather than reading as false or zero. The API client is regenerated for the new fields.
- `skycloak_get_cluster_security` returns `rate_limiting.trusted_ips_or_cidrs` and `skycloak_update_cluster_security` sets it: up to 20 IPv4 or IPv6 addresses and CIDRs (IPv4 `/16` or narrower, IPv6 `/32` or narrower, no repeats) whose requests skip every rate limit, including the global ceiling. A given list replaces the stored one, an empty list clears it, and leaving it out keeps it. It is part of Advanced Rate Limiting, so the API refuses with `402` when the plan has no rate limiting feature. The API client is regenerated for the new field.
- `skycloak_get_cluster_security` returns `waf.exclusions` and `skycloak_update_cluster_security` sets it: `paths` with `path_match_type` (`prefix`, the default, or `pattern`, where `*` matches exactly one path segment, everything else is literal and the pattern must match the whole request path), `rules` (rule IDs, optionally limited to paths, each with its own `match_type`) and the new `targets`, which switch rule IDs off for one named parameter, cookie or header only (`target` is `ARGS`, `ARGS_GET`, `ARGS_POST`, `REQUEST_COOKIES`, `REQUEST_COOKIES_NAMES` or `REQUEST_HEADERS`, `name` is matched literally, `paths` are optional). A `waf` or `exclusions` that leaves a field out keeps its stored value, a given list replaces the stored one in full and `[]` clears it. The summary counts the stored paths, rules and targets. A `waf` update no longer drops stored exclusions it did not mention.
- `skycloak_get_cluster_security` returns `rate_limiting.login_protection` and `skycloak_update_cluster_security` sets it: `enabled`, `form_rpm` (default 20 per client IP for each of the sign-in, sign-up and reset forms), `authorization_rpm` (default 120 per client IP) and `excluded_realms`. It is part of Advanced Rate Limiting, off until turned on, and enforced only while rate limiting is on. A `rate_limiting` that leaves it out keeps the stored setting.
- `skycloak_get_cluster_security` now returns `ip_access_control.enabled` and `ip_access_control.deny_ips_or_cidrs`, and its summary says whether IP access control is on and how many deny entries are stored. `skycloak_update_cluster_security` accepts both: `enabled`, `path_rules` and `deny_ips_or_cidrs` are each optional and one left out keeps its stored value, a given list replaces the stored one in full, and `[]` clears the deny list. The deny list applies only while `enabled` is true.
- A docs page for adding sign-in to an app from Claude Code or Cursor: the setup for each (with the Cursor one-click link) and the order of the tools, from creating a project to the sign-in code prompt.
- `skycloak_add_github_provider` adds GitHub sign-in to a project the same way as Google: Skycloak dev keys by default, or your own `client_id` and `client_secret` together. Giving only one is refused, the result says which keys are in use, and the secret is never shown.
- The `sign_in_code` prompt takes a framework (`nextjs` for the App Router, or `express`), a project and an app, and returns sign-in code for it: plain OpenID Connect with PKCE, no sign-in library, with the project's issuer, the app's client ID and one of its redirect URIs filled in and nothing left to replace. A confidential app's secret is read from `OIDC_CLIENT_SECRET` and never put in the text. It is offered wherever the project tools are, and an app that is not OIDC, has no redirect URI, or whose redirect URI has no plain path comes back as an error that says what to change.
- `skycloak_get_cluster_mtls` reads a cluster's mTLS domain choice, the domain in use, each realm's mTLS hostnames and the wildcard DNS record for a custom domain, and `skycloak_update_cluster_mtls` selects a verified custom domain, or the default domain with an empty `mtls_host`. A domain that is not verified (`422`) and a cluster without mTLS (`404`) come back as errors that say what to do. The update tool needs `--allow-writes`.
- `skycloak_match_look` takes a project and a website address and returns what the site suggests for the project's look: a logo (type and base64 file), colors (a primary, optional background and text, and up to 8 candidates), a bundled font, and the parts it did not give. Nothing is saved and the look draft is not changed. A site that cannot be read, or that gave nothing to suggest, comes back as an error that says nothing was changed. It is read-only, so it is offered without `--allow-writes`.
- `skycloak_get_look_background_image` reads a project's draft background image (type, size and dimensions), and `skycloak_upload_look_background_image` and `skycloak_delete_look_background_image` set it from base64 bytes of a PNG or JPEG of at most 2 MB, or take it out. Nothing is live until the draft is published; the split and full layouts need an image to publish. The write tools need `--allow-writes`.
- `SKYCLOAK_BROKER_MODE` turns on broker mode for `/mcp`, off by default and used with `SKYCLOAK_BROKER_URL`. The sign-in then asks for the `sides` scope along with the OpenID ones, and a token is served by the side it names: `managed_keycloak` goes to the dashboard session-key exchange and the Managed Keycloak tools, the other side to the project exchange and the project tools. A token that names both sides, or neither, gets a `403` that says so and nothing is exchanged for it. The other endpoints are unchanged, and with the setting off `/mcp` behaves as before. A value that is not true or false stops the server at startup.
- In broker mode a token that names both sides is now exchanged on both, and its session lists the tools of both sides, each call running on its own side's key. If one exchange fails the session keeps the other side's tools and logs the failure without the token; if both fail the sign-in is refused. Before this, such a token got a `403`. A token that names neither side still does.
- `skycloak_remove_project_logo` removes a project's logo and returns the live look. The hosted sign-in pages and new emails show the product name, or nothing, in its place; the stored file is kept and the look draft is not touched. A project with no logo is left as it is. It needs `confirm=true`, given only after the person agrees, and `--allow-writes`.
- `skycloak_get_link_options` and `skycloak_set_link_options` read and set whether a project's hosted sign-in page shows its Forgot password link and its passkey recovery link. A link left out keeps its value, every other sign-in setting stays as it is, and a hidden link still works at its address. Setting needs `--allow-writes`.
- `SKYCLOAK_CONSOLE_URL` and the `--console-url` flag set the address of the console, on stdio and http, empty by default. With it set, `skycloak_preview_look` returns a link to the project's Look tab in the console. A trailing slash is ignored, and an address that is not an absolute http or https address stops the server at startup.
- `skycloak_update_app` changes an existing project app's redirect URIs, post-logout redirect URIs or both. A list left out stays as it is. It needs `--allow-writes`.
- `skycloak_create_app` takes an optional `post_logout_redirect_uris` list and sends each address as given, so an app can be sent back to its own address after sign-out. `skycloak_list_project_apps` and `skycloak_create_app` show the post-logout addresses. An address must match exactly what the app sends at sign-out.
- `SKYCLOAK_CONSOLE_ISSUER` (http only) makes `/mcp` name that issuer as its only authorization server and verify its tokens the way the signed-in project path does: signature (RS256) against the issuer's key set, issuer, audience (the server address, with or without `/mcp`), expiry and issued-at time, offline once the keys are held, and only RS256 with a key id from the key set is accepted. A token without an `mk_org` claim gets a `403`, and the claim is sent with the session-key exchange so the key is bound to that organization. Until the dashboard's session-key exchange accepts console tokens, a token that passes every check gets a `503` with no challenge and is never sent to the exchange, so the setting stays off. Tokens from the earlier sign-in get a `401` with the challenge. Unset, sign-in is unchanged.
- Look tools for a project's hosted sign-in page and emails: `skycloak_get_look`, `skycloak_get_look_draft`, `skycloak_list_look_changes` and `skycloak_list_look_presets` read; `skycloak_save_look_draft`, `skycloak_revert_look_field`, `skycloak_discard_look_draft`, `skycloak_apply_look_preset` and `skycloak_preview_look` work on the draft; `skycloak_publish_look` and `skycloak_restore_previous_look` change the live look and need `confirm=true`. Nothing goes live until publish. The write tools need `--allow-writes`.
- Token verification finds an issuer's signing keys through its RFC 8414 authorization server metadata when it serves no OpenID configuration, so the configured issuer can name an authorization server that is not an OpenID provider. The protected resource metadata names that issuer, and tokens are still checked offline for signature (RS256), issuer, audience and expiry.
- The http transport tells an `sk_plt_` key from an `sk_sc_` key by its prefix. A caller with an `sk_plt_` key, as a bearer or `API-Key`, gets the project, app and sign-in tools against the configured project endpoint (default `https://api.skycloak.io`, logged at startup) using its own key, with write tools behind `--allow-writes`. Every other credential is served as before.

### Changed
- `SKYCLOAK_TRUST_HUB_ISSUER` and `SKYCLOAK_ADVERTISE_HUB_ISSUER` are now `SKYCLOAK_TRUST_REALM_ISSUER` and `SKYCLOAK_ADVERTISE_REALM_ISSUER`. The earlier names are still read, and the new name wins when both are set.
- The realm issuer can be advertised with `SKYCLOAK_BROKER_MODE` on. Before, the server refused to start. The metadata and the challenge then leave out the `sides` scope, and realm sign-ins get Managed Keycloak only.
- The server now refuses to start when the realm issuer and `SKYCLOAK_BROKER_URL` are the same address, trailing slashes aside.
- A trusted realm token is accepted when it names the issuer with a trailing slash that the configured value does not have.
- The README and listings now lead with Skycloak and describe what you can manage from any MCP client.
- The live look and the draft now include `logo_position`. Use `skycloak_save_look_draft` to set `logo_position` to `inside` (the default) or `outside` to show the logo inside the card or above it. To restore the live position, pass `logoPosition` to `skycloak_revert_look_field`.
- `skycloak_get_look` and the other tools that return the live look now also show the dark logo, the logo icon, the dark logo icon, the favicon and the dark favicon addresses, when set. `skycloak_list_look_presets` now also returns the colors each preset gives the page in light and dark mode.
- **Breaking:** the provider result field `oauth_id` is now `client_id` (`skycloak_list_providers`, `skycloak_add_google_provider`, `skycloak_add_github_provider`), and the session result field `oauth_ids` is now `client_ids` (`skycloak_list_user_sessions`, `skycloak_list_project_sessions`). Callers that read the old names must switch.
- `skycloak_add_google_provider` uses dev keys by default. Both `client_id` and `client_secret` are optional. Give both to use your own keys. Giving only one is refused, and the result says which keys are in use. Dev keys work on development projects and need no redirect URI registered at Google.
- The Google and GitHub provider tools trim surrounding whitespace from `client_id` and `client_secret` before checking which keys to use. Whitespace-only values count as omitted.
- `skycloak_update_cluster_security` and `skycloak_get_cluster_security` rate limiting now carry the endpoint limit `scope` (`per_ip`, the default, or `shared`). The tool schema says a limit's path is matched exactly without its query string, that `per_ip_rpm` is `0` (off) or at least `60`, and that changes take 1 to 2 minutes to apply. A `per_ip_rpm` of `0` is now sent as `0` instead of being left out.
- `skycloak_preview_look` now returns a link to the project's Look tab in the console and a one-line summary (draft or live, layout, contrast result), as text and as `console_url`, `status`, `change_count`, `layout`, `contrast` and `summary` fields, for every target. It no longer returns the page's HTML, so the `html` field is gone, and it no longer calls the render route. The link has no token in it and opens only for a person signed in to the console; with no console address set the result has the summary and no link.
- With `SKYCLOAK_CONSOLE_ISSUER` set, a console token that passes every check is now sent to the session-key exchange instead of getting a `503`. If the exchange refuses it, the client gets a `401` with the challenge.
- The hosted server runs stateless again, on `/mcp` and on the project sign-in path, so it is safe on many replicas and across releases. It issues no `Mcp-Session-Id`, ignores one a client still sends, and answers `GET` and `DELETE` with `405`. Each request is served the tools of its own grant, so a changed grant shows on the client's next `tools/list`; no `notifications/tools/list_changed` is sent. The per-session limits and their `503` are gone.
- Generated enum constant names in the project API client now carry their type name, such as `GrantTypeAuthorizationCode`, `ClientTypeConfidential`, `EnvironmentProduction` and `RegionUs`, because a look field value clashed with a type name.
- The hosted server gives the session-key exchange 3 seconds (was 15) and answers a failed exchange at once: 502 reading "Skycloak couldn't start your session, try again" when it hangs, is reset or fails upstream, and 401 with the `WWW-Authenticate` challenge when the exchange refuses the token. A failed exchange is still never cached, and each failure logs its stage and cause. Token verification and the exchange share a 4 second budget, and the limit on an issuer's signing key lookup is now 3 seconds (was 10), so a slow issuer is refused sooner on the existing sign-in too.
- Discovery of an issuer's signing keys now also checks that the metadata names the configured issuer and an https key set (plain http only for a loopback host), on the existing `/mcp` sign-in as well. An issuer that answered with a mismatched issuer or an http `jwks_uri` before is now refused. When no location answers, the error lists each one and why.
- The hosted project path accepts tokens with no `openid` scope and advertises the scopes configured for it (none when unset) instead of the OpenID ones.

### Fixed
- When a product picked at sign-in does not answer (timeout, network error, rate limit or server error) and the other one does, the connect instructions and `skycloak_get_workspace` say it could not be reached just now and to reconnect in a moment, instead of leaving its tools out without a word. The next request tries it again.
- On a connection that holds both products, `skycloak_get_workspace` and the connect instructions name both workspaces and say which tools act on which, instead of naming the Managed Keycloak one as the only one. The result adds `project_workspace`. A session holding only the project product offers the tool too, and one whose project workspace still has to be picked says so.
- A workspace named with `?workspace=<id>` is remembered for as long as the session uses it, rather than for ten minutes from the first request.
- After a refused project key is renewed, later requests that named no workspace reuse the new key instead of asking again and possibly getting another default workspace.
- `skycloak_get_security_logs` now lists every matched WAF rule ID and its variable when recorded, in both the structured result and the text summary. The summary now uses a hyphen before each log message. The tool description explains the default one-hour window and how to look back up to 90 days.
- `skycloak_get_cluster_security` and `skycloak_update_cluster_security` now count trusted entries in the rate limiting summary. The read tool describes the trusted list of addresses and CIDRs that skip every rate limit.
- `skycloak_add_github_provider` results now use GitHub's own terms: the dev keys result says no authorization callback URL needs registering, the conflict hint says to create an OAuth app, and the own-keys result asks for an authorization callback URL entry for each custom domain. The Google results keep redirect URI, OAuth client and redirect entry. The `skycloak_set_broker_setting` row in the README now says any provider's button shows whether the setting is on or off.
- The default API version is now generated from the version enum in the committed OpenAPI spec (`make generate` writes it), instead of being fixed in the server. `SKYCLOAK_API_VERSION` still overrides it on both transports.
- Console token verification now accepts only signing keys whose key id starts with `mcp-`. A token signed by any other key in the console's key set is refused with a `401` and the unknown key id reason, and the log never holds the token.
- After a person reconnects on the hosted project sign-in path, tool calls no longer fail with "the API key is invalid or revoked" until the cached key lapses. Session keys are cached per sign-in grant when the token carries a `grant_id`, on `/mcp` too, so a new grant never reuses the key of the one it replaced. Tokens without one are cached as before. When the API refuses a cached key with 401, the call drops it, exchanges its token again once and retries once; if that exchange is refused, the call says to reconnect.
- The server advertises the tools, prompts and resources capabilities, each with `listChanged`, again next to logging and the skills extension.

## [0.21.0] - 2026-11-30

### Added
- A second, opt-in API client and tool group on stdio, starting with `skycloak_list_projects`. It
  is off unless both of its environment variables are set (see Configuration in the README); a key
  of the wrong kind is refused at startup and never logged. Its client is generated from a trimmed
  spec, and API refusals reach the model as tool errors carrying the status, code and message.
- `skycloak_create_project` (a name and a region, us or eu) and `skycloak_get_project`, which
  return the project's sign-in address and token issuer.
- `skycloak_list_project_apps` and `skycloak_create_app` (a name, a type of confidential or public,
  and redirect URIs). Creating a confidential app returns its client secret once, with a note
  that it is not shown again. The result of `skycloak_create_app` includes a connection template with the issuer,
  client ID and redirect URIs.
- Google sign-in tools: `skycloak_add_google_provider` adds Google to a project with a client ID
  and secret and returns the callback address to register at Google, `skycloak_list_providers` and
  `skycloak_delete_provider` (needs `confirm=true`) manage a project's sign-in providers, and
  `skycloak_get_broker_setting` and `skycloak_set_broker_setting` read and set whether the
  project's broker is on (an email-first sign-in page that follows its rules) or off (the password
  sign-in page). The Google button shows on either page once the provider exists, so adding it
  needs no setting change. The add, delete and set tools need `--allow-writes`.
- The README describes the project, app and sign-in tools, with an example flow from a new project
  to Google sign-in.

### Fixed
- The Claude plugin manifest links the terms of service and its icon path, the MCP registry icon
  is repaired, and a release now sets the Gemini extension version to its tag as well.

## 0.10.0 to 0.20.0

These releases were tagged on main without a changelog section of their own, so their changes are
listed here together.

### Fixed
- `--allow-writes` keys now request `clusters:password-blacklists:read` and
  `clusters:password-blacklists:write`, and read-only keys request the read scope, so
  password blacklist operations no longer answer 403.

### Added
- A second spec sync, `contract-sync`, runs on its own `contract-updated` dispatch event and branch
  and stays off until `CONTRACT_SYNC_ENABLED` is set to `true`. When on, it fetches the spec at the
  notified commit, drops the configured path prefix, checks the result for breaking changes against
  the copy at the latest release tag, writes it to `CONTRACT_SPEC_DEST`, runs `CONTRACT_REGEN_CMD`
  and opens a PR. A clean change arms auto-merge; a breaking one leaves it off, lists the breaks in
  the PR body and assigns a maintainer. The existing `spec-sync` workflow is unchanged.
- `SKYCLOAK_BROKER_URL` makes a broker the one authorization server named by the protected-resource
  metadata and the 401 challenge on the existing address. Its tokens are checked for issuer, audience
  and expiry, and a sign-in whose `sides` claim does not cover Managed Keycloak is refused. Empty keeps
  today's sign-in unchanged.
- `skycloak_get_cluster_features` reads the Keycloak feature flags enabled on one
  cluster and any change still rolling out (`pending` until the maintenance
  window, or `applying`). `skycloak_set_cluster_features` replaces the cluster's
  whole flag set and takes `apply_now` to restart Keycloak at once instead of
  waiting for the maintenance window. Its result states that Keycloak restarts,
  whether the change is pending or applying, and which of the enabled flags are
  experimental. `skycloak_list_cluster_features` now also reports each flag's
  `experimental` and `dangerous` marks and its minimum Keycloak version.
- `skycloak_get_workspace` returns the workspace an OAuth session acts on: its name, its ID
  and why it was picked (`requested`, `only_membership`, `owned` or
  `oldest_membership`). The server's connect instructions now name that
  workspace and the reason too. Both are read from the session-key response and
  left out when it does not carry them, so older servers keep working; API-key
  sessions do not report a workspace and are not offered the tool.
- `skycloak_get_realm` now returns the realm's `frontend_url`, the public URL it
  serves on behind the caller's own proxy, and leaves it out when none is set.
  `skycloak_update_realm` takes `frontend_url` to set it, or an empty string to
  clear it so the issuer follows the request host again; leaving it out keeps
  it, and the realm's other settings are not touched. Changing it changes the
  realm's issuer, its links and its passkey origin. The API's refusals come
  back as tool errors with its status and message: `403` on a cluster that is
  not dedicated, `422` for the `master` realm or an invalid URL, and `409` for
  a realm that serves on a custom domain.
- `skycloak_get_cluster_private_link` and `skycloak_update_cluster_private_link`,
  covering `GET`/`PUT /clusters/{cluster_id}/private-link`. The read tool returns
  whether Azure private link is on, the Azure subscription IDs allowed to
  connect, the Private Link Service `alias`, the `dns_name`, the `status` and
  the connection state per subscription. The write tool sets the allowed
  subscription IDs and returns the new state: the list replaces the stored one,
  an empty list clears it, and leaving it out keeps it. It also takes `enabled`
  to turn private link on or off; when `enabled` is omitted the current state is
  read first and kept, and a refused read stops the update. The API's refusals
  come back as tool errors with its status and message: `403` when the plan has
  no private networking, `422` when the cluster's site has no Azure private link
  or an ID is not a valid GUID, and `409` when turning private link off while
  public access is off. The `clusters:private-link:read` and
  `clusters:private-link:write` scopes were already part of the scopes requested
  at sign-in. The generated client already carried these operations and is
  unchanged by a regeneration.
- `skycloak_list_openfga_instances`, `skycloak_get_openfga_instance`,
  `skycloak_create_openfga_instance` and `skycloak_delete_openfga_instance`,
  covering `GET`/`POST /clusters/{cluster_id}/openfga-instances` and
  `GET`/`DELETE /clusters/{cluster_id}/openfga-instances/{instance_id}`. An
  instance is a hosted OpenFGA bound to one realm of a cluster, and it accepts
  only tokens from that realm. Creating one takes `cluster_id` and `realm`, is
  asynchronous (`202`, poll the get tool until `status` is `ready` or
  `failed`), and is refused with `403` when the plan does not include OpenFGA
  or the workspace reached its instance limit, `409` when the realm already has
  an instance, and `422` when the realm is `master`, missing or disabled. The
  get tool returns the `api_url`, `issuer` and `audience` to call it with.
  Listing and deleting work without OpenFGA access. Deleting removes the
  deployment, route and database for good, so the tool requires
  `confirm=true`; it answers `202` while the instance is `deleting` and `204`
  when it is already gone. The `openfga:read` and `openfga:write` scopes are
  part of the scopes requested at sign-in. The vendored OpenAPI spec carries
  the OpenFGA operations from the app's TypeSpec, and the generated client is
  regenerated from it.
- A plugin bundle at `plugins/skycloak/` that serves two clients from one
  folder. Antigravity reads `.antigravity-plugin/plugin.json` and
  `mcp_config.json`; Claude reads `.claude-plugin/plugin.json`, which carries
  its MCP server inline rather than in a `.mcp.json`, because that file name
  makes the Antigravity loader warn that it is never loaded. Both declare the
  hosted server at `https://mcp.skycloak.io` as a single remote MCP server, and
  both ship the README, the square logo and the four skills. The Antigravity
  manifest sits under `.antigravity-plugin/` rather than at the plugin root
  because that is the location its build guide reserves for a directory shared
  with other providers. Neither declares an OAuth client: `mcp.skycloak.io`
  advertises its authorization server through the protected resource metadata
  the MCP spec defines, so the client discovers the sign-in flow on the first
  `401`. `agy plugin validate --strict ./plugins/skycloak` and
  `claude plugin validate ./plugins/skycloak` both pass with nothing to report.
- A `plugin.json` and `mcp.json` at the repository root, in the Agent Plugins
  v1.0.0 format GitHub's awesome-copilot marketplace validates external
  submissions against. The bundled skills are byte-for-byte copies of
  `internal/tools/skills/`, because an installer receives only the plugin
  folder; a test fails if the two sides drift.
- `us-west` (US West) as a cluster location of its own. `create_cluster`
  accepts it in any case, and `list_clusters`, `get_cluster` and
  `list_cluster_locations` report it instead of folding West Coast clusters
  into `us`, which now always means US East. It is open only to workspaces
  granted access; without access the create returns the API's `400`
  "location not available", like any other closed region. The vendored OpenAPI
  spec and the generated client carry the new enum value.
- `skycloak_update_theme_content`, which replaces a deployed theme's archive in
  place through `PUT /clusters/{cluster_id}/themes/{theme_id}/content`. Editing
  a theme from MCP no longer means detaching it, deleting it and uploading a
  replacement under a new ID: the theme keeps its ID and name, every realm and
  application assignment keeps pointing at it, and the sign-in page is never
  left unbranded in between. The archive is passed base64-encoded in
  `content_base64` (ZIP, or a Keycloakify JAR when `filename` ends in `.jar`),
  the same encoding `skycloak_download_theme_content` returns, and an optional
  `version` records a new label once the content is live. Replacing the archive
  discards the current one for good, so the tool requires `confirm=true` like
  the other destructive tools. Oversized, non-base64 and non-archive payloads
  are refused before the upload rather than after it: the archive's central
  directory is read locally, so a truncated or empty ZIP is caught too.
  `docs/theme-content-update.md` explains the call; the existing theme tools are
  unchanged.
- `skycloak_get_theme_settings` and `skycloak_update_theme_settings`, covering
  `GET`/`PUT /theme-settings`: the workspace's `exact_theme_names` policy.
  Turning it on serves every theme from a folder named exactly like the theme
  and moves existing themes there in the background; the update requires the
  API key to have been minted for a workspace owner or admin, so it 403s for
  any other role even with `themes:write`; the tool requires `confirm=true`
  because turning it on moves every theme in the workspace. `skycloak_get_theme`,
  `skycloak_list_themes` and `skycloak_update_theme_content` now surface each
  theme's `restart_required`, set when its content was replaced under its
  exact name and Keycloak has not restarted since.
- `skycloak_restart_cluster_instances`, covering
  `POST /clusters/{cluster_id}/restart-instances`, to roll a cluster's Keycloak
  instances so replaced theme content starts rendering. Applies immediately
  unless the workspace latches disruptive changes to the maintenance window,
  reported as `deferred: true` with `next_window` when known. A `409` names why
  the cluster cannot restart right now (`cluster_busy`, `cluster_not_available`,
  or `env_var_limit`), which the tool now translates into a plain-language
  hint instead of a bare code. Requires `confirm=true` like the other
  destructive tools.
- Every request the server makes to the Skycloak API while serving a tool call
  now carries `X-MCP-Tool`, the tool's registered name, and `X-MCP-Call-Id`, a
  random UUID made once per call. The gateway logs requests by route, and a
  route does not say which tool asked: one call can reach the API once per
  cluster when `cluster_id` is omitted, and a request is retried after a `429`
  or `5xx`. All requests of one call, retries included, share its call ID, so
  usage can be counted per tool and per call. Requests made outside a tool call
  (signing in, minting API keys) carry neither header, and `API-Key`,
  `API-Version` and `User-Agent` are unchanged. The README lists what is sent.

### Changed
- `internal/apiclient` regenerated from the app's current spec (`make generate`)
  to add the two endpoints above. That pulled in a few unrelated upstream
  additions along with them: `Extension.display_name`, a machine-readable
  `code` field on plan-limit `429` errors, and reworded validation text on
  webhook/SIEM destination `headers`. No tool in this repo consumes any of the
  three yet.

- `skycloak_list_extensions` now prints each catalog extension's `version`
  (also added to the structured result), and `skycloak_list_cluster_extensions`
  prints `available_version` next to the installed version and
  `upgrade_available`, so a caller sees what an upgrade would move to without a
  second call. Versions are shown verbatim (`1.5.0`, `v2.7`,
  `1.4.1-SNAPSHOT`), and a missing one reads `unknown`. The values come from
  the app's public API, which reports the real resolved artifact once the app
  release that stores it is live; until then marketplace rows still read
  `1.0.0`. The em-dashes in both summary lines are gone.

### Fixed
- `skycloak_update_realm_user`, `skycloak_update_realm` and
  `skycloak_update_domain_route` no longer disable what the caller did not
  mention. They always sent `enabled`, `email_verified` and
  `allow_admin_access`, so renaming a user or changing a realm's display name
  turned sign-in or admin access off. All three endpoints are `PATCH` with
  every property optional, so these arguments are now optional booleans: left
  out they stay out of the request body and keep their stored value, and an
  explicit `true` or `false` is sent as given. Sending one explicitly can still
  lock people out, so the three tools now carry `destructiveHint: true`.
- The tool counts in the README, which had drifted from what the server
  registers.
- `skycloak_create_domain_route` and the `set_up_custom_domain` prompt now tell
  agents never to route a custom domain to the master realm. Doing so sets
  master's Frontend URL and cuts Skycloak off from managing the cluster, and the
  API now refuses it with a `400`, but `skycloak_list_realms` lists master like
  any other realm, so an agent could still pick it. The prompt excludes master
  when choosing a realm, and when master is the only realm it asks the user to
  create or name an app realm instead.

## [0.9.0] - 2026-08-18

### Added
- Four MCP skills served over the draft SEP-2640 Skills extension: the server
  declares `io.modelcontextprotocol/skills`, answers `skills/list` and
  `skills/get` with per-file sha256 digests, and serves each `SKILL.md` as a
  resource at `skill://<name>/SKILL.md`, which is the shape OpenAI's plugin
  directory imports. The skills are operational playbooks rather than tool
  summaries: triaging an authentication incident (read-only), rolling out an
  enterprise SSO integration end to end, assessing Keycloak upgrade
  readiness with rollout sequencing, and preflighting or diagnosing Keycloak
  exports, imports and migrations, built from the failure modes support
  tickets actually show and centered on reading a failed job's
  `error_message`, which the API records but the dashboard notice does not
  surface. They follow the same gating as the tools they name: the three
  write workflows are withheld from read-only sessions,
  and tests fail if a served skill names a tool its session does not have,
  if a listing digest stops matching the served bytes, or if an entry's
  frontmatter drifts from the file's.
- Eight MCP prompts, one per workflow users actually start with: auditing
  self-registration, reviewing upgrades, triaging failed logins, reviewing
  identity providers, reviewing admin changes, provisioning an environment,
  setting up a custom domain, and rotating a client secret. Each takes
  arguments and names the exact tools to use in order, so a client that
  surfaces prompts offers a starting point instead of a bare 129-tool list.
  Prompts follow the same gating as the tools they name: the three mutating
  workflows are withheld from read-only sessions, and a test fails if a
  prompt names a tool its session cannot have, lacks a description, or does
  not require the scopes of every tool it references.

### Changed
- MCP Go SDK upgraded from v1.6.1 to v1.7.0, which adds the custom JSON-RPC
  method registration that `skills/list` and `skills/get` are built on.

## [0.8.0] - 2026-08-18

### Added
- Every tool now declares `openWorldHint`, and the thirteen write tools that had
  no `destructiveHint` now carry one. Both are required by OpenAI's plugin
  directory, which validates them during its tool scan, and the first is a
  correctness fix in its own right: the MCP spec defaults `openWorldHint` to
  true, so all 129 tools were telling clients they might act on the open
  internet while operating on a single tenant. Six are genuinely open-world:
  the SMTP, SIEM, webhook and identity-provider test tools, OIDC discovery, and
  domain verification.
- `OPENAI_APPS_CHALLENGE_TOKEN` serves that directory's domain verification
  token at `/.well-known/openai-apps-challenge`. Unset, the route is not
  registered.
- A test that fails if any registered tool reaches the wire without a title,
  `openWorldHint`, or, for write tools, `destructiveHint`.

## [0.7.2] - 2026-08-18

### Fixed
- The registry description fits the registry. 0.7.1 shipped a 444-character one and
  the publish step rejected it with `expected length <= 100`, so the tag produced a
  GitHub release and a container image but never reached the registry. The longer
  copy belongs in directory listings that have their own description field, not
  here.

## [0.7.1] - 2026-08-18

### Changed
- The registry entry carries a description worth indexing. The previous one was 98
  characters and said little beyond the product name, which is what every directory
  mirroring the registry was displaying.

### Added
- The registry entry points at the source repository, so directories can show the
  licence and the code rather than only an endpoint. Uses GitHub's numeric
  repository id, which survives a rename and changes if a repository is deleted and
  recreated.

## [0.7.0] - 2026-08-18

### Changed
- This repository is now open source under Apache-2.0. The pre-release history was squashed into a single initial
  commit, so the commit log starts here; the changelog above remains the record of what changed in each earlier release.
- The README leads with a quick start and example prompts instead of authentication internals, and states plainly that
  the hosted server is write-capable with writes bounded by your credential's scopes. The previous "read-only by
  default" wording described the local binary only and read as if it covered the hosted server.

### Added
- `SECURITY.md` with a private disclosure address, and a `NOTICE` clarifying that the bundled OpenAPI description is
  (c) Skycloak rather than Apache-2.0.

### Removed
- The internal distribution playbook, which was a go-to-market document rather than something a user of this server
  needs.

## [0.6.6] - 2026-08-18

### Changed
- The MCP Registry entry carries a 512x512 icon and a display title, so the server renders properly in registry and
  directory listings rather than falling back to a bare package name.

## [0.6.5] - 2026-08-17

### Fixed
- `resource_documentation` in the protected-resource metadata points at the published documentation rather than a
  placeholder, so a client following the RFC 9728 pointer lands somewhere useful.

### Added
- Releases publish to the MCP Registry automatically, authenticated by DNS against `skycloak.io`, so a tagged release no
  longer needs a manual registry step.

## [0.6.4] - 2026-08-15

### Fixed
- Every tool parameter that maps to an API enum accepts any case, not just the two #31 reached. Thirty-one more were forwarding the model's spelling untouched, so `create_cluster(size="Large")`, `create_export(format="SQL")`, `upsert_smtp(encryption="STARTTLS")`, the SIEM destination transports and the WAF, geo-blocking and bot-management modes all answered `422 Validation Failed: Invalid parameter` with nothing in it pointing at the case. Each parameter is folded to the case its own enum uses, which cannot be a blanket lowercase because `UserEventType`, `AdminOperationType` and `DnsRecordType` are uppercase. A value the enum does not list is still passed through untouched, so a value the API grows after this release reaches it and the API's own error is what the caller sees.
- `get_cluster_insights` refuses a `type` it does not recognise instead of answering with the overview document. The five insight kinds are five endpoints, so the client picks the path and the value never reaches the API: a typo, or the right word in the wrong case, used to return a different document than the one asked for, successfully. Correct values in any case still work; anything else now names the five that are valid.
- The affected tool descriptions state the values they accept and that case does not matter, across all of them rather than the two that already did. Two of fifteen advertising case-insensitivity was worse than none: a model generalising from those two hit an opaque failure everywhere else. `create_identity_provider` described its `provider_id` as a free-form alias when the spec declares it the `SkycloakProviderId` enum; the description now says so and points at `skycloak_list_identity_provider_templates` for the values. The provider alias in the other four identity-provider tools is a free-form string in the spec, so it stays case-sensitive and its description says so.

### Added
- The enum inventory is checked against the committed `openapi.yaml`, so it cannot drift back. A value spelled differently from the spec, an enum that gains or loses one, a normalised parameter whose description stops naming what it accepts, and a newly added tool parameter that carries an API enum with no normalisation each fail the build instead of a user's call. The checks drive the registered tools by name over an in-memory MCP session, so a tool wired to a handler that skips the normalisation fails too.

## [0.6.3] - 2026-08-14

### Fixed
- `get_logs` accepts a log level in any case, so `level="ERROR"` stops failing with `422 Invalid parameter: level`. The API's enum is lowercase (`info`, `warn`, `error`, `debug`) but the tool's own description advertised `ERROR, WARN, INFO`, so a model that followed the documentation got a validation error with nothing in it to suggest the case was the problem. The value is now lowercased and trimmed before the request, and the description names the four values the API actually accepts. `query_events` takes its `category` (`user`, `admin`) the same way.

## [0.6.2] - 2026-08-14

### Fixed
- The hosted OAuth sign-in advertises the scopes it needs, so it stops failing at the token exchange with `stage=exchange status=403 dashboard_status=401`. The protected-resource metadata carried no `scopes_supported` and the `WWW-Authenticate` challenge carried no `scope`, so a client following RFC 9728 had nothing to ask for and requested none. Keycloak then issued a token without `openid`, which verifies and passes introspection but makes Keycloak's userinfo endpoint answer `403` when the dashboard validates it, so a sign-in that looked correct at every earlier step died at the last one. Both the document and the challenge now name `openid profile email`.
- A token granted without `openid` is refused at verification, as `no_openid_scope`, instead of being carried to an exchange that cannot succeed. Advertising the scopes only helps a client that has yet to sign in: one that connected before holds a refresh token from the old grant, and every access token minted from it inherits the gap. Those requests used to end in a `403` with nothing to act on, so the client retried the same doomed token until its realm session lapsed. They are now answered with a `401` and the challenge, which is what makes a client authorize again and come back with the right scopes.

## [0.6.1] - 2026-08-14

### Added
- The hosted HTTP transport logs every request it refuses on the OAuth path, so "credentials rejected" stops being a report with four possible causes and no evidence. Each rejection is one line naming the stage that failed (token verification, the dashboard exchange, or the empty-grant check), the status the caller got, and the underlying error, capped in length because part of that error is the key id from an unverified token header and an uncapped line would let one request write a log entry its own size. A verification failure names the check that rejected the token (expired, wrong issuer, bad signature, unknown key id, wrong token type, and the rest) rather than collapsing to "invalid token"; an exchange failure names the dashboard's own status and the host being called. The caller is identified by the token's subject, and only once it is verified. Nothing that is a credential is logged: not the access token or any part of it, not the `Authorization` header, and not the minted API key. Accepted requests stay silent.
- The HTTP transport logs the configuration it resolved at startup: whether OAuth is on, the issuer, the dashboard URL, the public URL and the API endpoint. Both of the last two production problems were a value nobody could read back from a running pod, a public URL advertising `http` for an `https` endpoint and a dev deployment exchanging tokens against the production dashboard. Values only, no secrets.

## [0.6.0] - 2026-08-14

### Added
- The hosted HTTP transport accepts OAuth, so a client can connect with no credential in its configuration: `claude mcp add --transport http skycloak https://mcp.skycloak.io` now opens a browser, the user approves in the Skycloak login realm, and the tools appear. The server publishes RFC 9728 protected-resource metadata at `/.well-known/oauth-protected-resource` and names it in the `WWW-Authenticate` challenge, which is what a first-time client follows to find the authorization server. Skycloak API keys keep working exactly as before, on both `Authorization: Bearer sk_sc_...` and `API-Key:`.
- A verified realm access token is exchanged, at the dashboard, for a short-lived workspace-scoped API key, and the session runs on that. The exchange is cached per user and workspace and refreshed before the key lapses, and concurrent first requests share one mint rather than racing to rotate each other's key. Naming your only workspace explicitly resolves to the same session as not naming it, so the two spellings cannot mint over one another. Neither the token nor the key is ever logged.
- The realm's signing keys are cached, refreshed when a key id is unfamiliar and again once the set is ten minutes old, so a key the realm withdraws stops verifying tokens instead of living on until the process restarts. Refreshes are coalesced and rate limited, counting failed attempts, so neither a flood of junk tokens nor an unreachable realm turns into one outbound request per inbound one. Only tokens the realm labels as access tokens are accepted, and signing keys below 2048 bits are ignored.
- Tools are tailored to what the session may actually do. A read-only workspace member no longer sees dozens of write tools that would answer 403; a workspace owner sees the full surface. `get_cluster_credentials` stays hidden unless the credential carries `clusters:credentials:read`, which no OAuth session is granted. Stdio and API-key callers are unchanged: their grant is not enumerable, so every tool is registered as before.
- `?workspace=<uuid>` on the hosted URL picks which workspace an OAuth session acts on, alongside the existing `?readonly=true`. A user who belongs to several workspaces and names none gets a `400` that lists them and says how to choose.
- `SKYCLOAK_PUBLIC_URL` overrides the resource identifier published in the OAuth metadata. It is only needed when the URL clients use differs from the `Host` they send.

### Fixed
- An OAuth session that the dashboard grants no scopes is no longer cached. Connecting before your workspace role was granted used to pin you to that empty answer for the key's whole life: the server refused with a `403`, every retry hit the cached session, and an admin granting the role changed nothing until the key lapsed nearly an hour later. The next request now asks the dashboard again, so the grant takes effect immediately.
- `update_cluster_security` reads the cluster's current configuration so the sections it does not manage, CAPTCHA among them, survive the update. A refused read used to fall through to an empty body, so the update silently wiped them. It now fails instead of writing.

### Changed
- The realm issuer and dashboard URL (`SKYCLOAK_ISSUER`, `SKYCLOAK_DASHBOARD_URL`) now configure the HTTP transport as well as the CLI sign-in. Blanking either turns the OAuth path off, and the server goes back to advertising nothing but the API-key challenge.

## [0.5.1] - 2026-08-13

### Fixed
- The hosted HTTP transport answered every unknown path with `401` and the credential challenge, including the OAuth discovery paths. A client that got a `401` on connect then probed `/.well-known/oauth-protected-resource`, read the `401` there as "this server does OAuth", attempted Dynamic Client Registration, and told the user registration had been rejected, when all the server ever wanted was an API key. Only the MCP endpoint is credential-gated now; anything else is a plain `404` with no challenge. The endpoint still serves the bare origin, `/mcp` and `/mcp/`, and `/healthz` and `/readyz` stay unauthenticated.

## [0.5.0] - 2026-08-13

### Added
- `init --allow-credentials` requests `clusters:credentials:read`, the scope `get_cluster_credentials` needs. It stays out of the default grant, because a key that carries it lets an assistant read a cluster's Keycloak admin credentials.

### Changed
- `get_cluster_credentials` answers a `403` by naming the scope it needs and how to get a key that carries it, instead of a bare "forbidden". It was previously the only tool a signed-in user could never call, with nothing to say why. The message covers both transports and notes that `SKYCLOAK_API_KEY` outranks the stored key.

## [0.4.0] - 2026-08-13

### Added
- Realm import/export tools: `create_realm_export`, `get_realm_export`, `create_realm_import`, `get_realm_import`, `create_realm_import_upload_url`. Both jobs are asynchronous; the archive is always encrypted, and a realm can be imported from an existing export without re-uploading it. Import creates a realm and refuses a name collision rather than overwriting, and requires `confirm=true` because it brings users and credentials with it.
- `download_theme_content` returns a theme's archive as an MCP resource blob, with size and SHA-256 always reported and the bytes inlined only when small enough to be worth it.
- This completes the API surface: all 134 generated operations are now used.

### Fixed
- A `5xx` response to a non-idempotent request is no longer retried. A gateway `504` on a `POST` often means the origin did accept it, so replaying it could start a second realm import or export. A `429` is still retried on any method: it means the request was refused, not performed.
- `--allow-writes` requested seven scope names the API does not define (`users:read`, `users:write`, `cluster-logs:read`, `cluster-insights:read`, `cluster-events:read`, `cluster-security:read`, `cluster-security:write`), and omitted every scope for domains, themes, branding, extensions, SMTP, SIEM, webhooks, exports and imports. A minted key therefore 403'd on those tools. The list now matches the scopes declared in the OpenAPI spec, and a test checks it against the spec so a new tool area cannot silently miss one.
- The container image declares its user numerically (`65532:65532`) instead of by name. Under a `runAsNonRoot` policy the kubelet has to verify the user is not root, cannot do that from a name, and refuses to start the container with `CreateContainerConfigError`.

## [0.3.0] - 2026-08-13

### Added
- Browser sign-in: `skycloak-mcp init` runs the OAuth 2.0 device authorization flow (RFC 8628) against the Skycloak realm, mints a workspace-scoped API key, and stores it in the OS keychain. `skycloak-mcp run` loads it; `skycloak-mcp logout` removes it. No API key to copy or paste.
- `--workspace`, `--allow-writes`, and `--ttl-days` flags on `init`; `SKYCLOAK_ISSUER`, `SKYCLOAK_CLIENT_ID`, and `SKYCLOAK_DASHBOARD_URL` env vars to target dev / self-hosted control planes.
- `init` opens your browser to the verification page automatically (code pre-filled), and still prints the URL/code as a fallback. `--no-browser` disables the auto-open for SSH / headless terminals.
- Hosted HTTP transport (`run --transport http`): every request authenticates on its own via `Authorization: Bearer <key>` or `API-Key: <key>`, so one process serves many workspaces without holding a key of its own. `?readonly=true` narrows a session to read-only tools.
- Unauthenticated `GET /healthz` and `GET /readyz` for container probes, and a graceful drain on `SIGTERM`.

### Changed
- `SKYCLOAK_API_KEY` is now optional: it is the headless/CI path (and still used by the container image) and takes precedence over the keychain when set. Invoking the binary with no subcommand still serves stdio, so existing configurations keep working.
- `skycloak-mcp run` signs you in automatically (device flow) when started interactively in a terminal with no stored key. When an MCP client launches it over a pipe it stays non-interactive and surfaces the actionable `run skycloak-mcp init` message instead.
- The HTTP transport runs stateless: it no longer caches an MCP session (and the server built for it) under the client-supplied `Mcp-Session-Id`. This closes a session-handling issue and means every request is served strictly on its own credential. Replicas now need no session affinity.
- An unauthenticated HTTP request is answered with `401` and a `WWW-Authenticate` challenge instead of `400`.
- Request retries are bounded per attempt rather than by one overall client deadline, so a `Retry-After` longer than a single attempt's timeout is honored instead of failing the call. The caller's context still bounds the whole operation.
- The client no longer installs its retry transport onto an `http.Client` supplied via `WithHTTPClient`; it copies the client first.
- A server-supplied `Retry-After` is capped at 60s, and the backoff a single call may accumulate is capped at 2 minutes, so a gateway incident cannot park a tool call indefinitely.
- A query string containing `;` is rejected rather than silently parsed as absent, so `?readonly=true;x=1` can no longer fall back to the write-capable default.

### Removed
- list_cluster_builds / get_cluster_build tools: the cluster-builds endpoints were removed from the Skycloak public API.

## [0.2.0] - 2026-05-26

### Added
- Observability read tools: `get_logs`, `get_security_logs`, `query_events`.
- Custom-domain tools: `list_domains`, `get_domain` (read); `create_domain`, `verify_domain`, `delete_domain` (write). `create_domain` returns the DNS records to create; `delete_domain` requires `confirm=true`.
- Branding & theme tools: `list_themes`, `get_theme_assignment`, `get_login_branding`, `get_email_branding` (read); `set_theme_assignment` (write — activates a custom theme per Keycloak theme type, empty string resets to the built-in default).
- Extension tools: `list_extensions` (catalog), `list_cluster_extensions` (read); `install_extension`, `upgrade_extension`, `uninstall_extension` (write). Install/upgrade are asynchronous; `uninstall_extension` requires `confirm=true`.
- Database export tools: `list_exports`, `get_export` (read); `create_export` (write, asynchronous — poll `get_export` for the download URL). Including credentials requires an `encryption_password`.
- Realm RBAC tools: `list_realm_roles`, `list_realm_groups`, `list_realm_users`, `get_realm_user` (read); `create_realm_role`, `delete_realm_role`, `create_realm_group`, `delete_realm_group`, `create_realm_user`, `delete_realm_user`, `assign_realm_user_role`, `remove_realm_user_role`, `add_realm_user_to_group`, `remove_realm_user_from_group` (write). Destructive `delete_*` tools require `confirm=true`.
- Application role & session tools: `list_application_roles`, `list_application_sessions` (read); `assign_application_role`, `remove_application_role` (write).
- Read-parity tools: `get_realm`, `get_application`, `get_identity_provider`, `list_cluster_locations`, `list_cluster_types`, `list_cluster_features`, `list_cluster_versions`, `list_cluster_upgrades`, `list_identity_provider_templates`, `list_domain_routes`.
- Write/read parity tools: `get_smtp`, `get_theme`, `get_domain_route`, `get_client_theme_assignment`, `list_user_roles`, `list_user_groups` (read); `rotate_application_secret`, `update_realm`, `delete_smtp`, `create_domain_route`, `delete_domain_route`, `set_client_theme_assignment`, `delete_theme`, `delete_extension`, `delete_export` (write). Destructive deletes require `confirm=true`.
- Action tools: `discover_oidc` (read); `test_smtp`, `test_identity_provider`, `cancel_cluster_upgrade` (write). `cancel_cluster_upgrade` requires `confirm=true`.
- Cluster security tools: `get_cluster_security` (read); `update_cluster_security` (write) — IP allow-listing, rate limiting, WAF, geo-blocking, bot management (CAPTCHA preserved).
- Read-parity tools: `get_cluster_credentials`, `list_cluster_builds`, `get_cluster_build`, `get_cluster_upgrade_path`, `get_cluster_insights`, `get_realm_role`, `get_realm_group`, `list_realm_group_members`.
- Update/upsert tools: `update_realm_role`, `update_realm_group`, `update_realm_user`, `update_application`, `update_identity_provider`, `update_cluster`, `update_extension`, `update_theme`, `update_domain_route`, `upsert_smtp`, `upsert_login_branding`, `upsert_email_branding`, `delete_login_branding`, `delete_email_branding`, `export_cluster_events`.

## [0.1.0] - 2026-05-25

### Added
- MCP server with stdio and streamable-HTTP transports, built on the official Go MCP SDK.
- API-key authentication (`SKYCLOAK_API_KEY`) scoped to the key's workspace.
- `--allow-writes` gate (default off) separating the read-only and mutating tool surfaces.
- Read-only tools: `list_clusters`, `get_cluster`, `list_realms`, `list_applications`, `list_identity_providers`.
- Write tools (behind `--allow-writes`): `create_cluster`, `delete_cluster`, `create_realm`, `delete_realm`, `create_application`, `delete_application`, `create_identity_provider` (OIDC), `delete_identity_provider`. Destructive tools (`delete_*`) require `confirm=true`.
- `list_applications` follows pagination across all pages.
- `server.json` (MCP Registry listing metadata) and `DISTRIBUTION.md` (discovery/marketing channels).
- Typed API client generated from the Skycloak OpenAPI specification (oapi-codegen) with a `make generate` workflow.
- Unit tests, CI, a container image, and a release pipeline.
- Automatic `Retry-After`-aware retries on `429`/`5xx` responses.
- `spec-sync` workflow + `scripts/check-api-coverage.sh` that detect upstream OpenAPI drift and report API operations not yet exposed as tools.

<!-- Version-comparison links were removed when this repository was opened up: the pre-release history was
squashed into a single initial commit, so there are no earlier tags to compare against. The entries above
are the record of what changed. -->
