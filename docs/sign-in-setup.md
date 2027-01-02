# Add sign-in to an app from Claude Code or Cursor

This page sets up the project, app and sign-in tools in Claude Code and Cursor, and gives the order to use them in. Every tool and prompt named here is listed in the README.

## Before you start

You need a project key (it starts with `sk_plt_`) and the `skycloak-mcp` binary on your path. The tools that create or change things are registered only when the server starts with `--allow-writes`, so the setups below pass it.

The server reads two settings and registers the project, app and sign-in tools only when both are set:

| Setting | Value |
|---|---|
| `SKYCLOAK_PLATFORM_ENDPOINT` | the endpoint address you were given |
| `SKYCLOAK_PLATFORM_API_KEY` | your project key |

The key is sent as a bearer token and never logged. Keep it out of files you commit.

## Claude Code

```bash
claude mcp add skycloak \
  --env SKYCLOAK_PLATFORM_ENDPOINT=YOUR_ENDPOINT \
  --env SKYCLOAK_PLATFORM_API_KEY=YOUR_KEY \
  -- skycloak-mcp run --transport stdio --allow-writes
```

Run `claude mcp list` to check that `skycloak` is connected, then start a session.

## Cursor

Add the server to `.cursor/mcp.json` in your project, or to `~/.cursor/mcp.json` for every project:

```json
{
  "mcpServers": {
    "skycloak": {
      "command": "skycloak-mcp",
      "args": ["run", "--transport", "stdio", "--allow-writes"],
      "env": {
        "SKYCLOAK_PLATFORM_ENDPOINT": "YOUR_ENDPOINT",
        "SKYCLOAK_PLATFORM_API_KEY": "YOUR_KEY"
      }
    }
  }
}
```

### One-click install

Cursor can install a server from an install link built from the same configuration. Take the JSON inside `skycloak` above, base64 encode it, and use it as the `config` value of the install link that Cursor's MCP documentation describes, with `name` set to `skycloak`. Cursor shows the configuration before it adds it. Replace `YOUR_ENDPOINT` and `YOUR_KEY` with your values in Cursor's MCP settings afterwards.

## The order to use the tools

Ask in plain words, in this order. Each step needs the result of the one before it.

1. **Create a project.** "Create a project called `acme` in `us`." (`skycloak_create_project`). The region cannot change later. `skycloak_list_regions` shows the regions with the country each keeps its data in. `skycloak_list_projects` and `skycloak_get_project` read projects back, and the second returns the project's ID and issuer.
2. **Add a sign-in provider.** "Add Google to the project with dev keys." (`skycloak_add_provider`, with `kind` set to `google`, `github`, `microsoft` or `oidc`). For `google` and `github`, `use_dev_keys` uses Skycloak dev keys, which need no setup with the provider and work on development projects only. To use your own keys, give `client_id` and `client_secret` (`oidc` also needs a `name` and an `issuer`) and register the callback address the tool returns at the provider; the secret is never shown. With `microsoft`, people of every organization may sign in unless you also give `directory_id`, the ID of the one directory whose people may. `skycloak_list_providers` confirms the provider is there. `skycloak_add_google_provider` is deprecated: use `skycloak_add_provider` with `kind` `google` instead. The old tool goes in the following release.
3. **Create an app.** "Create a public app `web` in the project with redirect URI `http://localhost:3000/api/auth/callback`." (`skycloak_create_app`). The result carries the client ID, the issuer and the redirect URIs. A confidential app's client secret is shown once, so keep it.
4. **Ask for the sign-in code.** Run the `sign_in_code` prompt with the framework (`nextjs` for the Next.js App Router, or `express`), the project ID and the app ID. It returns the code with the real client ID, issuer and redirect URI filled in. In Claude Code the prompt is `/mcp__skycloak__sign_in_code`; in Cursor, pick it from the prompts the server offers, or ask the assistant to use it.

The provider button then shows on the project's sign-in page when the app starts a sign-in.

## If something is missing

- No project tools: check that both settings above are set. With only one set, the server stops and names the missing one.
- No create or add tools: the server was started without `--allow-writes`.
- A dev-keys refusal: dev keys are for development projects. Use your own client ID and secret on a production project.
