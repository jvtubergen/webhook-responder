# webhook-responder

_A secure webhook listener that executes bash commands in response to GitHub webhooks._

A lightweight, high-performance webhook responder written in Rust. Listens for GitHub webhooks, validates signatures, and executes configured bash commands based on the webhook path. Built on the [github-webhook-rs](https://github.com/sksat/github-webhook-rs) library for robust GitHub webhook handling.

## Features

- **Path-based command mapping** - Execute different bash commands for different webhook paths
- **GitHub signature verification** - Validates webhook authenticity using HMAC-SHA256 secrets
- **Secure execution** - Each webhook triggers predefined commands with proper validation
- **High performance** - Minimal overhead using tokio async I/O
- **Concurrent handling** - Process multiple webhooks simultaneously
- **Detailed logging** - Track webhook events and command executions

## Quick Start

```bash
# Basic usage with webhook secret and command mappings
webhook-responder 0.0.0.0:5000 your-github-secret \
  -r /webhook/deploy="./deploy.sh" \
  -r /webhook/build="cd /app && cargo build --release"
```

In this example:
- Webhook listener runs on `0.0.0.0:5000`
- GitHub webhooks are verified using `your-github-secret`
- POST to `/webhook/deploy` triggers `./deploy.sh`
- POST to `/webhook/build` triggers the build command
- Unauthorized or invalid signatures are rejected with 401

## Installation

You'll need Rust installed. Get it from [rustup.rs](https://rustup.rs/).

```bash
cd webhook-responder
cargo build --release
```

The binary will be at `target/release/webhook-responder`.

## Usage

### Basic Syntax

```bash
webhook-responder <LISTEN_ADDRESS> <GITHUB_SECRET> [OPTIONS]
```

### Arguments

- `LISTEN_ADDRESS` - Address to listen on (format: `ip:port`)
- `GITHUB_SECRET` - Secret key for GitHub webhook signature verification

### Options

- `-r, --route <PATH=COMMAND>` - Add a webhook path with associated bash command (can be specified multiple times)
  - Format: `/path="bash command"`
  - Path must start with `/`
  - Command should be quoted if it contains spaces

### Examples

#### CI/CD automation
```bash
webhook-responder 0.0.0.0:5000 my-secret-key \
  -r /webhook/deploy="./scripts/deploy.sh production" \
  -r /webhook/test="cargo test --all" \
  -r /webhook/build="cargo build --release && ./scripts/notify.sh"
```

#### Multi-repository automation
```bash
webhook-responder 0.0.0.0:5000 my-secret-key \
  -r /webhook/repo1="cd /repos/repo1 && git pull && cargo build" \
  -r /webhook/repo2="cd /repos/repo2 && git pull && npm install && npm run build" \
  -r /webhook/repo3="cd /repos/repo3 && docker-compose up -d --build"
```

#### GitHub Actions integration
```bash
webhook-responder 0.0.0.0:5000 my-secret-key \
  -r /webhook/github/push="./scripts/on-push.sh" \
  -r /webhook/github/pr="./scripts/on-pr.sh" \
  -r /webhook/github/release="./scripts/on-release.sh"
```

#### Automatic deployment on release
```bash
webhook-responder 0.0.0.0:5000 my-secret-key \
  -r /webhook/release="./pull.sh && ./rebuild.sh"
```

This example triggers `pull.sh` to fetch the latest code and `rebuild.sh` to rebuild the application whenever a new GitHub release is created.

## Security

### Webhook Signature Verification

All incoming webhooks must include a valid `X-Hub-Signature-256` header. The signature is verified using HMAC-SHA256 with your configured secret.

**Setting up GitHub webhook:**
1. Go to your GitHub repository settings
2. Navigate to Webhooks > Add webhook
3. Set the Payload URL to your webhook-responder endpoint (e.g., `https://example.com/webhook/deploy`)
4. Set Content type to `application/json`
5. Enter your secret (same as `GITHUB_SECRET` parameter)
6. Select which events to trigger the webhook

### Command Execution Safety

- Commands are executed with the same privileges as the webhook-responder process
- Consider running webhook-responder as a dedicated user with limited permissions
- Use absolute paths in commands when possible
- Validate and sanitize any dynamic inputs in your bash scripts
- Implement proper error handling in your command scripts

## Routing Behavior

The responder uses **exact path matching** for webhook routes:

1. **Exact match** - If the webhook path exactly matches a configured route, execute that command
2. **No match** - If no route matches, return 404 Not Found
3. **Invalid signature** - If signature verification fails, return 401 Unauthorized

### Routing Examples

Given these routes:
```bash
-r /webhook/deploy="./deploy.sh" \
-r /webhook/build="./build.sh" \
-r /webhook/test="cargo test"
```

Request handling:
- `POST /webhook/deploy` (valid signature) → executes `./deploy.sh`
- `POST /webhook/build` (valid signature) → executes `./build.sh`
- `POST /webhook/test` (valid signature) → executes `cargo test`
- `POST /webhook/deploy` (invalid signature) → 401 Unauthorized
- `POST /webhook/other` (valid signature) → 404 Not Found
- `GET /webhook/deploy` → 405 Method Not Allowed (only POST accepted)

## Architecture

The webhook responder operates in these key steps:

1. Accept incoming HTTP POST connections on the specified address
2. Parse the GitHub webhook payload and headers
3. Verify the `X-Hub-Signature-256` header using the configured secret
4. Match the request path against configured routes (exact match)
5. Execute the associated bash command asynchronously
6. Return appropriate HTTP status codes
7. Log command output and execution status

Built on the `github-webhook-rs` library, it provides type-safe GitHub webhook payload parsing and HMAC signature verification out of the box.

## Error Handling

- **401 Unauthorized** - Invalid or missing webhook signature
- **404 Not Found** - No route configured for the webhook path
- **405 Method Not Allowed** - Non-POST requests to webhook endpoints
- **500 Internal Server Error** - Command execution failures
- **Command failures** - Logged to stderr with exit codes
- **Parse errors** - Logged when webhook payload cannot be parsed

## Logging

The responder logs key events:
- Webhook received (path, event type)
- Signature verification results
- Command execution (start, output, exit code)
- Errors and warnings

Configure log level using the `RUST_LOG` environment variable:
```bash
RUST_LOG=info webhook-responder 0.0.0.0:5000 secret -r /webhook/deploy="./deploy.sh"
```

## Differences from github-webhook-rs

This project builds on `github-webhook-rs` with these key additions:

1. **Command execution** - Executes bash commands in response to webhooks (github-webhook-rs is a library only)
2. **Path-based routing** - Multiple webhook endpoints with different commands (similar to reverse-http-proxy's `-r` flag)
3. **Secret requirement** - Enforces webhook signature verification (github-webhook-rs provides verification but doesn't enforce it)
4. **Standalone server** - Ready-to-use webhook responder (github-webhook-rs requires integration into your application)

## Inspiration

Inspired by [github-webhook-rs](https://github.com/sksat/github-webhook-rs) for robust GitHub webhook handling in Rust.

## License

This project uses the `github-webhook-rs` library, which is licensed under the Apache License 2.0.
