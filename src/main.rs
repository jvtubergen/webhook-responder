use clap::Parser;
use hmac::{Hmac, Mac};
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use log::{error, info, warn};
use sha2::Sha256;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::process::Stdio;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::process::Command;

type HmacSha256 = Hmac<Sha256>;

/// A secure webhook listener that executes bash commands in response to GitHub webhooks
#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    /// Address to listen on (format: ip:port)
    #[arg(value_name = "LISTEN_ADDRESS")]
    listen_address: String,

    /// Secret key for GitHub webhook signature verification
    #[arg(value_name = "GITHUB_SECRET")]
    github_secret: String,

    /// Add a webhook path with associated bash command (format: /path="bash command")
    #[arg(short = 'r', long = "route", value_name = "PATH=COMMAND", value_parser = parse_route)]
    routes: Vec<(String, String)>,
}

/// Parse route argument in the format "/path=command"
fn parse_route(s: &str) -> Result<(String, String), String> {
    let parts: Vec<&str> = s.splitn(2, '=').collect();
    if parts.len() != 2 {
        return Err(format!("Invalid route format: '{}'. Expected format: /path=\"command\"", s));
    }

    let path = parts[0].to_string();
    let command = parts[1].to_string();

    if !path.starts_with('/') {
        return Err(format!("Path must start with '/': {}", path));
    }

    Ok((path, command))
}

/// Application state shared across requests
#[derive(Clone)]
struct AppState {
    secret: String,
    routes: Arc<HashMap<String, String>>,
}

/// Verify the GitHub webhook signature
fn verify_signature(secret: &str, payload: &[u8], signature: &str) -> bool {
    // Parse the signature (format: "sha256=<hex>")
    if !signature.starts_with("sha256=") {
        warn!("Invalid signature format: {}", signature);
        return false;
    }

    let sig_hex = &signature[7..]; // Remove "sha256=" prefix
    let sig_bytes = match hex::decode(sig_hex) {
        Ok(bytes) => bytes,
        Err(e) => {
            warn!("Failed to decode signature hex: {}", e);
            return false;
        }
    };

    // Compute HMAC-SHA256
    let mut mac = match HmacSha256::new_from_slice(secret.as_bytes()) {
        Ok(mac) => mac,
        Err(e) => {
            error!("Failed to create HMAC: {}", e);
            return false;
        }
    };

    mac.update(payload);

    // Verify the signature
    mac.verify_slice(&sig_bytes).is_ok()
}

/// Execute a bash command asynchronously
async fn execute_command(command: &str, path: &str) -> Result<String, String> {
    info!("Executing command for path {}: {}", path, command);

    let output = Command::new("bash")
        .arg("-c")
        .arg(command)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .map_err(|e| format!("Failed to execute command: {}", e))?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    if output.status.success() {
        info!("Command succeeded for path {}", path);
        if !stdout.is_empty() {
            info!("stdout: {}", stdout);
        }
        Ok(stdout.to_string())
    } else {
        let exit_code = output.status.code().unwrap_or(-1);
        error!("Command failed for path {} with exit code {}", path, exit_code);
        if !stderr.is_empty() {
            error!("stderr: {}", stderr);
        }
        Err(format!("Command failed with exit code {}: {}", exit_code, stderr))
    }
}

/// Handle incoming webhook requests
async fn handle_request(
    req: Request<Incoming>,
    state: AppState,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let path = req.uri().path().to_string();
    let method = req.method().clone();

    // Only accept POST requests
    if method != Method::POST {
        info!("Rejected {} request to {}: Method not allowed", method, path);
        return Ok(Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .body(Full::new(Bytes::from("Only POST requests are accepted")))
            .unwrap());
    }

    // Get the signature header
    let signature = match req.headers().get("X-Hub-Signature-256") {
        Some(sig) => match sig.to_str() {
            Ok(s) => s.to_string(),
            Err(_) => {
                warn!("Invalid signature header for path {}", path);
                return Ok(Response::builder()
                    .status(StatusCode::UNAUTHORIZED)
                    .body(Full::new(Bytes::from("Invalid signature header")))
                    .unwrap());
            }
        },
        None => {
            warn!("Missing X-Hub-Signature-256 header for path {}", path);
            return Ok(Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .body(Full::new(Bytes::from("Missing X-Hub-Signature-256 header")))
                .unwrap());
        }
    };

    // Read the request body
    let body_bytes = match req.collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(e) => {
            error!("Failed to read request body: {}", e);
            return Ok(Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .body(Full::new(Bytes::from("Failed to read request body")))
                .unwrap());
        }
    };

    // Verify the signature
    if !verify_signature(&state.secret, &body_bytes, &signature) {
        warn!("Invalid signature for path {}", path);
        return Ok(Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .body(Full::new(Bytes::from("Invalid signature")))
            .unwrap());
    }

    info!("Valid signature verified for path {}", path);

    // Parse the webhook payload (optional, for logging purposes)
    if let Ok(payload_str) = std::str::from_utf8(&body_bytes) {
        if let Ok(json) = serde_json::from_str::<serde_json::Value>(payload_str) {
            // Log common webhook fields
            if let Some(action) = json.get("action").and_then(|v| v.as_str()) {
                info!("Webhook action: {}", action);
            }
            if let Some(repo) = json.get("repository").and_then(|r| r.get("full_name")).and_then(|v| v.as_str()) {
                info!("Repository: {}", repo);
            }
        }
    }

    // Find the matching route
    match state.routes.get(&path) {
        Some(command) => {
            info!("Matched route {} -> {}", path, command);

            // Execute the command in the background
            let command_clone = command.clone();
            let path_clone = path.clone();
            tokio::spawn(async move {
                match execute_command(&command_clone, &path_clone).await {
                    Ok(output) => {
                        info!("Command completed successfully for path {}", path_clone);
                        if !output.is_empty() {
                            info!("Output: {}", output);
                        }
                    }
                    Err(e) => {
                        error!("Command failed for path {}: {}", path_clone, e);
                    }
                }
            });

            Ok(Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::from("Webhook received and command triggered")))
                .unwrap())
        }
        None => {
            warn!("No route configured for path {}", path);
            Ok(Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Full::new(Bytes::from("No route configured for this path")))
                .unwrap())
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Initialize logger
    env_logger::init();

    // Parse command-line arguments
    let args = Args::parse();

    // Validate that at least one route is configured
    if args.routes.is_empty() {
        eprintln!("Error: At least one route must be configured using -r/--route");
        std::process::exit(1);
    }

    // Parse the listen address
    let addr: SocketAddr = args.listen_address.parse()?;

    // Build the routes map
    let routes: HashMap<String, String> = args.routes.into_iter().collect();

    info!("Starting webhook-responder on {}", addr);
    info!("Configured routes:");
    for (path, command) in &routes {
        info!("  {} -> {}", path, command);
    }

    // Create shared application state
    let state = AppState {
        secret: args.github_secret,
        routes: Arc::new(routes),
    };

    // Create TCP listener
    let listener = TcpListener::bind(addr).await?;
    info!("Listening for webhooks on {}", addr);

    // Accept connections
    loop {
        let (stream, remote_addr) = listener.accept().await?;
        let io = TokioIo::new(stream);
        let state = state.clone();

        // Spawn a task to handle the connection
        tokio::spawn(async move {
            let service = service_fn(move |req| {
                let state = state.clone();
                async move { handle_request(req, state).await }
            });

            if let Err(err) = http1::Builder::new()
                .serve_connection(io, service)
                .await
            {
                error!("Error serving connection from {}: {}", remote_addr, err);
            }
        });
    }
}
