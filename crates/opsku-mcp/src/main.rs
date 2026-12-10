use opsku_mcp::{JsonRpcRequest, McpConfig, handle_jsonrpc};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

#[tokio::main]
async fn main() {
    let core_url =
        std::env::var("OPSKU_CORE_URL").unwrap_or_else(|_| "http://127.0.0.1:8090".into());
    let admin_token = std::env::var("OPSKU_ADMIN_TOKEN").unwrap_or_default();
    let cfg = McpConfig {
        core_url,
        admin_token,
    };
    let client = reqwest::Client::new();

    let stdin = BufReader::new(tokio::io::stdin());
    let mut stdout = tokio::io::stdout();
    let mut lines = stdin.lines();

    while let Ok(Some(line)) = lines.next_line().await {
        if line.trim().is_empty() {
            continue;
        }
        let Ok(req) = serde_json::from_str::<JsonRpcRequest>(&line) else {
            continue;
        };
        if let Some(resp) = handle_jsonrpc(&client, &cfg, req).await {
            let mut encoded = serde_json::to_string(&resp).unwrap_or_default();
            encoded.push('\n');
            if stdout.write_all(encoded.as_bytes()).await.is_err() {
                break;
            }
            let _ = stdout.flush().await;
        }
    }
}
