use opsku_protocol::lint_compose_yaml;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Debug, Clone)]
pub struct McpConfig {
    pub core_url: String,
    pub admin_token: String,
}

#[derive(Debug, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    #[serde(default)]
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Serialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: &'static str,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<Value>,
}

fn tool_definitions() -> Value {
    json!({
        "tools": [
            {
                "name": "opsku_list_nodes",
                "description": "List fleet nodes, status, detected modules, and latest host metrics from OpsKu Core.",
                "inputSchema": { "type": "object", "properties": {} }
            },
            {
                "name": "opsku_node_snapshot",
                "description": "Run a read-only sys.snapshot RPC on a connected OpsKu node.",
                "inputSchema": {
                    "type": "object",
                    "required": ["node_id"],
                    "properties": { "node_id": { "type": "string" } }
                }
            },
            {
                "name": "opsku_compose_lint",
                "description": "Run OpsKu security linter on a Docker Compose YAML string (blocks 0.0.0.0 DB ports, privileged mode, default secrets).",
                "inputSchema": {
                    "type": "object",
                    "required": ["yaml"],
                    "properties": { "yaml": { "type": "string" } }
                }
            },
            {
                "name": "opsku_docker_logs",
                "description": "Fetch capped tail logs from a Docker container via OpsKu Agent.",
                "inputSchema": {
                    "type": "object",
                    "required": ["node_id", "container"],
                    "properties": {
                        "node_id": { "type": "string" },
                        "container": { "type": "string" },
                        "tail": { "type": "integer", "default": 100 }
                    }
                }
            },
            {
                "name": "opsku_backup_run",
                "description": "Trigger a verified backup (gzip -t + SHA-256) on an OpsKu node. Defaults to dry_run=true.",
                "inputSchema": {
                    "type": "object",
                    "required": ["node_id", "engine", "target", "output_dir"],
                    "properties": {
                        "node_id": { "type": "string" },
                        "engine": { "type": "string", "enum": ["directory", "postgres", "mysql"] },
                        "target": { "type": "string" },
                        "output_dir": { "type": "string" },
                        "database": { "type": "string" },
                        "user": { "type": "string" },
                        "dry_run": { "type": "boolean", "default": true }
                    }
                }
            },
            {
                "name": "opsku_fw_allow_temp",
                "description": "Render or apply a TTL-scoped nftables IPv4 whitelist rule on a node. Defaults to dry_run=true.",
                "inputSchema": {
                    "type": "object",
                    "required": ["node_id", "rule_name", "iface", "dest_ip", "port", "source_ips"],
                    "properties": {
                        "node_id": { "type": "string" },
                        "rule_name": { "type": "string" },
                        "iface": { "type": "string" },
                        "dest_ip": { "type": "string" },
                        "port": { "type": "integer" },
                        "source_ips": { "type": "array", "items": { "type": "string" } },
                        "ttl_secs": { "type": "integer", "default": 14400 },
                        "dry_run": { "type": "boolean", "default": true },
                        "approval_id": { "type": "string" }
                    }
                }
            }
        ]
    })
}

async fn call_core_rpc(
    client: &reqwest::Client,
    cfg: &McpConfig,
    node_id: &str,
    body: Value,
) -> Result<Value, String> {
    let url = format!(
        "{}/api/v1/nodes/{node_id}/rpc",
        cfg.core_url.trim_end_matches('/')
    );
    let res = client
        .post(url)
        .bearer_auth(&cfg.admin_token)
        .json(&body)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let status = res.status();
    let val: Value = res
        .json()
        .await
        .unwrap_or_else(|_| json!({ "status": status.as_u16() }));
    Ok(json!({ "http_status": status.as_u16(), "response": val }))
}

fn mcp_text_result(val: Value, is_error: bool) -> Value {
    json!({
        "content": [{ "type": "text", "text": serde_json::to_string_pretty(&val).unwrap_or_default() }],
        "isError": is_error
    })
}

pub async fn handle_jsonrpc(
    client: &reqwest::Client,
    cfg: &McpConfig,
    req: JsonRpcRequest,
) -> Option<JsonRpcResponse> {
    let id = req.id?;
    match req.method.as_str() {
        "initialize" => Some(JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(json!({
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "opsku-mcp", "version": env!("CARGO_PKG_VERSION") }
            })),
            error: None,
        }),
        "tools/list" => Some(JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(tool_definitions()),
            error: None,
        }),
        "tools/call" => {
            let name = req.params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = req
                .params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));

            let out = match name {
                "opsku_compose_lint" => {
                    let yaml = args.get("yaml").and_then(Value::as_str).unwrap_or("");
                    let report = lint_compose_yaml(yaml);
                    Ok(serde_json::to_value(report).unwrap_or_default())
                }
                "opsku_list_nodes" => {
                    let url = format!("{}/api/v1/nodes", cfg.core_url.trim_end_matches('/'));
                    match client.get(url).bearer_auth(&cfg.admin_token).send().await {
                        Ok(r) => r.json::<Value>().await.map_err(|e| e.to_string()),
                        Err(e) => Err(e.to_string()),
                    }
                }
                "opsku_node_snapshot" => {
                    let Some(node_id) = args.get("node_id").and_then(Value::as_str) else {
                        return Some(JsonRpcResponse {
                            jsonrpc: "2.0",
                            id,
                            result: Some(mcp_text_result(
                                json!({"error": "missing node_id"}),
                                true,
                            )),
                            error: None,
                        });
                    };
                    call_core_rpc(
                        client,
                        cfg,
                        node_id,
                        json!({ "method": "sys.snapshot", "actor": "mcp" }),
                    )
                    .await
                }
                "opsku_docker_logs" => {
                    let Some(node_id) = args.get("node_id").and_then(Value::as_str) else {
                        return Some(JsonRpcResponse {
                            jsonrpc: "2.0",
                            id,
                            result: Some(mcp_text_result(
                                json!({"error": "missing node_id"}),
                                true,
                            )),
                            error: None,
                        });
                    };
                    call_core_rpc(
                        client,
                        cfg,
                        node_id,
                        json!({
                            "method": "docker.logs",
                            "actor": "mcp",
                            "params": {
                                "container": args.get("container").cloned().unwrap_or(Value::Null),
                                "tail": args.get("tail").cloned().unwrap_or(json!(100))
                            }
                        }),
                    )
                    .await
                }
                "opsku_backup_run" => {
                    let Some(node_id) = args.get("node_id").and_then(Value::as_str) else {
                        return Some(JsonRpcResponse {
                            jsonrpc: "2.0",
                            id,
                            result: Some(mcp_text_result(
                                json!({"error": "missing node_id"}),
                                true,
                            )),
                            error: None,
                        });
                    };
                    let dry_run = args.get("dry_run").and_then(Value::as_bool).unwrap_or(true);
                    call_core_rpc(
                        client,
                        cfg,
                        node_id,
                        json!({
                            "method": "backup.run",
                            "actor": "mcp",
                            "dry_run": dry_run,
                            "params": {
                                "engine": args.get("engine").cloned().unwrap_or(Value::Null),
                                "target": args.get("target").cloned().unwrap_or(Value::Null),
                                "output_dir": args.get("output_dir").cloned().unwrap_or(Value::Null),
                                "database": args.get("database").cloned().unwrap_or(Value::Null),
                                "user": args.get("user").cloned().unwrap_or(Value::Null),
                            }
                        }),
                    )
                    .await
                }
                "opsku_fw_allow_temp" => {
                    let Some(node_id) = args.get("node_id").and_then(Value::as_str) else {
                        return Some(JsonRpcResponse {
                            jsonrpc: "2.0",
                            id,
                            result: Some(mcp_text_result(
                                json!({"error": "missing node_id"}),
                                true,
                            )),
                            error: None,
                        });
                    };
                    let dry_run = args.get("dry_run").and_then(Value::as_bool).unwrap_or(true);
                    call_core_rpc(
                        client,
                        cfg,
                        node_id,
                        json!({
                            "method": "fw.allow_temp",
                            "actor": "mcp",
                            "dry_run": dry_run,
                            "approval_id": args.get("approval_id").cloned().unwrap_or(Value::Null),
                            "params": {
                                "rule_name": args.get("rule_name").cloned().unwrap_or(Value::Null),
                                "iface": args.get("iface").cloned().unwrap_or(Value::Null),
                                "dest_ip": args.get("dest_ip").cloned().unwrap_or(Value::Null),
                                "port": args.get("port").cloned().unwrap_or(Value::Null),
                                "source_ips": args.get("source_ips").cloned().unwrap_or(json!([])),
                                "ttl_secs": args.get("ttl_secs").cloned().unwrap_or(json!(14400)),
                            }
                        }),
                    )
                    .await
                }
                other => Err(format!("unknown tool: {other}")),
            };

            let result = match out {
                Ok(v) => mcp_text_result(v, false),
                Err(e) => mcp_text_result(json!({ "error": e }), true),
            };
            Some(JsonRpcResponse {
                jsonrpc: "2.0",
                id,
                result: Some(result),
                error: None,
            })
        }
        _ => Some(JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(json!({ "code": -32601, "message": "method not found" })),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn mcp_initialize_list_and_compose_lint_roundtrip() {
        let client = reqwest::Client::new();
        let cfg = McpConfig {
            core_url: "http://127.0.0.1:8090".into(),
            admin_token: "test".into(),
        };

        let init = handle_jsonrpc(
            &client,
            &cfg,
            JsonRpcRequest {
                jsonrpc: "2.0".into(),
                id: Some(json!(1)),
                method: "initialize".into(),
                params: json!({}),
            },
        )
        .await
        .unwrap();
        assert_eq!(init.result.unwrap()["serverInfo"]["name"], "opsku-mcp");

        let list = handle_jsonrpc(
            &client,
            &cfg,
            JsonRpcRequest {
                jsonrpc: "2.0".into(),
                id: Some(json!(2)),
                method: "tools/list".into(),
                params: json!({}),
            },
        )
        .await
        .unwrap();
        assert_eq!(list.result.unwrap()["tools"].as_array().unwrap().len(), 6);

        let lint = handle_jsonrpc(
            &client,
            &cfg,
            JsonRpcRequest {
                jsonrpc: "2.0".into(),
                id: Some(json!(3)),
                method: "tools/call".into(),
                params: json!({
                    "name": "opsku_compose_lint",
                    "arguments": { "yaml": "services:\n  db:\n    ports:\n      - \"3306:3306\"\n" }
                }),
            },
        )
        .await
        .unwrap();
        let txt = lint.result.unwrap()["content"][0]["text"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(txt.contains("PUBLIC_DB_PORT"));
    }
}
