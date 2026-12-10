use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use opsku_protocol::{
    Capability, Envelope, FrameKind, LogsChunk, LogsSubscribe, LogsUnsubscribe, MAX_LOG_TAIL_LINES,
    TermClose, TermData, TermOpen, TermResize, is_valid_safe_name,
};
use portable_pty::{CommandBuilder, MasterPty, PtySize, native_pty_system};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::AgentConfig;

struct PtyHandle {
    writer: Arc<Mutex<Box<dyn Write + Send>>>,
    master: Arc<Mutex<Box<dyn MasterPty + Send>>>,
    reader_task: JoinHandle<()>,
}

#[derive(Default)]
pub struct StreamManager {
    ptys: HashMap<Uuid, PtyHandle>,
    logs: HashMap<Uuid, JoinHandle<()>>,
}

impl StreamManager {
    pub fn shutdown_all(&mut self) {
        for (_, pty) in self.ptys.drain() {
            pty.reader_task.abort();
        }
        for (_, h) in self.logs.drain() {
            h.abort();
        }
    }

    pub async fn handle_stream_frame(
        &mut self,
        cfg: &AgentConfig,
        env: Envelope,
        out_tx: &mpsc::Sender<Envelope>,
    ) {
        match env.msg_type.as_str() {
            "term.open" => {
                let Ok(open) = serde_json::from_value::<TermOpen>(env.payload) else {
                    return;
                };
                if let Err((_, err)) = cfg.ensure_capability(Capability::Shell) {
                    let close = Envelope::new(
                        FrameKind::Stream,
                        "term.close",
                        serde_json::to_value(TermClose {
                            channel_id: open.channel_id,
                            reason: Some(format!("CAPABILITY_DENIED: {err}")),
                        })
                        .unwrap_or_default(),
                    );
                    let _ = out_tx.send(close).await;
                    return;
                }
                self.open_pty(open, out_tx.clone()).await;
            }
            "term.data" => {
                let Ok(data) = serde_json::from_value::<TermData>(env.payload) else {
                    return;
                };
                if let Some(pty) = self.ptys.get(&data.channel_id)
                    && let Ok(bytes) = B64.decode(&data.data_b64)
                {
                    let w = pty.writer.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        if let Ok(mut guard) = w.lock() {
                            let _ = guard.write_all(&bytes);
                            let _ = guard.flush();
                        }
                    })
                    .await;
                }
            }
            "term.resize" => {
                let Ok(rs) = serde_json::from_value::<TermResize>(env.payload) else {
                    return;
                };
                if let Some(pty) = self.ptys.get(&rs.channel_id) {
                    let m = pty.master.clone();
                    let cols = rs.cols.clamp(20, 400);
                    let rows = rs.rows.clamp(5, 200);
                    let _ = tokio::task::spawn_blocking(move || {
                        if let Ok(guard) = m.lock() {
                            let _ = guard.resize(PtySize {
                                rows,
                                cols,
                                pixel_width: 0,
                                pixel_height: 0,
                            });
                        }
                    })
                    .await;
                }
            }
            "term.close" => {
                if let Ok(close) = serde_json::from_value::<TermClose>(env.payload)
                    && let Some(pty) = self.ptys.remove(&close.channel_id)
                {
                    pty.reader_task.abort();
                }
            }
            "logs.subscribe" => {
                let Ok(sub) = serde_json::from_value::<LogsSubscribe>(env.payload) else {
                    return;
                };
                if cfg.ensure_capability(Capability::Observe).is_err()
                    || !is_valid_safe_name(&sub.target)
                {
                    return;
                }
                self.start_logs(sub, out_tx.clone());
            }
            "logs.unsubscribe" => {
                if let Ok(unsub) = serde_json::from_value::<LogsUnsubscribe>(env.payload)
                    && let Some(h) = self.logs.remove(&unsub.channel_id)
                {
                    h.abort();
                }
            }
            _ => {}
        }
    }

    async fn open_pty(&mut self, open: TermOpen, out_tx: mpsc::Sender<Envelope>) {
        let pty_system = native_pty_system();
        let pair = match pty_system.openpty(PtySize {
            rows: open.rows.clamp(5, 200),
            cols: open.cols.clamp(20, 400),
            pixel_width: 0,
            pixel_height: 0,
        }) {
            Ok(p) => p,
            Err(e) => {
                let _ = out_tx
                    .send(Envelope::new(
                        FrameKind::Stream,
                        "term.close",
                        serde_json::to_value(TermClose {
                            channel_id: open.channel_id,
                            reason: Some(format!("openpty failed: {e}")),
                        })
                        .unwrap_or_default(),
                    ))
                    .await;
                return;
            }
        };

        let shell = std::env::var("SHELL")
            .ok()
            .filter(|s| Path::new(s).exists())
            .unwrap_or_else(|| "/bin/sh".to_string());
        let cmd = CommandBuilder::new(shell);
        if let Err(e) = pair.slave.spawn_command(cmd) {
            let _ = out_tx
                .send(Envelope::new(
                    FrameKind::Stream,
                    "term.close",
                    serde_json::to_value(TermClose {
                        channel_id: open.channel_id,
                        reason: Some(format!("spawn shell failed: {e}")),
                    })
                    .unwrap_or_default(),
                ))
                .await;
            return;
        }
        drop(pair.slave);

        let Ok(mut reader) = pair.master.try_clone_reader() else {
            return;
        };
        let Ok(writer) = pair.master.take_writer() else {
            return;
        };

        let ch_id = open.channel_id;
        let reader_task = tokio::task::spawn_blocking(move || {
            let mut buf = [0u8; 4096];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) | Err(_) => {
                        let _ = out_tx.blocking_send(Envelope::new(
                            FrameKind::Stream,
                            "term.close",
                            serde_json::to_value(TermClose {
                                channel_id: ch_id,
                                reason: Some("eof".into()),
                            })
                            .unwrap_or_default(),
                        ));
                        break;
                    }
                    Ok(n) => {
                        let frame = Envelope::new(
                            FrameKind::Stream,
                            "term.data",
                            serde_json::to_value(TermData {
                                channel_id: ch_id,
                                data_b64: B64.encode(&buf[..n]),
                            })
                            .unwrap_or_default(),
                        );
                        if out_tx.blocking_send(frame).is_err() {
                            break;
                        }
                    }
                }
            }
        });

        self.ptys.insert(
            open.channel_id,
            PtyHandle {
                writer: Arc::new(Mutex::new(writer)),
                master: Arc::new(Mutex::new(pair.master)),
                reader_task,
            },
        );
    }

    fn start_logs(&mut self, sub: LogsSubscribe, out_tx: mpsc::Sender<Envelope>) {
        let tail = sub.tail.clamp(1, MAX_LOG_TAIL_LINES).to_string();
        let ch_id = sub.channel_id;
        let handle = tokio::spawn(async move {
            let mut cmd = match sub.source.as_str() {
                "docker" if Path::new("/var/run/docker.sock").exists() => {
                    let mut c = Command::new("docker");
                    c.args(["logs", "-f", "--tail", &tail, &sub.target]);
                    c
                }
                "systemd" if Path::new("/run/systemd/system").exists() => {
                    let mut c = Command::new("journalctl");
                    c.args(["-f", "-n", &tail, "-u", &sub.target, "--no-pager"]);
                    c
                }
                _ => return,
            };
            cmd.stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .kill_on_drop(true);
            let Ok(mut child) = cmd.spawn() else { return };
            if let Some(stdout) = child.stdout.take() {
                let mut lines = BufReader::new(stdout).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let frame = Envelope::new(
                        FrameKind::Stream,
                        "logs.chunk",
                        serde_json::to_value(LogsChunk {
                            channel_id: ch_id,
                            line,
                        })
                        .unwrap_or_default(),
                    );
                    if out_tx.send(frame).await.is_err() {
                        break;
                    }
                }
            }
            let _ = child.kill().await;
        });
        if let Some(prev) = self.logs.insert(sub.channel_id, handle) {
            prev.abort();
        }
    }
}
