//! sub-node binary.
//!
//!   sub-node serve --data-dir /var/lib/substitute --node-id node-a
//!   sub-node contributor --gateway http://gw:8080 --node-id dev-laptop
//!
//! `contributor` mode is the user-device story: the device holds extra
//! ciphertext replicas and receives commands by POLLING the gateway
//! (outbound only — works behind NAT), so a laptop can donate capacity
//! without exposing ports.

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "sub-node", about = "Substitute storage node")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run an always-on storage node (public HTTP).
    Serve {
        #[arg(long, default_value = "7331")]
        port: u16,
        #[arg(long, default_value = "./sub-node-data")]
        data_dir: std::path::PathBuf,
        #[arg(long)]
        node_id: Option<String>,
        /// Capacity in MB (default 4096).
        #[arg(long, default_value_t = 4096)]
        cap_mb: u64,
        /// File with one hex admin public key per line.
        #[arg(long, default_value = "./admin_pubkeys.txt")]
        admin_pubkeys: std::path::PathBuf,
        /// Bearer token required for shard PUTs.
        #[arg(long, env = "SUB_NODE_TOKEN")]
        node_token: Option<String>,
    },
    /// Run as a NAT-friendly contributor: polls the gateway for commands
    /// and mirrors shards outbound. No inbound ports required.
    Contributor {
        #[arg(long)]
        gateway: String,
        #[arg(long)]
        node_id: String,
        #[arg(long, env = "SUB_NODE_TOKEN")]
        node_token: Option<String>,
        /// Poll interval seconds.
        #[arg(long, default_value_t = 30)]
        interval_s: u64,
        #[arg(long, default_value = "./sub-contributor-data")]
        data_dir: std::path::PathBuf,
    },
}

fn load_pubkeys(path: &std::path::PathBuf) -> Vec<String> {
    std::fs::read_to_string(path)
        .map(|s| {
            s.lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .collect()
        })
        .unwrap_or_default()
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();
    sub_slice::engine_ready().map_err(|e| anyhow::anyhow!(e))?;
    match Cli::parse().cmd {
        Cmd::Serve {
            port,
            data_dir,
            node_id,
            cap_mb,
            admin_pubkeys,
            node_token,
        } => {
            let node_id = node_id
                .unwrap_or_else(|| hostname());
            let cfg = sub_node::NodeConfig {
                node_id,
                data_dir,
                cap_mb,
                admin_pubkeys: load_pubkeys(&admin_pubkeys),
                node_token,
            };
            let st = sub_node::NodeState::new(cfg)?;
            let addr = format!("0.0.0.0:{port}");
            sub_node::serve(st, &addr).await?;
        }
        Cmd::Contributor {
            gateway,
            node_id,
            node_token,
            interval_s,
            data_dir,
        } => {
            let cfg = sub_node::NodeConfig {
                node_id: node_id.clone(),
                data_dir,
                cap_mb: 2048,
                admin_pubkeys: load_pubkeys(&std::path::PathBuf::from(
                    "./admin_pubkeys.txt",
                )),
                node_token: node_token.clone(),
            };
            let st = sub_node::NodeState::new(cfg)?;
            let client = reqwest::Client::new();
            tracing::info!(%node_id, %gateway, "contributor polling loop started");
            loop {
                let body = serde_json::json!({
                    "node_id": node_id,
                    "token": node_token,
                });
                match client
                    .post(format!("{gateway}/internal/contributor/poll"))
                    .json(&body)
                    .timeout(std::time::Duration::from_secs(10))
                    .send()
                    .await
                {
                    Ok(resp) if resp.status().is_success() => {
                        let v: serde_json::Value = resp.json().await.unwrap_or_default();
                        if let Some(cmds) = v.get("commands").and_then(|c| c.as_array()) {
                            for cv in cmds {
                                if let Ok(env) =
                                    serde_json::from_value::<sub_common::cmd::Envelope>(cv.clone())
                                {
                                    // Contributors execute only storage-safe commands;
                                    // signature verification mirrors the node admin path.
                                    let whitelist = st.admin_pubkeys.clone();
                                    if !sub_common::cmd::pubkey_accepted(
                                        &env.pubkey_hex,
                                        &whitelist,
                                    ) {
                                        tracing::warn!("contributor: unsigned command dropped");
                                        continue;
                                    }
                                    match env.verify(0, sub_common::cmd::DEFAULT_SKEW) {
                                        Ok(cmd) => {
                                            let out = match &cmd {
                                                sub_common::cmd::Command::DeleteShards {
                                                    hashes,
                                                    ..
                                                } => {
                                                    let mut n = 0;
                                                    for h in hashes {
                                                        if st.store.delete(h).unwrap_or(false) {
                                                            n += 1;
                                                        }
                                                    }
                                                    format!("deleted {n} shards")
                                                }
                                                sub_common::cmd::Command::Ping => {
                                                    format!("alive: {}", node_id)
                                                }
                                                _ => "command not supported in contributor mode"
                                                    .to_string(),
                                            };
                                            st.audit.lock().unwrap().append(
                                                &env.pubkey_hex.chars().take(16).collect::<String>(),
                                                &cmd,
                                                env.ts_ms,
                                            );
                                            let ack = serde_json::json!({
                                                "node_id": node_id,
                                                "token": node_token,
                                                "envelope": env,
                                                "result": out,
                                            });
                                            let _ = client
                                                .post(format!(
                                                    "{gateway}/internal/contributor/ack"
                                                ))
                                                .json(&ack)
                                                .send()
                                                .await;
                                        }
                                        Err(e) => tracing::warn!("bad signature: {e}"),
                                    }
                                }
                            }
                        }
                    }
                    Ok(resp) => tracing::debug!("poll -> {}", resp.status()),
                    Err(e) => tracing::debug!("poll failed: {e}"),
                }
                tokio::time::sleep(std::time::Duration::from_secs(interval_s)).await;
            }
        }
    }
    Ok(())
}

fn hostname() -> String {
    std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("HOSTNAME").ok())
        .unwrap_or_else(|| "sub-node".to_string())
}
