//! sub-gateway binary.
//!
//!   SUB_MODE=shadow SUB_ORIGIN_URL=https://deniro.onrender.com \
//!   SUB_NODES=node-a=http://10.0.0.2:7331,node-b=http://10.0.0.3:7331 \
//!   sub-gateway serve --port 8080
//!
//! See RUNBOOK.md for the leg-switch drill.

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "sub-gateway", about = "Substitute leg gateway")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the gateway.
    Serve {
        #[arg(long, default_value = "8080")]
        port: u16,
        /// origin | shadow | active
        #[arg(long, env = "SUB_MODE", default_value = "origin")]
        mode: String,
        #[arg(long, env = "SUB_ORIGIN_URL", default_value = "http://127.0.0.1:3000")]
        origin_url: String,
        /// node list, comma separated: id=url,id=url
        #[arg(long, env = "SUB_NODES", default_value = "")]
        nodes: String,
        #[arg(long, env = "SUB_DATA_DIR", default_value = "./sub-gateway-data")]
        data_dir: std::path::PathBuf,
        /// admin public keys file (one hex per line)
        #[arg(long, default_value = "./admin_pubkeys.txt")]
        admin_pubkeys: std::path::PathBuf,
        #[arg(long, env = "SUB_NODE_TOKEN")]
        node_token: Option<String>,
    },
    /// Print this gateway's public key (to be whitelisted on nodes).
    Pubkey {
        #[arg(long, env = "SUB_DATA_DIR", default_value = "./sub-gateway-data")]
        data_dir: std::path::PathBuf,
    },
}

fn parse_nodes(spec: &str) -> Vec<sub_common::NodeSpec> {
    spec.split(',')
        .filter(|s| !s.trim().is_empty())
        .filter_map(|part| {
            let (id, url) = part.split_once('=')?;
            Some(sub_common::NodeSpec {
                id: id.trim().to_string(),
                url: url.trim().trim_end_matches('/').to_string(),
                tier: "always-on".into(),
            })
        })
        .collect()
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
            mode,
            origin_url,
            nodes,
            data_dir,
            admin_pubkeys,
            node_token,
        } => {
            let cfg = sub_gateway::GatewayConfig {
                mode: sub_gateway::Mode::parse(&mode),
                origin_url,
                nodes: parse_nodes(&nodes),
                data_dir,
                admin_pubkeys: load_pubkeys(&admin_pubkeys),
                node_token,
                ..Default::default()
            };
            let st = sub_gateway::GatewayState::new(cfg)?;
            tracing::info!(
                "gateway pubkey: {} (whitelist this on every node's admin_pubkeys.txt)",
                hex::encode(st.sk.verifying_key().to_bytes())
            );
            let addr = format!("0.0.0.0:{port}");
            sub_gateway::serve(st, &addr).await?;
        }
        Cmd::Pubkey { data_dir } => {
            // reuse the same key loader through a zero-node state is
            // overkill; read the key file directly with the same format
            let path = data_dir.join("gateway.key");
            let hexs = std::fs::read_to_string(path)?;
            let seed: [u8; 32] = hex::decode(hexs.trim())?[..32]
                .try_into()
                .map_err(|_| anyhow::anyhow!("bad key length"))?;
            let sk = ed25519_dalek::SigningKey::from_bytes(&seed);
            println!("{}", hex::encode(sk.verifying_key().to_bytes()));
        }
    }
    Ok(())
}
