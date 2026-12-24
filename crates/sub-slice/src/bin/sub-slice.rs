//! sub-slice CLI — offline slice/assemble kit.
//!
//! Useful for pipelines and disaster recovery without a running mesh:
//!
//!   sub-slice slice --in photo.webp --out-dir ./shards      # writes slices + manifest.json
//!   sub-slice assemble --manifest ./shards/manifest.json --out photo.webp
//!   sub-slice selftest

use clap::{Parser, Subcommand};
use std::fs;
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "sub-slice", about = "Deniro Substitute offline slice kit")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    Selftest,
    Slice {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        out_dir: PathBuf,
        #[arg(long, default_value_t = 4096)]
        target: usize,
        #[arg(long, default_value_t = 2)]
        parity: usize,
    },
    Assemble {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
}

#[derive(serde::Serialize, serde::Deserialize)]
struct SidecarManifest {
    data_lens: Vec<usize>,
    slice_len: usize,
    plain_b3: String,
    #[serde(default)]
    slices: Vec<sub_slice::ShardRef>,
    #[serde(default)]
    object_id: String,
    #[serde(default)]
    parity_count: usize,
}

fn main() -> anyhow::Result<()> {
    match Cli::parse().cmd {
        Cmd::Selftest => {
            sub_slice::engine_ready().map_err(|e| anyhow::anyhow!(e))?;
            println!("ok: {}", sub_slice::engine_version());
        }
        Cmd::Slice {
            input,
            out_dir,
            target,
            parity,
        } => {
            let data = fs::read(&input)?;
            let cfg = sub_slice::SliceConfig {
                target,
                min: target / 4,
                max: target * 4,
                parity,
            };
            let sh = sub_slice::shard(&data, &cfg).map_err(|e| anyhow::anyhow!(e))?;
            fs::create_dir_all(&out_dir)?;
            let mut refs = Vec::new();
            for (i, s) in sh.data.iter().enumerate() {
                let hash = sub_common::b3hex(s);
                fs::write(out_dir.join(format!("d{i}.{hash}")), s)?;
                refs.push(sub_slice::ShardRef {
                    index: i,
                    hash,
                    len: s.len(),
                    node: String::new(),
                });
            }
            for (i, s) in sh.parity.iter().enumerate() {
                let hash = sub_common::b3hex(s);
                fs::write(out_dir.join(format!("p{i}.{hash}")), s)?;
            }
            let manifest = SidecarManifest {
                data_lens: sh.data_lens.clone(),
                slice_len: sh.slice_len,
                plain_b3: sub_common::b3hex(&data),
                slices: refs,
                object_id: format!("offline:{}", sub_common::b3hex(&data)[..16].to_string()),
                parity_count: sh.parity.len(),
            };
            fs::write(
                out_dir.join("manifest.json"),
                serde_json::to_vec_pretty(&manifest)?,
            )?;
            println!(
                "sliced {} bytes -> {} data slices + {} parity, slice_len={}",
                data.len(),
                sh.data.len(),
                sh.parity.len(),
                sh.slice_len
            );
        }
        Cmd::Assemble { manifest, output } => {
            let m: SidecarManifest = serde_json::from_slice(&fs::read(&manifest)?)?;
            let dir = manifest.parent().unwrap_or_else(|| std::path::Path::new("."));
            let k = m.data_lens.len();
            let mut present: Vec<Option<Vec<u8>>> = Vec::with_capacity(k + m.parity_count);
            let mut recovered = 0usize;
            for (i, len) in m.data_lens.iter().enumerate() {
                // find the data slice file by prefix d{i}.
                let mut found = None;
                for e in fs::read_dir(dir)? {
                    let e = e?;
                    let name = e.file_name().to_string_lossy().into_owned();
                    if let Some(rest) = name.strip_prefix(&format!("d{i}.")) {
                        found = Some((e.path(), rest.to_string()));
                        break;
                    }
                }
                match found {
                    Some((p, hash)) => {
                        let bytes = fs::read(&p)?;
                        if sub_common::b3hex(&bytes) != hash {
                            anyhow::bail!("slice {i} corrupted (hash mismatch)");
                        }
                        present.push(Some(bytes));
                    }
                    None => {
                        present.push(None);
                        recovered += 1;
                        eprintln!("slice {i} missing, will attempt parity recovery");
                    }
                }
            }
            for i in 0..m.parity_count {
                let mut found = None;
                for e in fs::read_dir(dir)? {
                    let e = e?;
                    let name = e.file_name().to_string_lossy().into_owned();
                    if let Some(rest) = name.strip_prefix(&format!("p{i}.")) {
                        found = Some((e.path(), rest.to_string()));
                        break;
                    }
                }
                match found {
                    Some((p, hash)) => {
                        let bytes = fs::read(&p)?;
                        if sub_common::b3hex(&bytes) != hash {
                            anyhow::bail!("parity {i} corrupted");
                        }
                        present.push(Some(bytes));
                    }
                    None => {
                        present.push(None);
                        eprintln!("parity {i} missing, will attempt rebuild");
                    }
                }
            }
            let padded = sub_slice::reconstruct(&present, &m.data_lens, m.slice_len).map_err(|e| anyhow::anyhow!(e))?;
            let obj = sub_slice::reassemble(&padded[..k], &m.data_lens);
            if sub_common::b3hex(&obj) != m.plain_b3 {
                anyhow::bail!("reassembled object hash mismatch");
            }
            fs::write(&output, &obj)?;
            println!(
                "assembled {} bytes ({} slices recovered from parity), hash ok",
                obj.len(),
                recovered
            );
        }
    }
    Ok(())
}
