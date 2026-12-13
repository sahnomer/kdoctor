//! Reading and writing the shared fixture format (`scenarios/SCHEMA.md`).
//!
//! ```text
//! <dir>/k8s.json       {"items": [...]}            (optional)
//! <dir>/metrics.json   {"series": [...]}           (optional)
//! <dir>/logs.jsonl     one LogRecord per line      (optional)
//! <dir>/aws.json       {"service:Operation": ...}  (optional)
//! <dir>/snapshot.json  SnapshotMeta                (optional, written by `kdoctor snapshot`)
//! ```

use std::fs;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{AwsData, ClusterSnapshot, LogRecord, Series, SnapshotMeta};

pub const K8S_FILE: &str = "k8s.json";
pub const METRICS_FILE: &str = "metrics.json";
pub const LOGS_FILE: &str = "logs.jsonl";
pub const AWS_FILE: &str = "aws.json";
pub const META_FILE: &str = "snapshot.json";

#[derive(Debug, thiserror::Error)]
pub enum FixtureError {
    #[error("{0} is not a directory")]
    NotADirectory(PathBuf),
    #[error("reading {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("parsing {path}{}: {source}", line.map(|l| format!(" line {l}")).unwrap_or_default())]
    Parse {
        path: PathBuf,
        line: Option<usize>,
        #[source]
        source: serde_json::Error,
    },
}

#[derive(Deserialize, Serialize, Default)]
struct K8sDoc {
    #[serde(default)]
    items: Vec<Value>,
}

#[derive(Deserialize, Serialize, Default)]
struct MetricsDoc {
    #[serde(default)]
    series: Vec<Series>,
}

fn io_err(path: &Path) -> impl FnOnce(std::io::Error) -> FixtureError + '_ {
    move |source| FixtureError::Io {
        path: path.to_owned(),
        source,
    }
}

fn read_json<T: for<'de> Deserialize<'de> + Default>(path: &Path) -> Result<T, FixtureError> {
    if !path.exists() {
        return Ok(T::default());
    }
    let file = fs::File::open(path).map_err(io_err(path))?;
    serde_json::from_reader(BufReader::new(file)).map_err(|source| FixtureError::Parse {
        path: path.to_owned(),
        line: None,
        source,
    })
}

fn read_jsonl(path: &Path) -> Result<Vec<LogRecord>, FixtureError> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let file = fs::File::open(path).map_err(io_err(path))?;
    let mut out = Vec::new();
    for (i, line) in BufReader::new(file).lines().enumerate() {
        let line = line.map_err(io_err(path))?;
        if line.trim().is_empty() {
            continue;
        }
        out.push(
            serde_json::from_str(&line).map_err(|source| FixtureError::Parse {
                path: path.to_owned(),
                line: Some(i + 1),
                source,
            })?,
        );
    }
    Ok(out)
}

fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), FixtureError> {
    let file = fs::File::create(path).map_err(io_err(path))?;
    let mut w = BufWriter::new(file);
    serde_json::to_writer_pretty(&mut w, value).map_err(|source| FixtureError::Parse {
        path: path.to_owned(),
        line: None,
        source,
    })?;
    w.write_all(b"\n").map_err(io_err(path))?;
    w.flush().map_err(io_err(path))
}

impl ClusterSnapshot {
    /// Loads a fixture directory. Missing files are treated as empty.
    pub fn load_dir(dir: impl AsRef<Path>) -> Result<Self, FixtureError> {
        let dir = dir.as_ref();
        if !dir.is_dir() {
            return Err(FixtureError::NotADirectory(dir.to_owned()));
        }
        let k8s: K8sDoc = read_json(&dir.join(K8S_FILE))?;
        let metrics: MetricsDoc = read_json(&dir.join(METRICS_FILE))?;
        let logs = read_jsonl(&dir.join(LOGS_FILE))?;
        let aws: AwsData = read_json(&dir.join(AWS_FILE))?;
        let mut meta: SnapshotMeta = read_json(&dir.join(META_FILE))?;
        if meta.source.is_empty() {
            meta.source = format!("fixture:{}", dir.display());
        }
        Ok(Self::from_parts(meta, k8s.items, metrics.series, logs, aws))
    }

    /// Writes the snapshot in fixture format, creating `dir` if needed.
    pub fn write_dir(&self, dir: impl AsRef<Path>) -> Result<(), FixtureError> {
        let dir = dir.as_ref();
        fs::create_dir_all(dir).map_err(io_err(dir))?;
        write_json(
            &dir.join(K8S_FILE),
            &K8sDoc {
                items: self.objects.clone(),
            },
        )?;
        write_json(
            &dir.join(METRICS_FILE),
            &MetricsDoc {
                series: self.metrics.clone(),
            },
        )?;
        if !self.aws.is_empty() {
            write_json(&dir.join(AWS_FILE), &self.aws)?;
        }
        write_json(&dir.join(META_FILE), &self.meta)?;

        let path = dir.join(LOGS_FILE);
        let file = fs::File::create(&path).map_err(io_err(&path))?;
        let mut w = BufWriter::new(file);
        for rec in &self.logs {
            serde_json::to_writer(&mut w, rec).map_err(|source| FixtureError::Parse {
                path: path.clone(),
                line: None,
                source,
            })?;
            w.write_all(b"\n").map_err(io_err(&path))?;
        }
        w.flush().map_err(io_err(&path))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn round_trips_through_disk() {
        let dir = tempfile::tempdir().unwrap();
        let mut snap = ClusterSnapshot::from_k8s_json(json!({"items": [
            {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "p", "namespace": "a"}}
        ]}));
        snap.logs.push(LogRecord::new("a/p/app", "hello"));
        snap.metrics.push(Series {
            name: "m".into(),
            labels: Default::default(),
            points: vec![(1.0, 2.0)],
        });
        snap.write_dir(dir.path()).unwrap();

        let back = ClusterSnapshot::load_dir(dir.path()).unwrap();
        assert_eq!(back.k8s.pods.len(), 1);
        assert_eq!(back.logs.len(), 1);
        assert_eq!(back.metrics[0].points, vec![(1.0, 2.0)]);
    }

    #[test]
    fn reports_line_numbers_for_bad_jsonl() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join(LOGS_FILE),
            "{\"message\":\"ok\"}\n\nnot json\n",
        )
        .unwrap();
        let err = ClusterSnapshot::load_dir(dir.path()).unwrap_err();
        assert!(err.to_string().contains("line 3"), "{err}");
    }

    #[test]
    fn rejects_missing_dir() {
        assert!(matches!(
            ClusterSnapshot::load_dir("/definitely/not/here"),
            Err(FixtureError::NotADirectory(_))
        ));
    }
}
