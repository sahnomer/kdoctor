//! Live data sources (feature `live`): kube-rs for the Kubernetes API and a
//! blocking HTTP client for the Prometheus API.
//!
//! Everything here is read-only: `list` calls, `pods/log` reads and Prometheus
//! `query_range`. Secrets are listed as metadata only. The collection policy
//! lives in [`crate::snapshot::collect`] and is tested with mocks; this module
//! is a thin adapter.

use std::fmt::Debug;
use std::time::Duration;

use anyhow::Context as _;
use jiff::Timestamp;
use k8s_openapi::api::apps::v1::{DaemonSet, Deployment, ReplicaSet, StatefulSet};
use k8s_openapi::api::autoscaling::v2::HorizontalPodAutoscaler;
use k8s_openapi::api::core::v1::{
    ConfigMap, Endpoints, Event, Namespace, Node, PersistentVolume, PersistentVolumeClaim, Pod,
    Secret, Service, ServiceAccount,
};
use k8s_openapi::api::networking::v1::NetworkPolicy;
use k8s_openapi::api::policy::v1::PodDisruptionBudget;
use k8s_openapi::api::storage::v1::StorageClass;
use kube::api::{Api, ListParams, LogParams};
use kube::config::KubeConfigOptions;
use kube::{Client, Config};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::snapshot::ClusterSnapshot;
use crate::snapshot::collect::{
    self, ClusterApi, CollectOptions, LogRequest, MetricQuery, MetricsApi, ResourceKind,
};

/// Installs the process-wide rustls crypto provider (aws-lc-rs). Idempotent.
pub fn init_tls() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// [`ClusterApi`] backed by kube-rs.
pub struct KubeClusterApi {
    client: Client,
}

impl KubeClusterApi {
    /// Connects using kubeconfig (optionally a specific context) or in-cluster config.
    pub async fn connect(context: Option<&str>) -> anyhow::Result<Self> {
        init_tls();
        let config = match context {
            Some(ctx) => Config::from_kubeconfig(&KubeConfigOptions {
                context: Some(ctx.to_owned()),
                ..Default::default()
            })
            .await
            .with_context(|| format!("loading kubeconfig context `{ctx}`"))?,
            None => Config::infer().await.context("inferring kube config")?,
        };
        Ok(Self {
            client: Client::try_from(config)?,
        })
    }
}

async fn list_all<K>(api: Api<K>) -> anyhow::Result<Vec<Value>>
where
    K: kube::Resource + Clone + DeserializeOwned + Serialize + Debug,
{
    let mut out = Vec::new();
    let mut params = ListParams::default().limit(500);
    loop {
        let page = api.list(&params).await?;
        for item in page.items {
            out.push(serde_json::to_value(&item)?);
        }
        match page.metadata.continue_.filter(|t| !t.is_empty()) {
            Some(token) => params = params.continue_token(&token),
            None => break,
        }
    }
    Ok(out)
}

macro_rules! list_kind {
    ($client:expr, $ns:expr, $ty:ty) => {
        match $ns {
            Some(ns) => list_all(Api::<$ty>::namespaced($client.clone(), ns)).await,
            None => list_all(Api::<$ty>::all($client.clone())).await,
        }
    };
    (cluster $client:expr, $ty:ty) => {
        list_all(Api::<$ty>::all($client.clone())).await
    };
}

impl ClusterApi for KubeClusterApi {
    async fn list(&self, kind: ResourceKind, ns: Option<&str>) -> anyhow::Result<Vec<Value>> {
        let c = &self.client;
        match kind {
            ResourceKind::Namespace => list_kind!(cluster c, Namespace),
            ResourceKind::Node => list_kind!(cluster c, Node),
            ResourceKind::PersistentVolume => list_kind!(cluster c, PersistentVolume),
            ResourceKind::StorageClass => list_kind!(cluster c, StorageClass),
            ResourceKind::Pod => list_kind!(c, ns, Pod),
            ResourceKind::Deployment => list_kind!(c, ns, Deployment),
            ResourceKind::ReplicaSet => list_kind!(c, ns, ReplicaSet),
            ResourceKind::StatefulSet => list_kind!(c, ns, StatefulSet),
            ResourceKind::DaemonSet => list_kind!(c, ns, DaemonSet),
            ResourceKind::Service => list_kind!(c, ns, Service),
            ResourceKind::Endpoints => list_kind!(c, ns, Endpoints),
            ResourceKind::Event => list_kind!(c, ns, Event),
            ResourceKind::ConfigMap => list_kind!(c, ns, ConfigMap),
            ResourceKind::ServiceAccount => list_kind!(c, ns, ServiceAccount),
            ResourceKind::PersistentVolumeClaim => list_kind!(c, ns, PersistentVolumeClaim),
            ResourceKind::HorizontalPodAutoscaler => list_kind!(c, ns, HorizontalPodAutoscaler),
            ResourceKind::PodDisruptionBudget => list_kind!(c, ns, PodDisruptionBudget),
            ResourceKind::NetworkPolicy => list_kind!(c, ns, NetworkPolicy),
            ResourceKind::Secret => {
                // Metadata only: secret values never leave the API server.
                let api: Api<Secret> = match ns {
                    Some(ns) => Api::namespaced(c.clone(), ns),
                    None => Api::all(c.clone()),
                };
                let list = api.list_metadata(&ListParams::default()).await?;
                Ok(list
                    .items
                    .into_iter()
                    .map(|m| json!({"apiVersion": "v1", "kind": "Secret", "metadata": m.metadata}))
                    .collect())
            }
        }
    }

    async fn logs(&self, req: &LogRequest) -> anyhow::Result<String> {
        let api: Api<Pod> = Api::namespaced(self.client.clone(), &req.namespace);
        let params = LogParams {
            container: Some(req.container.clone()),
            previous: req.previous,
            tail_lines: Some(req.tail_lines),
            timestamps: true,
            ..Default::default()
        };
        Ok(api.logs(&req.pod, &params).await?)
    }

    async fn server_version(&self) -> anyhow::Result<Option<String>> {
        let info = self.client.apiserver_version().await?;
        let minor: String = info
            .minor
            .chars()
            .take_while(char::is_ascii_digit)
            .collect();
        Ok(Some(format!("{}.{minor}", info.major)))
    }
}

/// [`MetricsApi`] for any Prometheus-compatible HTTP API (Prometheus, Thanos,
/// Mimir, VictoriaMetrics). Amazon Managed Prometheus needs SigV4 and is not
/// supported yet.
pub struct PrometheusHttp {
    base_url: String,
    agent: ureq::Agent,
}

impl PrometheusHttp {
    pub fn new(base_url: &str) -> Self {
        init_tls();
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(30)))
            .http_status_as_error(false)
            .build()
            .into();
        Self {
            base_url: base_url.trim_end_matches('/').to_owned(),
            agent,
        }
    }
}

impl MetricsApi for PrometheusHttp {
    fn query_range(
        &self,
        query: &str,
        start: Timestamp,
        end: Timestamp,
        step_secs: u64,
    ) -> anyhow::Result<Value> {
        let url = format!("{}/api/v1/query_range", self.base_url);
        let mut resp = self
            .agent
            .get(&url)
            .query("query", query)
            .query("start", start.as_second().to_string())
            .query("end", end.as_second().to_string())
            .query("step", step_secs.to_string())
            .call()
            .with_context(|| format!("GET {url}"))?;
        resp.body_mut()
            .read_json::<Value>()
            .context("decoding prometheus response")
    }
}

/// Options for a live snapshot.
#[derive(Debug, Clone, Default)]
pub struct LiveOptions {
    pub context: Option<String>,
    pub namespace: Option<String>,
    pub prometheus: Option<String>,
    pub rps_query: Option<String>,
    pub metrics_window_secs: u64,
}

/// Collects a full snapshot from the current (or given) kube context.
pub fn snapshot(opts: &LiveOptions) -> anyhow::Result<ClusterSnapshot> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let collect_opts = CollectOptions {
        namespace: opts.namespace.clone(),
        source: format!(
            "live:{}",
            opts.context.as_deref().unwrap_or("current-context")
        ),
        ..Default::default()
    };
    let mut snap = runtime.block_on(async {
        let api = KubeClusterApi::connect(opts.context.as_deref()).await?;
        collect::collect(&api, &collect_opts).await
    })?;
    snap.meta.cluster = opts.context.clone();
    snap.meta.captured_at = Some(Timestamp::now());

    if let Some(url) = &opts.prometheus {
        let prom = PrometheusHttp::new(url);
        let queries = MetricQuery::defaults(opts.namespace.as_deref(), opts.rps_query.as_deref());
        let end = Timestamp::now();
        let window = if opts.metrics_window_secs == 0 {
            3600
        } else {
            opts.metrics_window_secs
        };
        let (series, warnings) = collect::collect_metrics(&prom, &queries, end, window, 30);
        snap.metrics = series;
        snap.warnings.extend(warnings);
    }
    Ok(snap)
}
