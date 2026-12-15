"""Step: group flows by behaviour, ignoring who sent them (Jesus's ml_hdbscan_*.ipynb notebooks).

Input:  <results>/pcap/results/sorted_enriched_port_{22,80}.csv   (written by pcap_enrich)
        falls back to merged_enriched_*, then to the plain flow tables.
Output: <results>/pcap/results/clustered_port_<N>.csv
        the same flows, in the same order, plus two columns:
          cluster              HDBSCAN label, -1 = noise (rare / atypical flows)
          cluster_probability  how firmly the flow belongs to its cluster
        and cluster_heatmap_port_<N>.png, the cluster profiles by feature (noise left out),
        cluster_umap_port_<N>.png, a 2-D map of the flows coloured by cluster,
        clusters/port_<N>/NN_representative.csv and NN_anomalous.csv, 50 example flows per cluster.

Why: an IP address says who sent a flow, not what it did. The clustering never sees IPs, MACs,
ports or timestamps, only packet sizes, timing, TCP flags and the like. Flows that behave the
same end up together whoever sent them, and pcap_verdict judges those groups, not addresses.

Same recipe as the notebooks: drop identifiers -> RobustScaler, clip to +-5 -> PCA keeping 99% of the
variance -> HDBSCAN (min_cluster_size 150, min_samples 20). Port 22 uses 'eom' with epsilon 0.5, port 80 uses 'leaf'
with epsilon 1.0, as in the "BEST RUN" cells. The model is fitted on a random sample (seed 42),
and every other flow is assigned with hdbscan.approximate_predict.
"""
import logging
import warnings

import numpy as np
import pandas as pd

from ...config import MissingInput

NAME = "pcap_cluster"
log = logging.getLogger("honeynet")

PORT_CONFIG = {
    22: {"method": "eom", "epsilon": 0.5, "fit_sample": 50_000},
    80: {"method": "leaf", "epsilon": 1.0, "fit_sample": 200_000},
}
MIN_CLUSTER_SIZE = 150
MIN_SAMPLES = 20
PCA_VARIANCE = 0.99
SEED = 42
SMALL_DATA = 3000          # below this many flows 150 is too coarse, see _sizes()
PREDICT_BATCH = 50_000
EXAMPLES_PER_CLUSTER = 50  # representative / anomalous flows saved per cluster
UMAP_MAX_POINTS = 20_000   # the UMAP picture is drawn on a random sample, it is slow on more

# Columns the notebooks drop before clustering. Union of the port 22 and port 80 lists.
DROP = [
    # our own output, in case a clustered file is read again
    "cluster", "cluster_probability", "port",
    # identifiers
    "id", "expiration_id", "src_ip", "dst_ip", "src_mac", "dst_mac", "src_oui", "dst_oui", "src_port", "dst_port",
    # strings
    "application_name", "application_category_name", "client_fingerprint", "server_fingerprint",
    "requested_server_name", "user_agent", "content_type",
    # would leak time
    "bidirectional_first_seen_ms", "bidirectional_last_seen_ms", "src2dst_first_seen_ms", "src2dst_last_seen_ms",
    "dst2src_first_seen_ms", "dst2src_last_seen_ms", "splt_direction", "splt_ps", "splt_piat_ms",
    # Zeek enrichment, kept for judging the clusters afterwards, not for forming them
    "auth_attempts", "auth_success", "clients", "servers", "ssh_versions", "cipher_algs", "mac_algs", "kex_algs",
    "host_key_algs", "compression_algs", "host_keys", "ssh_record_count",
    "user_agent_x", "content_type_x", "uri", "method", "host", "user_agent_y", "status_code", "status_msg",
    "response_body_len", "content_type_y", "http_request_count", "unique_uri_count",
]

FLOW_FILES = ["sorted_enriched_port_{p}.csv", "merged_enriched_port_{p}.csv",
              "sorted_csv_port_{p}.csv", "merged_csv_port_{p}.csv"]


def find_flow_file(results, port):
    for pattern in FLOW_FILES:
        path = results / pattern.format(p=port)
        if path.exists():
            return path
    return None


def feature_matrix(df):
    """The numeric behaviour features of a flow table, as the notebooks build them."""
    X = df.drop(columns=[c for c in DROP if c in df.columns])
    if "application_confidence" in X:
        X["is_high_confidence"] = (pd.to_numeric(X["application_confidence"], errors="coerce") >= 4).astype(int)
        X = X.drop(columns="application_confidence")
    if "tunnel_id" in X:
        X = pd.get_dummies(X, columns=["tunnel_id"], dtype=int)
    non_numeric = [c for c in X.columns if not (pd.api.types.is_numeric_dtype(X[c]) or pd.api.types.is_bool_dtype(X[c]))]
    if non_numeric:
        log.info("clustering ignores non-numeric columns: %s", ", ".join(non_numeric))
        X = X.drop(columns=non_numeric)
    X = X.astype(float).replace([np.inf, -np.inf], np.nan)
    bad = int(X.isna().sum().sum())
    if bad:
        log.warning("%d missing/infinite feature values set to 0", bad)
        X = X.fillna(0.0)
    return X.loc[:, X.nunique() > 1]    # constant columns carry no information


def _sizes(n):
    """150 / 20 as in the notebooks. Very small inputs (tests) get proportionally smaller values."""
    if n >= SMALL_DATA:
        return MIN_CLUSTER_SIZE, MIN_SAMPLES
    size = max(10, n // 20)
    log.warning("only %d flows: using min_cluster_size=%d instead of %d. Results on this little data are rough",
                n, size, MIN_CLUSTER_SIZE)
    return size, min(MIN_SAMPLES, size)


def cluster_flows(df, config):
    """Return (labels, probabilities, reduced), one entry per row of df, in the same order.
    reduced is the PCA-projected feature matrix the clusters were found in."""
    import hdbscan
    from sklearn.decomposition import PCA
    from sklearn.preprocessing import RobustScaler

    n = len(df)
    X = feature_matrix(df)
    log.info("clustering %d flows on %d features", n, X.shape[1])
    scaled = np.clip(RobustScaler().fit_transform(X.to_numpy()), -5, 5)

    cumulative = np.cumsum(PCA().fit(scaled).explained_variance_ratio_)
    components = int(np.argmax(cumulative >= PCA_VARIANCE)) + 1
    reduced = PCA(n_components=components).fit_transform(scaled)

    rng = np.random.default_rng(SEED)
    fit_idx = np.arange(n) if n <= config["fit_sample"] else np.sort(rng.choice(n, config["fit_sample"], replace=False))
    size, samples = _sizes(len(fit_idx))
    clusterer = hdbscan.HDBSCAN(
        min_cluster_size=size, min_samples=samples,
        cluster_selection_epsilon=config["epsilon"], cluster_selection_method=config["method"],
        prediction_data=True,
    ).fit(reduced[fit_idx])

    labels = np.full(n, -1, dtype=int)
    probs = np.zeros(n)
    labels[fit_idx] = clusterer.labels_
    probs[fit_idx] = clusterer.probabilities_

    rest = np.setdiff1d(np.arange(n), fit_idx, assume_unique=True)
    if len(rest) and clusterer.labels_.max() >= 0:
        for start in range(0, len(rest), PREDICT_BATCH):
            part = rest[start:start + PREDICT_BATCH]
            pred, strength = hdbscan.approximate_predict(clusterer, reduced[part])
            labels[part] = pred
            probs[part] = strength
    return labels, probs, reduced


def draw_heatmap(df, labels, path):
    """Cluster profiles by flow feature, as in the notebooks' hdbscan_feature_map.png.

    One row per cluster, one column per feature: the cluster's mean, scaled 0..1 across clusters.
    Noise (-1) is left out, like in the notebooks.
    """
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    X = feature_matrix(df)
    means = X[labels >= 0].groupby(labels[labels >= 0]).mean()
    if len(means) < 2:
        log.info("fewer than 2 clusters, no heatmap")
        return False
    spread = (means.max() - means.min()).replace(0, np.nan)
    normalized = ((means - means.min()) / spread).fillna(0.0)

    fig, ax = plt.subplots(figsize=(24, 14))
    image = ax.imshow(normalized.to_numpy(), cmap="coolwarm", aspect="auto", vmin=0, vmax=1)
    ax.set_xticks(range(len(normalized.columns)), normalized.columns, rotation=90, fontsize=8)
    ax.set_yticks(range(len(normalized.index)), normalized.index)
    ax.set_ylabel("cluster")
    ax.set_title("Cluster profiles by flow feature (HDBSCAN, noise left out)")
    fig.colorbar(image, ax=ax, fraction=0.02, label="cluster mean, scaled across clusters")
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)
    return True


def save_examples(df, labels, folder):
    """Per cluster, the flows HDBSCAN is surest about (representative) and least sure about (anomalous).

    Same as the notebooks' NN_representative.csv / NN_anomalous.csv.
    """
    folder.mkdir(parents=True, exist_ok=True)
    for old in list(folder.glob("*_representative.csv")) + list(folder.glob("*_anomalous.csv")):
        old.unlink()
    for cluster in sorted(set(labels) - {-1}):
        members = df[labels == cluster].sort_values("cluster_probability", ascending=False, kind="stable")
        members.head(EXAMPLES_PER_CLUSTER).to_csv(folder / f"{cluster:02d}_representative.csv", index=False)
        members.tail(EXAMPLES_PER_CLUSTER).iloc[::-1].to_csv(folder / f"{cluster:02d}_anomalous.csv", index=False)


def draw_umap(reduced, labels, path):
    """2-D map of the flows coloured by cluster, noise in grey (notebooks' hdbscan_umap.png)."""
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import umap

    n = len(labels)
    rng = np.random.default_rng(SEED)
    idx = np.arange(n) if n <= UMAP_MAX_POINTS else np.sort(rng.choice(n, UMAP_MAX_POINTS, replace=False))
    with warnings.catch_warnings():     # UMAP warns that a seed means one thread, and that its defaults will change
        warnings.simplefilter("ignore")
        projection = umap.UMAP(n_components=2, n_neighbors=30, min_dist=0.1, random_state=SEED).fit_transform(reduced[idx])
    sub = labels[idx]
    clustered = sub != -1

    fig, ax = plt.subplots(figsize=(10, 7))
    ax.scatter(projection[~clustered, 0], projection[~clustered, 1], c="lightgrey", s=3, alpha=0.2, label="noise")
    points = ax.scatter(projection[clustered, 0], projection[clustered, 1], c=sub[clustered],
                        cmap="viridis", s=15, alpha=0.8)
    fig.colorbar(points, ax=ax, label="cluster")
    ax.set_title(f"UMAP coloured by HDBSCAN cluster ({len(idx)} of {n} flows)")
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)


def run(cfg):
    results = cfg.results_dir / "pcap" / "results"
    done = 0
    for port, config in PORT_CONFIG.items():
        path = find_flow_file(results, port) if results.is_dir() else None
        if path is None:
            continue
        df = pd.read_csv(path, low_memory=False)
        if len(df) < 20:
            log.warning("port %d: only %d flows, not clustering", port, len(df))
            continue
        labels, probs, reduced = cluster_flows(df, config)
        df["cluster"] = labels
        df["cluster_probability"] = probs
        out = results / f"clustered_port_{port}.csv"
        df.to_csv(out, index=False)
        try:
            draw_heatmap(df, labels, results / f"cluster_heatmap_port_{port}.png")
        except Exception as e:      # the picture is a bonus, never fail the step for it
            log.warning("port %d: heatmap not drawn: %s", port, e)
        try:
            save_examples(df, labels, results / "clusters" / f"port_{port}")
        except Exception as e:
            log.warning("port %d: example flows not saved: %s", port, e)
        try:
            draw_umap(reduced, labels, results / f"cluster_umap_port_{port}.png")
        except Exception as e:      # umap-learn missing, or too little data
            log.warning("port %d: UMAP picture not drawn: %s", port, e)
        sizes = pd.Series(labels[labels >= 0]).value_counts()
        log.info("port %d: %d flows -> %d clusters (largest %s), %.1f%% noise, wrote %s",
                 port, len(df), len(sizes), int(sizes.iloc[0]) if len(sizes) else 0,
                 100 * float((labels == -1).mean()), out.name)
        done += 1
    if not done:
        raise MissingInput(f"no flow tables for ports {sorted(PORT_CONFIG)} in {results}. Run pcap_flows first.")
