// Package envconfig owns every environment variable the agent reads. Each
// name has a Key* constant; accessors re-read on every call so flags can flip
// without a restart. System env vars (PATH, KUBECONFIG, ...) stay at callsites.
package envconfig

import (
	"os"
	"time"

	envutil "github.com/projectdiscovery/utils/env"
)

// ---------- Identity & auth ----------

const (
	KeyAPIKey    = "PDCP_API_KEY"
	KeyTeamID    = "PDCP_TEAM_ID"
	KeyAPIServer = "PDCP_API_SERVER"
	KeyUpdateURL = "PDCP_UPDATE_URL"

	DefaultAPIServer = "https://api.projectdiscovery.io"
)

// APIKey returns the PDCP API key.
func APIKey() string { return envutil.GetEnvOrDefault(KeyAPIKey, "") }

// TeamID returns the PDCP team identifier.
func TeamID() string { return envutil.GetEnvOrDefault(KeyTeamID, "") }

// APIServer returns the platform API base URL.
func APIServer() string { return envutil.GetEnvOrDefault(KeyAPIServer, DefaultAPIServer) }

// UpdateURL overrides the self-update download URL; empty resolves via GitHub releases.
func UpdateURL() string { return envutil.GetEnvOrDefault(KeyUpdateURL, "") }

// KeyGitHubToken is read by projectdiscovery/utils/update for every
// nuclei-templates download; the agent reuses it for the release lookup so a
// fleet shares one 5000/hr budget instead of 60/hr per NAT egress IP.
const KeyGitHubToken = "GITHUB_TOKEN"

// GitHubToken returns GITHUB_TOKEN; empty means unauthenticated GitHub access.
func GitHubToken() string { return envutil.GetEnvOrDefault(KeyGitHubToken, "") }

// ---------- Agent identity & topology ----------

const (
	KeyAgentName       = "PDCP_AGENT_NAME"
	KeyAgentNetwork    = "PDCP_AGENT_NETWORK"
	KeyAgentNetworkAlt = "AGENT_NETWORK" // legacy alias; PDCP_AGENT_NETWORK wins
	KeyAgentOutput     = "PDCP_AGENT_OUTPUT"

	DefaultAgentNetwork = "default"
)

// AgentName returns the agent-name override.
func AgentName() string { return envutil.GetEnvOrDefault(KeyAgentName, "") }

// AgentNetwork returns PDCP_AGENT_NETWORK.
func AgentNetwork() string { return envutil.GetEnvOrDefault(KeyAgentNetwork, "") }

// AgentNetworkLegacy returns the older AGENT_NETWORK alias.
func AgentNetworkLegacy() string { return envutil.GetEnvOrDefault(KeyAgentNetworkAlt, "") }

// AgentNetworkLegacyOrDefault returns AGENT_NETWORK or DefaultAgentNetwork.
func AgentNetworkLegacyOrDefault() string {
	return envutil.GetEnvOrDefault(KeyAgentNetworkAlt, DefaultAgentNetwork)
}

// AgentOutput returns the output-directory override.
func AgentOutput() string { return envutil.GetEnvOrDefault(KeyAgentOutput, "") }

// ---------- Concurrency ----------

const (
	KeyChunkParallelism = "PDCP_CHUNK_PARALLELISM"
	KeyScanParallelism  = "PDCP_SCAN_PARALLELISM"

	DefaultScanParallelism = "1"
)

// ChunkParallelism returns the raw value; empty means auto-detect.
func ChunkParallelism() string { return envutil.GetEnvOrDefault(KeyChunkParallelism, "") }

// ScanParallelism returns PDCP_SCAN_PARALLELISM or "1".
func ScanParallelism() string {
	return envutil.GetEnvOrDefault(KeyScanParallelism, DefaultScanParallelism)
}

const (
	KeyChunkDrainTimeout     = "PDCP_CHUNK_DRAIN_TIMEOUT"
	DefaultChunkDrainTimeout = 60 * time.Second
)

// ChunkDrainTimeout bounds how long a finished chunk consumer waits for
// in-flight chunks after cancelling them, before abandoning them.
// Unparseable or non-positive values use the default.
func ChunkDrainTimeout() time.Duration {
	d := envutil.GetEnvOrDefault(KeyChunkDrainTimeout, DefaultChunkDrainTimeout)
	if d <= 0 {
		return DefaultChunkDrainTimeout
	}
	return d
}

const (
	KeyEnumChunkTimeout     = "PDCP_ENUM_CHUNK_TIMEOUT"
	DefaultEnumChunkTimeout = 60 * time.Minute

	KeyPrefilterTimeout     = "PDCP_PREFILTER_TIMEOUT"
	DefaultPrefilterTimeout = 10 * time.Minute
)

// EnumChunkTimeout is the hard limit for one enumeration chunk.
// Unparseable or non-positive values use the default.
func EnumChunkTimeout() time.Duration {
	return positiveDuration(KeyEnumChunkTimeout, DefaultEnumChunkTimeout)
}

// PrefilterTimeout is the hard limit for one naabu port prefilter run.
// Unparseable or non-positive values use the default.
func PrefilterTimeout() time.Duration {
	return positiveDuration(KeyPrefilterTimeout, DefaultPrefilterTimeout)
}

func positiveDuration(key string, def time.Duration) time.Duration {
	if d := envutil.GetEnvOrDefault(key, def); d > 0 {
		return d
	}
	return def
}

// ---------- Local storage (agentdb) ----------

const (
	KeyAgentDBDir         = "PDCP_AGENTDB_DIR"
	KeyAgentDBLogCapMB    = "PDCP_AGENTDB_LOG_CAP_MB"
	KeyAgentDBMetricCapMB = "PDCP_AGENTDB_METRIC_CAP_MB"
)

// AgentDBDir overrides the local observability DB directory.
func AgentDBDir() string { return envutil.GetEnvOrDefault(KeyAgentDBDir, "") }

// AgentDBLogCapMB returns the log ring-buffer cap in MB.
func AgentDBLogCapMB() string { return envutil.GetEnvOrDefault(KeyAgentDBLogCapMB, "") }

// AgentDBMetricCapMB returns the metric ring-buffer cap in MB.
func AgentDBMetricCapMB() string { return envutil.GetEnvOrDefault(KeyAgentDBMetricCapMB, "") }

// ---------- Behavior toggles ----------
//
// Booleans use strconv.ParseBool semantics; unrecognised values use the default.

const (
	KeyVerbose                 = "PDCP_VERBOSE"
	KeyKeepOutputFiles         = "PDCP_KEEP_OUTPUT_FILES"
	KeyLocalK8s                = "LOCAL_K8S"
	KeyDisableDiagnosticUpload = "PDCP_DISABLE_DIAGNOSTIC_UPLOAD"
	KeyEnableScanLogUpload     = "PDCP_ENABLE_SCAN_LOG_UPLOAD"
	KeyRequireAllTemplates     = "PDCP_REQUIRE_ALL_TEMPLATES"
)

// Verbose returns true when PDCP_VERBOSE is truthy.
func Verbose() bool { return envutil.GetEnvOrDefault(KeyVerbose, false) }

// KeepOutputFiles preserves per-chunk output files after upload.
func KeepOutputFiles() bool { return envutil.GetEnvOrDefault(KeyKeepOutputFiles, false) }

// LocalK8s switches to KUBECONFIG instead of the in-cluster service account.
// Strict "true" match: ParseBool would let LOCAL_K8S=1 flip to a path that
// fails silently when KUBECONFIG is unset.
func LocalK8s() bool { return os.Getenv(KeyLocalK8s) == "true" }

// DisableDiagnosticUpload disables shipping the SQLite DB to GCS at shutdown.
func DisableDiagnosticUpload() bool {
	return envutil.GetEnvOrDefault(KeyDisableDiagnosticUpload, false)
}

// ScanLogUploadEnabled is off by default so agents without scan-log storage
// provisioned don't hammer the API with rejected uploads.
func ScanLogUploadEnabled() bool {
	return envutil.GetEnvOrDefault(KeyEnableScanLogUpload, false)
}

// RequireAllTemplates fails a chunk outright when any requested template
// cannot be resolved, instead of dropping it and scanning the rest.
//
// Off by default, and not for lack of caution: nuclei's loader logs
// "Could not find template" for an entry it cannot resolve and then scans the
// rest anyway (catalog/loader.logErroredTemplates), so aborting the chunk
// prevents no partial scan. It only discards the coverage that did resolve.
// Turn it on where a partial result reported as complete is the worse outcome.
func RequireAllTemplates() bool {
	return envutil.GetEnvOrDefault(KeyRequireAllTemplates, false)
}

// ---------- Observability ----------

const KeyMetricsAddr = "PDCP_METRICS_ADDR"

// MetricsAddr returns the Prometheus bind address; empty disables the server.
func MetricsAddr() string { return envutil.GetEnvOrDefault(KeyMetricsAddr, "") }

// ---------- Networking ----------

const KeyProxyURL = "PROXY_URL"

// ProxyURL returns the outbound HTTP/S proxy URL.
func ProxyURL() string { return envutil.GetEnvOrDefault(KeyProxyURL, "") }

// ---------- Nuclei ----------

const KeyReportingConfig = "PDCP_REPORTING_CONFIG"

// ReportingConfigPath returns a local nuclei -rc YAML path. When set, it
// overrides the reporting config in the work message, keeping tracker
// credentials off the platform.
func ReportingConfigPath() string { return envutil.GetEnvOrDefault(KeyReportingConfig, "") }

// ---------- Scan-log destinations ----------
//
// Independent of KeyEnableScanLogUpload: a bucket ships to customer-owned
// storage, the toggle ships to PD-managed storage, and either, both or neither
// can be on.

const (
	KeyScanLogS3Bucket       = "PDCP_SCAN_LOG_S3_BUCKET"
	KeyScanLogS3Region       = "PDCP_SCAN_LOG_S3_REGION"
	KeyScanLogS3AccessKeyID  = "PDCP_SCAN_LOG_S3_ACCESS_KEY_ID"
	KeyScanLogS3SecretKey    = "PDCP_SCAN_LOG_S3_SECRET_ACCESS_KEY"
	KeyScanLogS3Endpoint     = "PDCP_SCAN_LOG_S3_ENDPOINT"
	KeyScanLogS3UsePathStyle = "PDCP_SCAN_LOG_S3_USE_PATH_STYLE"
	KeyScanLogS3Prefix       = "PDCP_SCAN_LOG_S3_PREFIX"

	DefaultScanLogS3Prefix = "scan-logs"
)

// ScanLogS3Bucket returns the customer-owned bucket. Empty disables the
// destination, so this one key decides whether the others are read at all.
func ScanLogS3Bucket() string { return envutil.GetEnvOrDefault(KeyScanLogS3Bucket, "") }

// ScanLogS3Region returns the bucket region. Required alongside a bucket:
// SigV4 binds the region into the signature, so a wrong or empty one fails
// every request rather than degrading.
func ScanLogS3Region() string { return envutil.GetEnvOrDefault(KeyScanLogS3Region, "") }

// ScanLogS3AccessKeyID returns the static access key id.
func ScanLogS3AccessKeyID() string { return envutil.GetEnvOrDefault(KeyScanLogS3AccessKeyID, "") }

// ScanLogS3SecretKey returns the static secret access key.
func ScanLogS3SecretKey() string { return envutil.GetEnvOrDefault(KeyScanLogS3SecretKey, "") }

// ScanLogS3Endpoint overrides the endpoint for S3-compatible storage. Empty
// lets the SDK resolve the regional AWS endpoint; a derived-but-blank host is
// how you end up requesting https://.example.com.
func ScanLogS3Endpoint() string { return envutil.GetEnvOrDefault(KeyScanLogS3Endpoint, "") }

// ScanLogS3UsePathStyle addresses buckets as <endpoint>/<bucket> instead of
// <bucket>.<endpoint>. Needed by MinIO and most in-cluster stores, where the
// per-bucket hostname does not resolve.
func ScanLogS3UsePathStyle() bool {
	return envutil.GetEnvOrDefault(KeyScanLogS3UsePathStyle, false)
}

// ScanLogS3Prefix returns the key prefix scan logs are written under.
func ScanLogS3Prefix() string {
	return envutil.GetEnvOrDefault(KeyScanLogS3Prefix, DefaultScanLogS3Prefix)
}
