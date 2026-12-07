use std::{
    collections::HashMap,
    error::Error as StdError,
    ffi::{OsStr, OsString},
    future::Future,
    process::{Command, Stdio},
    sync::LazyLock,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

use async_trait::async_trait;
use reqwest::{Request, Response};
use serde::{Deserialize, Serialize};
use tokio::task::block_in_place;
use twirp::{
    async_trait,
    reqwest::{self},
    url::Url,
    Client, ClientError, Middleware, Next,
};
use zkm_core_machine::{io::ZKMStdin, reduce::ZKMReduceProof, utils::ZKMCoreProverError};
use zkm_prover::{
    CompressedSC, NativeShrink, OuterSC, ShrinkSC, ShrinkStrategy, ZKMCoreProof, ZKMProvingKey,
    ZKMRecursionProverError, ZKMVerifyingKey,
};

use crate::api::{ProverServiceClient, ReadyRequest};

pub mod api {
    include!(concat!(env!("OUT_DIR"), "/api.rs"));
}

static GPU_CONTAINERS: LazyLock<Mutex<HashMap<String, Arc<AtomicBool>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// A remote client to [zkm_prover::ZKMProver] that runs inside a container.
///
/// It provides experimental support for GPU hardware acceleration.
///
/// **WARNING**: This is an experimental feature and may not work as expected.
pub struct ZKMCudaProver {
    /// The gRPC client to communicate with the container.
    client: Client,
    /// The GPU server container, if managed by the prover.
    managed_container: Option<CudaProverContainer>,
    /// What the server reported spending on the calls since the last
    /// [`Self::take_server_prove_ms`], in milliseconds.
    ///
    /// A caller that times the RPC itself also times the request waiting for
    /// the server's prover, which is not proving time: a pipelined caller can
    /// have the next request in flight while the current one is still being
    /// proved.  The server times only its own work and reports it here.
    server_prove_ms: AtomicU64,
}

pub struct CudaProverContainer {
    /// The Docker client program that started the container.
    docker: OsString,
    /// The name of the container.
    name: String,
    /// A flag to indicate whether the container has already been cleaned up.
    cleaned_up: Arc<AtomicBool>,
}

impl CudaProverContainer {
    /// Whether Docker reports the container as running. The container is started with
    /// `--rm`, so after it stops Docker no longer knows it.
    fn is_running(&self) -> bool {
        Command::new(&self.docker)
            .args(["inspect", "--format", "{{.State.Running}}", &self.name])
            .output()
            .is_ok_and(|out| out.status.success() && out.stdout.trim_ascii() == b"true")
    }
}

/// The payload for the [zkm_prover::ZKMProver::setup] method.
///
/// This object is used to serialize and deserialize the payloads for the GPU server.
#[derive(Serialize, Deserialize)]
pub struct SetupRequestPayload {
    pub elf: Vec<u8>,
}

/// The payload for the [zkm_prover::ZKMProver::setup] method response.
///
/// We use this object to serialize and deserialize the payload from the server to the client.
#[derive(Serialize, Deserialize)]
pub struct SetupResponsePayload {
    pub pk: ZKMProvingKey,
    pub vk: ZKMVerifyingKey,
}

/// The payload for the [zkm_prover::ZKMProver::prove_core] method.
///
/// This object is used to serialize and deserialize the payloads for the GPU server.
#[derive(Serialize, Deserialize)]
pub struct ProveCoreRequestPayload {
    /// The input stream.
    pub stdin: ZKMStdin,
}

/// The payload for the [zkm_prover::ZKMProver::stateless_prove_core] method.
///
/// This object is used to serialize and deserialize the payloads for the GPU server.
/// The proving key is sent in the payload with the request to allow the GPU server to generate
/// proofs without re-generating the proving key.
#[derive(Serialize, Deserialize)]
pub struct StatelessProveCoreRequestPayload {
    /// The input stream.
    pub stdin: ZKMStdin,
    /// The proving key.
    pub pk: ZKMProvingKey,
    /// The caller will send the core proof straight back in a `compress`
    /// request.  The server keeps the shard proofs (and the stdin) for that
    /// request and answers this one with an EMPTY proof body -- public values
    /// and the cycle count only -- instead of shipping ~140 MB down and then
    /// back up.  Ignored by servers that predate the field (serde default).
    #[serde(default)]
    pub retain_for_compress: bool,
}

/// The payload for the [zkm_prover::ZKMProver::compress] method.
///
/// This object is used to serialize and deserialize the payloads for the GPU server.
#[derive(Serialize, Deserialize)]
pub struct CompressRequestPayload {
    /// The verifying key.
    pub vk: ZKMVerifyingKey,
    /// The core proof.
    pub proof: ZKMCoreProof,
    /// The deferred proofs.
    pub deferred_proofs: Vec<ZKMReduceProof<CompressedSC>>,
}

/// The payload for the [zkm_prover::ZKMProver::shrink] method.
///
/// This object is used to serialize and deserialize the payloads for the GPU server.
#[derive(Serialize, Deserialize)]
pub struct ShrinkRequestPayload {
    pub reduced_proof: ZKMReduceProof<CompressedSC>,
}

/// The payload for a compact shrink: [zkm_prover::ZKMProver::shrink_with] with
/// `CompactShrink<S>`, where `suite` is the `HashSuite::ID` of `S` (for example
/// `keccak256-v1`). The server proves it only with recursion-key admission on
/// (`VERIFY_VK`, the default); a payload that does not decode or names an
/// unknown suite is refused as an invalid argument.
///
/// This object is used to serialize and deserialize the payloads for the GPU server.
#[derive(Serialize, Deserialize)]
pub struct CompactShrinkRequestPayload {
    pub reduced_proof: ZKMReduceProof<CompressedSC>,
    pub suite: String,
}

/// The payload for the [zkm_prover::ZKMProver::wrap_bn254] method.
///
/// This object is used to serialize and deserialize the payloads for the GPU server.
#[derive(Serialize, Deserialize)]
pub struct WrapRequestPayload {
    pub reduced_proof: ZKMReduceProof<ShrinkSC>,
}

/// Defines how the GPU server is created.
#[derive(Debug)]
pub enum ZKMGpuServer {
    External { endpoint: String },
    Local { visible_device_index: Option<u64>, port: Option<u64> },
}

impl Default for ZKMGpuServer {
    fn default() -> Self {
        if std::env::var("CUDA_RUN_DOCKER")
            .map(|s| s == "1" || s.to_lowercase() == "true")
            .unwrap_or(true)
        {
            let visible_device_index =
                if let Ok(device) = std::env::var("CUDA_VISIBLE_DEVICE_INDEX") {
                    Some(device.parse().unwrap_or_else(|e| {
                        panic!("CUDA_VISIBLE_DEVICE_INDEX=`{device}` is not an index: {e}")
                    }))
                } else {
                    None
                };
            let port = if let Ok(port) = std::env::var("CUDA_PORT") {
                Some(
                    port.parse()
                        .unwrap_or_else(|e| panic!("CUDA_PORT=`{port}` is not a port number: {e}")),
                )
            } else {
                None
            };
            return Self::Local { visible_device_index, port };
        }

        let endpoint =
            std::env::var("CUDA_ENDPOINT").unwrap_or("http://localhost:3000/twirp/".to_string());
        Self::External { endpoint }
    }
}

/// Map the two remote-boundary failures -- transport and codec -- into the error
/// type each RPC method declares, tagged with the operation name: six methods
/// share one transport, and a codec failure is otherwise indistinguishable from a
/// dead socket.
fn core_transport(op: &'static str, e: impl std::fmt::Display) -> ZKMCoreProverError {
    ZKMCoreProverError::IoError(std::io::Error::other(format!("CUDA RPC `{op}` failed: {e}")))
}

fn core_codec(
    op: &'static str,
    what: &'static str,
    e: impl std::fmt::Display,
) -> ZKMCoreProverError {
    ZKMCoreProverError::SerializationError(Box::new(bincode::ErrorKind::Custom(format!(
        "CUDA RPC `{op}`: could not {what}: {e} (a truncated reply or a server/client version \
         mismatch reaches here)"
    ))))
}

fn rec_transport(op: &'static str, e: impl std::fmt::Display) -> ZKMRecursionProverError {
    ZKMRecursionProverError::RuntimeError(format!("CUDA RPC `{op}` failed: {e}"))
}

fn rec_codec(
    op: &'static str,
    what: &'static str,
    e: impl std::fmt::Display,
) -> ZKMRecursionProverError {
    ZKMRecursionProverError::RuntimeError(format!(
        "CUDA RPC `{op}`: could not {what}: {e} (a truncated reply or a server/client version \
         mismatch reaches here)"
    ))
}

impl ZKMCudaProver {
    /// Creates a new [ZKMCudaProver] that can be used to communicate with the GPU server at
    /// `gpu_endpoint`, or if not provided, create one that runs inside a Docker container.
    pub fn new(gpu_server: ZKMGpuServer) -> Result<Self, Box<dyn StdError>> {
        let reqwest_middlewares = vec![Box::new(LoggingMiddleware) as Box<dyn Middleware>];

        let prover = match gpu_server {
            ZKMGpuServer::External { endpoint } => {
                let url = Url::parse(&endpoint)
                    .map_err(|e| format!("CUDA_ENDPOINT `{endpoint}` is not a URL: {e}"))?;
                let client = Client::new(url, reqwest::Client::new(), reqwest_middlewares)
                    .map_err(|e| format!("could not create the CUDA RPC client: {e}"))?;

                ZKMCudaProver {
                    client,
                    managed_container: None,
                    server_prove_ms: AtomicU64::new(0),
                }
            }
            ZKMGpuServer::Local { visible_device_index, port } => {
                Self::start_gpu_server(reqwest_middlewares, visible_device_index, port)?
            }
        };

        prover.wait_until_ready(Duration::from_secs(300))?;

        Ok(prover)
    }

    /// Polls the server's `Ready` call until it answers yes.
    ///
    /// For a server this client started, every poll first checks that the container is still
    /// running: once it is not, nothing listening on its port is the server that was started,
    /// and waiting on is pointless.
    fn wait_until_ready(&self, timeout: Duration) -> Result<(), Box<dyn StdError>> {
        let start_time = Instant::now();

        block_on(async {
            tracing::info!("waiting for proving server to be ready");
            loop {
                if start_time.elapsed() > timeout {
                    return Err(format!(
                        "Timeout: proving server did not become ready within {} seconds. Please check your Docker container and network settings.",
                        timeout.as_secs()
                    ));
                }
                if let Some(container) = &self.managed_container {
                    if !container.is_running() {
                        return Err(format!(
                            "the GPU server container `{}` stopped before it was ready; see its \
                             log above",
                            container.name
                        ));
                    }
                }

                let request = ReadyRequest {};
                match self.client.ready(request).await {
                    Ok(response) if response.ready => {
                        tracing::info!("proving server is ready");
                        break;
                    }
                    Ok(_) => {
                        tracing::info!("proving server is not ready, retrying...");
                    }
                    Err(e) => {
                        tracing::warn!("Error checking server readiness: {}", e);
                    }
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            Ok(())
        })?;

        Ok(())
    }

    fn start_gpu_server(
        reqwest_middlewares: Vec<Box<dyn Middleware>>,
        visible_device_index: Option<u64>,
        port: Option<u64>,
    ) -> Result<ZKMCudaProver, Box<dyn StdError>> {
        let container_name =
            port.map(|p| format!("ziren-gpu-{p}")).unwrap_or("ziren-gpu".to_string());
        let image_name = std::env::var("ZKM_GPU_IMAGE")
            .unwrap_or_else(|_| "projectzkm/ziren-gpu:latest".to_string());
        if !image_name.contains("@sha256:") {
            if std::env::var("ZKM_ALLOW_MUTABLE_GPU_IMAGE").ok().as_deref() != Some("1") {
                return Err(format!(
                    "the CUDA prover image {image_name:?} is not pinned by digest, and it \
                     receives the private witness input. Set ZKM_GPU_IMAGE to a reviewed \
                     repo@sha256:... digest, or ZKM_ALLOW_MUTABLE_GPU_IMAGE=1 to accept a \
                     mutable tag (local development only)."
                )
                .into());
            }
            tracing::warn!(
                "the CUDA prover image {image_name:?} is not pinned by digest and \
                 ZKM_ALLOW_MUTABLE_GPU_IMAGE=1 was set; it is resolved fresh from the registry \
                 and receives the private witness input."
            );
        }

        let gpus = visible_device_index.map(|i| format!("device={i}")).unwrap_or("all".to_string());
        Self::start_container(
            "docker".into(),
            reqwest_middlewares,
            &image_name,
            &gpus,
            port.unwrap_or(3000),
            container_name,
        )
    }

    /// Starts the server container with the Docker client `docker` and returns a client for
    /// it.
    ///
    /// The server has no authentication and receives the private input, so its port is
    /// published on the loopback interface only. `docker run -d` returns once the container
    /// has started with that port bound, and fails when the port or the container name is
    /// taken; this function then fails too, so the client never talks to another process
    /// that happens to listen on the port.
    fn start_container(
        docker: OsString,
        reqwest_middlewares: Vec<Box<dyn Middleware>>,
        image_name: &str,
        gpus: &str,
        port: u64,
        container_name: String,
    ) -> Result<ZKMCudaProver, Box<dyn StdError>> {
        let available = Command::new(&docker).arg("version").output();
        if !available.is_ok_and(|output| output.status.success()) {
            return Err("Docker is not available or you don't have the necessary permissions. Please ensure Docker is installed and you are part of the docker group.".into());
        }

        let pull = Command::new(&docker)
            .args(["pull", image_name])
            .output()
            .map_err(|e| format!("Failed to run `docker pull`: {e}. Please check your Docker installation and permissions."))?;
        if !pull.status.success() {
            return Err(format!(
                "`docker pull {image_name}` failed ({}): {}. Refusing to fall back to a local \
                 image that may differ from the requested one.",
                pull.status,
                String::from_utf8_lossy(&pull.stderr).trim(),
            )
            .into());
        }

        let rust_log_level = std::env::var("RUST_LOG").unwrap_or_else(|_| "none".to_string());
        let run = Command::new(&docker)
            .args([
                "run",
                "-d",
                "-e",
                &format!("RUST_LOG={rust_log_level}"),
                "-p",
                &format!("127.0.0.1:{port}:3000"),
                "--rm",
                "--gpus",
                gpus,
                "--name",
                &container_name,
                image_name,
            ])
            .output()
            .map_err(|e| format!("Failed to start Docker container: {e}. Please check your Docker installation and permissions."))?;
        if !run.status.success() {
            return Err(format!(
                "the GPU server container `{container_name}` did not start ({}): {}. Not \
                 connecting to port {port}: whatever listens there is not the server this \
                 client asked for.",
                run.status,
                String::from_utf8_lossy(&run.stderr).trim(),
            )
            .into());
        }

        let cleaned_up = Arc::new(AtomicBool::new(false));
        let container = CudaProverContainer { docker, name: container_name.clone(), cleaned_up };
        GPU_CONTAINERS.lock()?.insert(container_name.clone(), container.cleaned_up.clone());

        if let Err(e) = Command::new(&container.docker)
            .args(["logs", "-f", &container_name])
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()
        {
            tracing::warn!("could not follow the log of container `{container_name}`: {e}");
        }

        let _ = ctrlc::set_handler(move || {
            tracing::info!("received Ctrl+C, cleaning up...");

            let containers = GPU_CONTAINERS.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            for (container_name, cleanup_flag) in containers.iter() {
                if !cleanup_flag.load(Ordering::SeqCst) {
                    cleanup_container("docker".as_ref(), container_name);
                    cleanup_flag.store(true, Ordering::SeqCst);
                }
            }
            std::process::exit(0);
        });

        let endpoint = format!("http://127.0.0.1:{port}/twirp/");
        let url = Url::parse(&endpoint).map_err(|e| format!("`{endpoint}` is not a URL: {e}"))?;
        let client = Client::new(url, reqwest::Client::new(), reqwest_middlewares)
            .map_err(|e| format!("could not create the CUDA RPC client: {e}"))?;

        Ok(ZKMCudaProver {
            client,
            managed_container: Some(container),
            server_prove_ms: AtomicU64::new(0),
        })
    }

    /// Add what the server reported spending on one call.
    fn record_server_prove_ms(&self, ms: u64) {
        if ms > 0 {
            self.server_prove_ms.fetch_add(ms, Ordering::Relaxed);
        }
    }

    /// What the server reported spending since the last call to this, in
    /// milliseconds; `None` when it reported nothing (a server that predates
    /// the field).  Reading it clears the accumulator.
    pub fn take_server_prove_ms(&self) -> Option<u64> {
        match self.server_prove_ms.swap(0, Ordering::Relaxed) {
            0 => None,
            ms => Some(ms),
        }
    }

    /// Executes the [zkm_prover::ZKMProver::setup] method inside the container.
    pub fn setup(&self, elf: &[u8]) -> Result<(ZKMProvingKey, ZKMVerifyingKey), Box<dyn StdError>> {
        let payload = SetupRequestPayload { elf: elf.to_vec() };
        let data = bincode::serialize(&payload)
            .map_err(|e| format!("CUDA RPC `setup`: could not encode the request: {e}"))?;
        let request = crate::api::SetupRequest { data };
        let response = block_on(async { self.client.setup(request).await })
            .map_err(|e| format!("CUDA RPC `setup` failed: {e}"))?;
        let payload: SetupResponsePayload =
            bincode::deserialize(&response.result).map_err(|e| {
                format!(
                    "CUDA RPC `setup`: could not decode the response: {e} (a truncated reply or a \
                     server/client version mismatch reaches here)"
                )
            })?;
        Ok((payload.pk, payload.vk))
    }

    /// Executes the [zkm_prover::ZKMProver::prove_core] method inside the container.
    ///
    /// You will need at least 24GB of VRAM to run this method.
    pub fn prove_core(&self, stdin: &ZKMStdin) -> Result<ZKMCoreProof, ZKMCoreProverError> {
        let payload = ProveCoreRequestPayload { stdin: stdin.clone() };
        let data = bincode::serialize(&payload)
            .map_err(|e| core_codec("prove_core", "encode the request", e))?;
        let request = crate::api::ProveCoreRequest { data };
        let response = block_on(async { self.client.prove_core(request).await })
            .map_err(|e| core_transport("prove_core", e))?;
        self.record_server_prove_ms(response.prove_ms);
        let proof: ZKMCoreProof = bincode::deserialize(&response.result)
            .map_err(|e| core_codec("prove_core", "decode the response", e))?;
        Ok(proof)
    }

    /// Executes the [zkm_prover::ZKMProver::stateless_prove_core] method inside the container.
    ///
    /// You will need at least 24GB of VRAM to run this method.
    pub fn prove_core_stateless(
        &self,
        pk: &ZKMProvingKey,
        stdin: &ZKMStdin,
    ) -> Result<ZKMCoreProof, ZKMCoreProverError> {
        self.prove_core_stateless_retaining(pk, stdin, false)
    }

    /// [`Self::prove_core_stateless`] for a caller that will [`Self::compress`]
    /// the result next: with `retain_for_compress` the server keeps the shard
    /// proofs and the returned [`ZKMCoreProof`] carries an empty proof body
    /// (public values and cycles are real).  Hand that value to `compress`
    /// unchanged; the server substitutes what it kept.
    pub fn prove_core_stateless_retaining(
        &self,
        pk: &ZKMProvingKey,
        stdin: &ZKMStdin,
        retain_for_compress: bool,
    ) -> Result<ZKMCoreProof, ZKMCoreProverError> {
        let payload = StatelessProveCoreRequestPayload {
            pk: pk.clone(),
            stdin: stdin.clone(),
            retain_for_compress,
        };
        let data = bincode::serialize(&payload)
            .map_err(|e| core_codec("prove_core_stateless", "encode the request", e))?;
        let request = crate::api::ProveCoreRequest { data };
        let response = block_on(async { self.client.prove_core_stateless(request).await })
            .map_err(|e| core_transport("prove_core_stateless", e))?;
        self.record_server_prove_ms(response.prove_ms);
        let proof: ZKMCoreProof = bincode::deserialize(&response.result)
            .map_err(|e| core_codec("prove_core_stateless", "decode the response", e))?;
        Ok(proof)
    }

    /// Executes the [zkm_prover::ZKMProver::compress] method inside the container.
    ///
    /// You will need at least 24GB of VRAM to run this method.
    pub fn compress(
        &self,
        vk: &ZKMVerifyingKey,
        proof: ZKMCoreProof,
        deferred_proofs: Vec<ZKMReduceProof<CompressedSC>>,
    ) -> Result<ZKMReduceProof<CompressedSC>, ZKMRecursionProverError> {
        let payload = CompressRequestPayload { vk: vk.clone(), proof, deferred_proofs };
        let data = bincode::serialize(&payload)
            .map_err(|e| rec_codec("compress", "encode the request", e))?;
        let request = crate::api::CompressRequest { data };
        let response = block_on(async { self.client.compress(request).await })
            .map_err(|e| rec_transport("compress", e))?;
        self.record_server_prove_ms(response.prove_ms);
        let proof: ZKMReduceProof<CompressedSC> = bincode::deserialize(&response.result)
            .map_err(|e| rec_codec("compress", "decode the response", e))?;
        Ok(proof)
    }

    /// Executes [zkm_prover::ZKMProver::shrink_with] inside the container. The
    /// strategy picks the server call: [NativeShrink] the native shrink, and
    /// `CompactShrink<S>` (feature `compact-shrink`) a compact byte-hash shrink,
    /// whose output is terminal and not accepted by [Self::wrap_bn254]. A compact
    /// shrink is proved on the server's host and needs recursion-key admission
    /// (`VERIFY_VK`, the default) on the server.
    pub fn shrink_with<T: CudaShrinkStrategy>(
        &self,
        reduced_proof: ZKMReduceProof<CompressedSC>,
    ) -> Result<ZKMReduceProof<T::Config>, ZKMRecursionProverError> {
        T::shrink_on_server(self, reduced_proof)
    }

    /// Executes the [zkm_prover::ZKMProver::shrink] method inside the container:
    /// [Self::shrink_with] with [NativeShrink].
    ///
    /// You will need at least 24GB of VRAM to run this method.
    pub fn shrink(
        &self,
        reduced_proof: ZKMReduceProof<CompressedSC>,
    ) -> Result<ZKMReduceProof<ShrinkSC>, ZKMRecursionProverError> {
        self.shrink_with::<NativeShrink>(reduced_proof)
    }

    fn native_shrink(
        &self,
        reduced_proof: ZKMReduceProof<CompressedSC>,
    ) -> Result<ZKMReduceProof<ShrinkSC>, ZKMRecursionProverError> {
        let payload = ShrinkRequestPayload { reduced_proof };
        let data = bincode::serialize(&payload)
            .map_err(|e| rec_codec("shrink", "encode the request", e))?;
        let request = crate::api::ShrinkRequest { data };
        let response = block_on(async { self.client.shrink(request).await })
            .map_err(|e| rec_transport("shrink", e))?;
        let proof: ZKMReduceProof<ShrinkSC> = bincode::deserialize(&response.result)
            .map_err(|e| rec_codec("shrink", "decode the response", e))?;
        Ok(proof)
    }

    /// Executes the [zkm_prover::ZKMProver::wrap_bn254] method inside the container.
    ///
    /// You will need at least 24GB of VRAM to run this method.
    pub fn wrap_bn254(
        &self,
        reduced_proof: ZKMReduceProof<ShrinkSC>,
    ) -> Result<ZKMReduceProof<OuterSC>, ZKMRecursionProverError> {
        let payload = WrapRequestPayload { reduced_proof: reduced_proof.clone() };
        let data = bincode::serialize(&payload)
            .map_err(|e| rec_codec("wrap_bn254", "encode the request", e))?;
        let request = crate::api::WrapRequest { data };
        let response = block_on(async { self.client.wrap(request).await })
            .map_err(|e| rec_transport("wrap_bn254", e))?;
        let proof: ZKMReduceProof<OuterSC> = bincode::deserialize(&response.result)
            .map_err(|e| rec_codec("wrap_bn254", "decode the response", e))?;
        Ok(proof)
    }
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for zkm_prover::NativeShrink {}
    #[cfg(feature = "compact-shrink")]
    impl<S: zkm_prover::HashSuite> Sealed for zkm_prover::CompactShrink<S> {}
}

/// A shrink strategy the GPU server proves: which server call carries it.
/// Implemented for [NativeShrink] and, with the `compact-shrink` feature, for
/// `CompactShrink<S>`; other crates cannot implement it.
pub trait CudaShrinkStrategy: ShrinkStrategy + sealed::Sealed {
    fn shrink_on_server(
        prover: &ZKMCudaProver,
        reduced_proof: ZKMReduceProof<CompressedSC>,
    ) -> Result<ZKMReduceProof<Self::Config>, ZKMRecursionProverError>;
}

impl CudaShrinkStrategy for NativeShrink {
    fn shrink_on_server(
        prover: &ZKMCudaProver,
        reduced_proof: ZKMReduceProof<CompressedSC>,
    ) -> Result<ZKMReduceProof<ShrinkSC>, ZKMRecursionProverError> {
        prover.native_shrink(reduced_proof)
    }
}

#[cfg(feature = "compact-shrink")]
impl<S: zkm_prover::HashSuite> CudaShrinkStrategy for zkm_prover::CompactShrink<S> {
    fn shrink_on_server(
        prover: &ZKMCudaProver,
        reduced_proof: ZKMReduceProof<CompressedSC>,
    ) -> Result<ZKMReduceProof<Self>, ZKMRecursionProverError> {
        let payload = CompactShrinkRequestPayload { reduced_proof, suite: S::ID.to_string() };
        let data = bincode::serialize(&payload)
            .map_err(|e| rec_codec("compact_shrink", "encode the request", e))?;
        let request = crate::api::CompactShrinkRequest { data };
        let response = block_on(async { prover.client.compact_shrink(request).await })
            .map_err(|e| rec_transport("compact_shrink", e))?;
        bincode::deserialize(&response.result)
            .map_err(|e| rec_codec("compact_shrink", "decode the response", e))
    }
}

impl Default for ZKMCudaProver {
    fn default() -> Self {
        Self::new(Default::default()).expect("Failed to create ZKMCudaProver")
    }
}

impl Drop for ZKMCudaProver {
    fn drop(&mut self) {
        if let Some(container) = &self.managed_container {
            if !container.cleaned_up.load(Ordering::SeqCst) {
                tracing::debug!("Dropping ZKMCudaProver, cleaning up...");
                cleanup_container(&container.docker, &container.name);
                container.cleaned_up.store(true, Ordering::SeqCst);
            }
        }
    }
}

/// Cleans up a Docker container with the given name.
fn cleanup_container(docker: &OsStr, container_name: &str) {
    if let Err(e) = Command::new(docker).args(["rm", "-f", container_name]).output() {
        tracing::warn!(
            "Failed to remove container: {e}. You may need to manually remove it using 'docker rm -f {container_name}'"
        );
    }
}

/// Utility method for blocking on an async function.
///
/// If we're already in a tokio runtime, we'll block in place. Otherwise, we'll create a new
/// runtime.
pub fn block_on<T>(fut: impl Future<Output = T>) -> T {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        block_in_place(|| handle.block_on(fut))
    } else {
        let rt = tokio::runtime::Runtime::new().expect("Failed to create a new runtime");
        rt.block_on(fut)
    }
}

struct LoggingMiddleware;

pub type Result<T, E = ClientError> = std::result::Result<T, E>;

#[async_trait]
impl Middleware for LoggingMiddleware {
    async fn handle(&self, req: Request, next: Next<'_>) -> Result<Response> {
        let response = next.run(req).await;
        match response {
            Ok(response) => {
                tracing::info!("{:?}", response);
                Ok(response)
            }
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
impl ZKMCudaProver {
    /// `new` blocks for up to 300 seconds waiting for the server to report
    /// ready, so the tests build the client directly. Nothing else differs.
    fn connect_without_waiting(endpoint: &str) -> std::result::Result<Self, Box<dyn StdError>> {
        let client = Client::new(
            Url::parse(endpoint)?,
            reqwest::Client::new(),
            vec![Box::new(LoggingMiddleware) as Box<dyn Middleware>],
        )?;
        Ok(ZKMCudaProver { client, managed_container: None, server_prove_ms: AtomicU64::new(0) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A port nothing is listening on: bound to reserve it, then dropped.
    fn dead_endpoint() -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        drop(listener);
        format!("http://127.0.0.1:{port}/twirp/")
    }

    #[test]
    fn an_unreachable_server_is_an_error_not_a_panic() {
        let prover =
            ZKMCudaProver::connect_without_waiting(&dead_endpoint()).expect("the client builds");

        let Err(err) = prover.setup(&[]) else { panic!("a refused connection must be an error") };
        assert!(format!("{err}").contains("setup"), "the operation is named: {err}");

        let Err(err) = prover.prove_core(&ZKMStdin::new()) else {
            panic!("a refused connection must be an error")
        };
        assert!(matches!(err, ZKMCoreProverError::IoError(_)), "got: {err}");
        assert!(format!("{err}").contains("prove_core"), "the operation is named: {err}");
    }

    /// An unpinned image is refused unless the insecure choice is made
    /// explicitly.  The container receives the private witness input, and a tag
    /// is resolved fresh from the registry on every run.
    #[test]
    fn an_unpinned_gpu_image_requires_an_explicit_opt_in() {
        let img = std::env::var("ZKM_GPU_IMAGE").ok();
        let allow = std::env::var("ZKM_ALLOW_MUTABLE_GPU_IMAGE").ok();
        std::env::set_var("ZKM_GPU_IMAGE", "projectzkm/ziren-gpu:latest");
        std::env::remove_var("ZKM_ALLOW_MUTABLE_GPU_IMAGE");
        let refused = ZKMCudaProver::start_gpu_server(Vec::new(), None, Some(65500));
        let Err(e) = refused else { panic!("an unpinned tag must be refused") };
        assert!(format!("{e}").contains("not pinned by digest"), "got: {e}");

        std::env::set_var("ZKM_GPU_IMAGE", "projectzkm/ziren-gpu@sha256:0000");
        let past_gate = ZKMCudaProver::start_gpu_server(Vec::new(), None, Some(65501));
        if let Err(e) = &past_gate {
            assert!(!format!("{e}").contains("not pinned by digest"), "digest must pass: {e}");
        }

        match img {
            Some(v) => std::env::set_var("ZKM_GPU_IMAGE", v),
            None => std::env::remove_var("ZKM_GPU_IMAGE"),
        }
        if let Some(v) = allow {
            std::env::set_var("ZKM_ALLOW_MUTABLE_GPU_IMAGE", v);
        }
    }

    /// A stand-in for the Docker client: a script that appends each invocation's arguments
    /// to `calls` beside it, runs `on_run` for `docker run` and prints `running` for
    /// `docker inspect`.
    ///
    /// A script written while another test thread forks cannot be executed until that
    /// child has exec'd (`ETXTBSY`), so this returns once the script runs.
    #[cfg(unix)]
    fn stub_docker(dir: &std::path::Path, on_run: &str, running: &str) -> OsString {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("docker");
        let script = format!(
            "#!/bin/sh\necho \"$@\" >> \"{}\"\ncase \"$1\" in\nrun) {on_run} ;;\ninspect) echo {running} ;;\nesac\n",
            dir.join("calls").display()
        );
        std::fs::write(&path, script).expect("write the stub");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let runs = |path: &std::path::Path| Command::new(path).arg("version").status().is_ok();
        for _ in 0..200 {
            if runs(&path) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        path.into_os_string()
    }

    /// A process on a loopback port that answers every request as a server reporting
    /// ready, and the port it listens on.
    #[cfg(unix)]
    fn ready_listener() -> u64 {
        use prost::Message;
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        std::thread::spawn(move || {
            let body = crate::api::ReadyResponse { ready: true }.encode_to_vec();
            for mut stream in listener.incoming().flatten() {
                let mut request = Vec::new();
                let mut chunk = [0u8; 1024];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut chunk) {
                        Ok(n) if n > 0 => request.extend_from_slice(&chunk[..n]),
                        _ => break,
                    }
                }
                let head = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/protobuf\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes()).and_then(|()| stream.write_all(&body));
            }
        });
        port.into()
    }

    /// `docker run` fails when the port is taken. The process holding the port answers
    /// `Ready`, and the client must not take it for the server it asked for.
    #[cfg(unix)]
    #[test]
    fn a_port_held_by_another_process_is_not_taken_for_the_server() {
        let dir = tempfile::tempdir().expect("tempdir");
        let port = ready_listener();
        let docker = stub_docker(
            dir.path(),
            "echo 'Bind for 127.0.0.1 failed: port is already allocated' >&2; exit 125",
            "false",
        );

        let started =
            ZKMCudaProver::start_container(docker, Vec::new(), "image", "all", port, "c".into());

        let Err(err) = started else { panic!("a container that did not start must be an error") };
        let msg = format!("{err}");
        assert!(msg.contains("did not start") && msg.contains("already allocated"), "got: {msg}");
    }

    /// A container that started is reached on the loopback port it was published on, and
    /// is removed with the same Docker client when the prover is dropped.
    #[cfg(unix)]
    #[test]
    fn a_started_container_is_published_on_loopback_and_reached_there() {
        let dir = tempfile::tempdir().expect("tempdir");
        let port = ready_listener();
        let docker = stub_docker(dir.path(), "echo 0123abcd", "true");

        let prover =
            ZKMCudaProver::start_container(docker, Vec::new(), "image", "all", port, "c".into())
                .expect("the container starts");
        prover.wait_until_ready(Duration::from_secs(30)).expect("the server is ready");
        drop(prover);

        let calls = std::fs::read_to_string(dir.path().join("calls")).expect("calls");
        let run = calls.lines().find(|l| l.starts_with("run ")).expect("docker run was called");
        assert!(run.contains(&format!("-p 127.0.0.1:{port}:3000 ")), "got: {run}");
        assert!(calls.lines().any(|l| l == "rm -f c"), "got: {calls}");
    }

    /// Once the container has stopped, a process answering `Ready` on its port is not the
    /// server: the wait ends with an error instead of accepting it.
    #[cfg(unix)]
    #[test]
    fn a_container_that_stopped_is_not_waited_for() {
        let dir = tempfile::tempdir().expect("tempdir");
        let port = ready_listener();
        let docker = stub_docker(dir.path(), "echo 0123abcd", "false");

        let prover =
            ZKMCudaProver::start_container(docker, Vec::new(), "image", "all", port, "c".into())
                .expect("the container starts");
        let Err(err) = prover.wait_until_ready(Duration::from_secs(300)) else {
            panic!("a stopped container must end the wait with an error")
        };
        assert!(format!("{err}").contains("stopped before it was ready"), "got: {err}");
    }

    #[test]
    fn a_malformed_endpoint_is_an_error_not_a_panic() {
        let Err(err) = ZKMCudaProver::new(ZKMGpuServer::External { endpoint: "not a url".into() })
        else {
            panic!("a bad endpoint must be an error")
        };
        assert!(format!("{err}").contains("CUDA_ENDPOINT"), "got: {err}");
    }

    /// A truncated reply, or one from a server built at a different commit,
    /// arrives as bytes that do not decode. That is the shape of version skew.
    #[test]
    fn an_undecodable_response_is_a_typed_error_naming_the_call() {
        let garbage = [0xffu8; 8];

        let Err(e) = bincode::deserialize::<ZKMCoreProof>(&garbage)
            .map_err(|e| core_codec("prove_core", "decode the response", e))
        else {
            panic!("garbage must not decode")
        };
        assert!(matches!(e, ZKMCoreProverError::SerializationError(_)), "got: {e}");
        let msg = format!("{e}");
        assert!(msg.contains("prove_core") && msg.contains("version mismatch"), "got: {msg}");

        let Err(e) = bincode::deserialize::<ZKMReduceProof<zkm_prover::InnerSC>>(&garbage)
            .map_err(|e| rec_codec("compress", "decode the response", e))
        else {
            panic!("garbage must not decode")
        };
        assert!(matches!(e, ZKMRecursionProverError::RuntimeError(_)), "got: {e}");
        assert!(format!("{e}").contains("compress"), "got: {e}");
    }
}
