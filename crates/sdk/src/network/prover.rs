use stage_service::stage_service_client::StageServiceClient;
use stage_service::{GenerateProofRequest, GetStatusRequest};

use std::time::Instant;
use std::{env, fs};

use tokio::time::sleep;
use tokio::time::Duration;
use tonic::metadata::{Ascii, MetadataValue};
use tonic::transport::Certificate;
use tonic::transport::Endpoint;
use tonic::transport::{Channel, ClientTlsConfig};

use crate::network::ProverInput;
use crate::{block_on, CpuProver, Prover, ZKMProof, ZKMProofKind, ZKMProofWithPublicValues};
use anyhow::{bail, Result};
use async_trait::async_trait;
use zkm_core_executor::ZKMContext;
use zkm_core_machine::io::ZKMStdin;
use zkm_core_machine::ZKM_CIRCUIT_VERSION;
use zkm_primitives::io::ZKMPublicValues;
use zkm_prover::components::DefaultProverComponents;
use zkm_prover::{ZKMProver, ZKMProvingKey, ZKMVerifyingKey};

pub mod stage_service {
    tonic::include_proto!("stage.v1");
}

use crate::network::prover::stage_service::{Status, Step};
use crate::provers::{ErasedShrinkMode, ProofOpts, ProverType};

const DEFAULT_POLL_INTERVAL: u64 = 3000; // 3s
const MIN_POLL_INTERVAL: u64 = 100; // 100ms

/// The settings of a proof request taken from the environment.
#[derive(Default)]
struct RequestSettings {
    seg_size: u32,
    max_prover_num: u32,
    single_node: bool,
}

impl RequestSettings {
    /// `SHARD_SIZE`, `MAX_PROVER_NUM` and `SINGLE_NODE`.
    fn from_env() -> Self {
        Self {
            seg_size: env::var("SHARD_SIZE").ok().and_then(|s| s.parse().ok()).unwrap_or_default(),
            max_prover_num: env::var("MAX_PROVER_NUM")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0),
            single_node: env::var("SINGLE_NODE").ok().and_then(|s| s.parse().ok()).unwrap_or(false),
        }
    }
}

/// The request for a proof of `kind` of `input`; with `shrink`, for the
/// compact shrink under that strategy id instead of the compressed proof,
/// which only a compressed request may ask for.
fn proof_request(
    input: ProverInput,
    kind: ZKMProofKind,
    shrink: Option<&str>,
    settings: RequestSettings,
) -> Result<GenerateProofRequest> {
    if let Some(id) = shrink {
        if kind != ZKMProofKind::Compressed {
            bail!("the shrink strategy {id} is for a compressed proof, not {kind:?}");
        }
    }

    let from_step =
        if kind == ZKMProofKind::CompressToGroth16 { Some(Step::InAgg.into()) } else { None };

    let target_step = if kind == ZKMProofKind::Compressed {
        Step::InAgg
    } else if kind == ZKMProofKind::Groth16 || kind == ZKMProofKind::CompressToGroth16 {
        Step::InSnark
    } else {
        return Err(anyhow::anyhow!("the proving network does not produce {kind:?} proofs"));
    };

    Ok(GenerateProofRequest {
        proof_id: uuid::Uuid::new_v4().to_string(),
        elf_data: input.elf,
        elf_id: input.elf_id,
        private_input_stream: input.private_inputstream,
        seg_size: settings.seg_size,
        target_step: Some(target_step.into()),
        from_step,
        receipt_inputs: input.receipts,
        max_prover_num: settings.max_prover_num,
        single_node: settings.single_node,
        shrink_strategy: shrink.map(str::to_string),
        ..Default::default()
    })
}

/// `proof` if it is a shrink proof under the strategy `id`; anything else is
/// an error. A server built before `shrink_strategy` never sees the field, so
/// it proves the request as a compressed one and answers with that proof.
fn expect_shrink(proof: ZKMProof, id: &str) -> Result<ZKMProof> {
    match &proof {
        ZKMProof::Shrink(shrink) if shrink.strategy() == id => Ok(proof),
        ZKMProof::Shrink(shrink) => bail!(
            "asked the proving network for a shrink proof under {id}, got one under {}",
            shrink.strategy()
        ),
        other => bail!(
            "asked the proving network for a shrink proof under {id}, got a {:?} proof",
            ZKMProofKind::from(other)
        ),
    }
}

pub struct NetworkProver {
    pub endpoint: Endpoint,
    pub local_prover: CpuProver,
    /// `Bearer <token>`, sent on every proof RPC.
    pub bearer: MetadataValue<Ascii>,
    // Polling interval (milliseconds) for checking proof status,
    // default is 3000 milliseconds
    pub poll_interval: u64,
}

impl NetworkProver {
    /// Build from the environment alone.
    pub fn from_env() -> anyhow::Result<NetworkProver> {
        Self::with_overrides(None, None)
    }

    /// Build from an explicit API key and endpoint, falling back to `ZIREN_API_KEY` and
    /// `ENDPOINT` for whichever is absent.
    ///
    /// `ProverClientBuilder::api_key` / `rpc_url` route here, so explicit
    /// values always win over the environment. The token is the only
    /// credential: it is sent as `authorization: Bearer` on every proof RPC.
    pub fn with_overrides(
        api_key: Option<String>,
        rpc_url: Option<String>,
    ) -> anyhow::Result<NetworkProver> {
        let api_key = match api_key {
            Some(key) => key,
            None => env::var("ZIREN_API_KEY")
                .map_err(|_| anyhow::anyhow!("ZIREN_API_KEY must be set for remote proving"))?,
        };
        let api_key = api_key.trim();
        if api_key.is_empty() {
            bail!("the API key is empty");
        }
        let bearer = format!("Bearer {api_key}")
            .parse::<MetadataValue<Ascii>>()
            .map_err(|_| anyhow::anyhow!("the API key is not a valid header value"))?;

        let endpoint = match rpc_url {
            Some(u) => u,
            None => env::var("ENDPOINT")
                .map_err(|_| anyhow::anyhow!("ENDPOINT must be set for remote proving"))?,
        };
        // Server-authenticated TLS: the CA from CA_CERT_PATH, else the system roots; the
        // server name from DOMAIN_NAME, else the endpoint's host.
        let endpoint = if endpoint.starts_with("https://") {
            let host = endpoint.parse::<tonic::codegen::http::Uri>()?.host().map(str::to_owned);
            let server_name = env::var("DOMAIN_NAME")
                .ok()
                .or(host)
                .ok_or_else(|| anyhow::anyhow!("the endpoint {endpoint} has no host"))?;
            let mut tls_config = ClientTlsConfig::new().domain_name(server_name);
            if let Ok(ca) = env::var("CA_CERT_PATH") {
                let pem =
                    fs::read(&ca).map_err(|e| anyhow::anyhow!("reading CA_CERT_PATH {ca}: {e}"))?;
                tls_config = tls_config.ca_certificate(Certificate::from_pem(pem));
            }
            Endpoint::new(endpoint)?.tls_config(tls_config)?
        } else {
            Endpoint::new(endpoint)?
        };

        let local_prover = CpuProver::new();
        let mut poll_interval = env::var("ZKM_PROOF_POLL_INTERVAL")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(DEFAULT_POLL_INTERVAL);

        if poll_interval < MIN_POLL_INTERVAL {
            poll_interval = MIN_POLL_INTERVAL;
        }

        Ok(NetworkProver { endpoint, local_prover, bearer, poll_interval })
    }

    pub async fn download_file(url: &str) -> Result<Vec<u8>> {
        let response = reqwest::get(url).await?;
        let response = response
            .error_for_status()
            .map_err(|e| anyhow::anyhow!("downloading {url} failed: {e}"))?;
        let content = response.bytes().await?;
        Ok(content.to_vec())
    }

    /// Connect to the proving network.
    ///
    /// Fallible on purpose: an unreachable or misconfigured endpoint is an
    /// ordinary remote failure, and this used to `expect` and take the caller's
    /// process down with it.
    pub async fn connect(&self) -> Result<StageServiceClient<Channel>> {
        StageServiceClient::connect(self.endpoint.clone())
            .await
            .map_err(|e| anyhow::anyhow!("could not connect to the proving network: {e}"))
    }

    fn authorized<T>(&self, message: T) -> tonic::Request<T> {
        let mut request = tonic::Request::new(message);
        request.metadata_mut().insert("authorization", self.bearer.clone());
        request
    }

    async fn request_proof(
        &self,
        input: ProverInput,
        kind: ZKMProofKind,
        shrink: Option<&str>,
    ) -> Result<String> {
        let request = proof_request(input, kind, shrink, RequestSettings::from_env())?;

        let mut client = self.connect().await?;

        let start = tokio::time::Instant::now();
        let response = client.generate_proof(self.authorized(request)).await?.into_inner();
        tracing::info!("[request proof] get response: {:?}", start.elapsed());

        Ok(response.proof_id)
    }

    async fn wait_proof(
        &self,
        proof_id: &str,
        kind: ZKMProofKind,
        timeout: Option<Duration>,
    ) -> Result<(ZKMProof, ZKMPublicValues, u64)> {
        let start_time = Instant::now();
        let mut client = self.connect().await?;
        loop {
            if let Some(timeout) = timeout {
                if start_time.elapsed() > timeout {
                    bail!("Proof generation timed out.");
                }
            }

            let get_status_request = GetStatusRequest { proof_id: proof_id.to_string() };
            let get_status_response =
                client.get_status(self.authorized(get_status_request)).await?.into_inner();

            match Status::try_from(get_status_response.status).ok() {
                Some(Status::Computing) => {
                    match Step::try_from(get_status_response.step).ok() {
                        Some(step) => log::info!("proof_id: {proof_id}, step: {step}"),
                        None => log::info!(
                            "proof_id: {proof_id}, step: {} (unknown to this client)",
                            get_status_response.step
                        ),
                    }
                    sleep(Duration::from_millis(self.poll_interval)).await;
                }
                Some(Status::Success) => {
                    let public_values = if kind == ZKMProofKind::CompressToGroth16 {
                        ZKMPublicValues::default()
                    } else {
                        let public_values_bytes =
                            NetworkProver::download_file(&get_status_response.public_values_url)
                                .await?;
                        ZKMPublicValues::from(&public_values_bytes)
                    };

                    let proof: ZKMProof =
                        serde_json::from_slice(&get_status_response.proof_with_public_inputs)
                            .map_err(|e| {
                                anyhow::anyhow!(
                                    "proving network returned a proof this client cannot \
                                     deserialize ({} bytes): {e}",
                                    get_status_response.proof_with_public_inputs.len(),
                                )
                            })?;
                    let cycles = get_status_response.total_steps;
                    let proving_time = get_status_response.proving_time;
                    tracing::info!(
                        "Proof generation completed successfully, proof_id: {proof_id}, cycles: {cycles}, proving time: {proving_time}ms"
                    );
                    return Ok((proof, public_values, cycles));
                }
                _ => {
                    log::error!(
                        "generate_proof failed status: {}, proof_id: {proof_id}",
                        get_status_response.status
                    );
                    bail!(
                        "generate_proof failed status: {}, proof_id: {proof_id}",
                        get_status_response.status
                    );
                }
            }
        }
    }

    /// Proves `elf` on the network; returns the proof and its cycle count.
    ///
    /// * `elf_id`: hex SHA-256 of the ELF without `0x`; when set, the network
    ///   prover indexes its cached ELF by it.
    pub async fn prove_with_cycles(
        &self,
        elf: &[u8],
        stdin: ZKMStdin,
        kind: ZKMProofKind,
        elf_id: Option<String>,
        timeout: Option<Duration>,
    ) -> Result<(ZKMProofWithPublicValues, u64)> {
        self.prove_on_network(elf, stdin, kind, elf_id, timeout, None).await
    }

    /// [`Self::prove_with_cycles`]; with `shrink`, a compressed request asks
    /// for the compact shrink under that strategy id instead.
    async fn prove_on_network(
        &self,
        elf: &[u8],
        stdin: ZKMStdin,
        kind: ZKMProofKind,
        elf_id: Option<String>,
        timeout: Option<Duration>,
        shrink: Option<&str>,
    ) -> Result<(ZKMProofWithPublicValues, u64)> {
        let private_input = stdin.buffer.clone();
        let mut pri_buf = Vec::new();
        bincode::serialize_into(&mut pri_buf, &private_input)?;

        let mut receipts = Vec::new();
        let proofs = stdin.proofs.clone();
        for proof in proofs {
            let mut receipt = Vec::new();
            bincode::serialize_into(&mut receipt, &proof)?;
            receipts.push(receipt);
        }

        let elf = if elf_id.is_none() { elf.to_vec() } else { Default::default() };

        let prover_input = ProverInput { elf, private_inputstream: pri_buf, elf_id, receipts };

        log::info!("calling request_proof.");
        let proof_id = self.request_proof(prover_input, kind, shrink).await?;

        log::info!("calling wait_proof, proof_id={proof_id}");
        let (proof, mut public_values, cycles) = self.wait_proof(&proof_id, kind, timeout).await?;

        if kind == ZKMProofKind::CompressToGroth16 {
            let [only] = private_input.as_slice() else {
                anyhow::bail!(
                    "CompressToGroth16 takes exactly one private input, got {}",
                    private_input.len(),
                );
            };
            public_values = bincode::deserialize(only)?;
        }

        Ok((
            ZKMProofWithPublicValues {
                proof,
                public_values,
                zkm_version: ZKM_CIRCUIT_VERSION.to_string(),
            },
            cycles,
        ))
    }
}

#[async_trait]
impl Prover<DefaultProverComponents> for NetworkProver {
    fn id(&self) -> ProverType {
        ProverType::Network
    }

    fn zkm_prover(&self) -> &ZKMProver<DefaultProverComponents> {
        self.local_prover.zkm_prover()
    }

    fn setup(&self, elf: &[u8]) -> (ZKMProvingKey, ZKMVerifyingKey) {
        self.local_prover.setup(elf)
    }

    /// The proof network can generate Compressed or Groth16 proof.
    fn prove_impl<'a>(
        &'a self,
        pk: &ZKMProvingKey,
        stdin: ZKMStdin,
        opts: ProofOpts,
        _context: ZKMContext<'a>,
        kind: ZKMProofKind,
        elf_id: Option<String>,
    ) -> Result<(ZKMProofWithPublicValues, u64)> {
        block_on(self.prove_with_cycles(&pk.elf, stdin, kind, elf_id, opts.timeout))
    }

    /// One request for the compact shrink under `mode`, proven on the
    /// network: no shrink here. Only a shrink proof under `mode` is taken.
    /// `opts.timeout` covers the whole job: the compressed proof and its
    /// shrink.
    fn prove_shrink_impl<'a>(
        &'a self,
        pk: &ZKMProvingKey,
        stdin: ZKMStdin,
        opts: ProofOpts,
        _context: ZKMContext<'a>,
        mode: &ErasedShrinkMode,
    ) -> Result<ZKMProofWithPublicValues> {
        let (bundle, _) = block_on(self.prove_on_network(
            &pk.elf,
            stdin,
            ZKMProofKind::Compressed,
            None,
            opts.timeout,
            Some(mode.id()),
        ))?;
        let proof = expect_shrink(bundle.proof, mode.id())?;
        Ok(ZKMProofWithPublicValues { proof, ..bundle })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "needs a proving network: ENDPOINT and ZIREN_API_KEY"]
    fn the_proving_network_accepts_the_token() {
        let prover = NetworkProver::from_env().unwrap();
        crate::block_on(async {
            let mut client = prover.connect().await.unwrap();
            let request =
                prover.authorized(GetStatusRequest { proof_id: uuid::Uuid::new_v4().to_string() });
            if let Err(status) = client.get_status(request).await {
                assert_ne!(status.code(), tonic::Code::Unauthenticated, "{status}");
            }
        });
    }

    #[test]
    fn proof_requests_carry_the_api_key() {
        let token = "ab".repeat(48);
        let prover = NetworkProver::with_overrides(
            Some(format!("{token}\n")),
            Some("http://127.0.0.1:1".to_string()),
        );

        let request = prover.unwrap().authorized(GetStatusRequest { proof_id: "p".to_string() });
        let header = request.metadata().get("authorization").expect("no authorization header");
        assert_eq!(header.to_str().unwrap(), format!("Bearer {token}"));
    }

    /// `shrink_strategy` is field 17 of `GenerateProofRequest`, the number
    /// zkm-fleet's and Zacto's copies of `stage.proto` use, and is absent
    /// from the wire when unset.
    #[test]
    fn the_shrink_strategy_is_field_17() {
        use prost::Message;

        let id = "keccak256-v1";
        let request =
            GenerateProofRequest { shrink_strategy: Some(id.to_string()), ..Default::default() };
        // Key: field 17, wire type 2 (length-delimited): 17 << 3 | 2 = 138,
        // whose varint is 0x8A 0x01. Then the length and the bytes.
        let mut expected = vec![0x8A, 0x01, id.len() as u8];
        expected.extend_from_slice(id.as_bytes());
        assert_eq!(request.encode_to_vec(), expected);

        assert!(GenerateProofRequest::default().encode_to_vec().is_empty());
    }

    fn shrink_of<S: zkm_prover::HashSuite>() -> ZKMProof {
        let mode = crate::provers::ErasedShrinkMode::<DefaultProverComponents>::of::<
            zkm_prover::CompactShrink<S>,
        >();
        ZKMProof::Shrink(mode.mock())
    }

    #[test]
    fn a_shrink_request_names_its_strategy_and_asks_for_the_compressed_step() {
        let request = proof_request(
            ProverInput::default(),
            ZKMProofKind::Compressed,
            Some("keccak256-v1"),
            RequestSettings::default(),
        )
        .unwrap();
        assert_eq!(request.shrink_strategy.as_deref(), Some("keccak256-v1"));
        assert_eq!(request.target_step, Some(Step::InAgg.into()));
        assert_eq!(request.from_step, None);
    }

    #[test]
    fn a_request_without_a_strategy_names_none() {
        let request = proof_request(
            ProverInput::default(),
            ZKMProofKind::Compressed,
            None,
            RequestSettings::default(),
        )
        .unwrap();
        assert_eq!(request.shrink_strategy, None);
        assert_eq!(request.target_step, Some(Step::InAgg.into()));
    }

    /// The network shrinks only a compressed proof.
    #[test]
    fn a_strategy_with_a_snark_kind_is_refused() {
        for kind in [ZKMProofKind::Groth16, ZKMProofKind::CompressToGroth16] {
            let refused = proof_request(
                ProverInput::default(),
                kind,
                Some("keccak256-v1"),
                RequestSettings::default(),
            )
            .expect_err("asked for a shrink of a SNARK");
            assert!(refused.to_string().contains("keccak256-v1"), "{refused}");
        }
    }

    #[test]
    fn expect_shrink_accepts_a_shrink_under_the_strategy_asked() {
        let proof = expect_shrink(shrink_of::<zkm_prover::Keccak256Suite>(), "keccak256-v1")
            .expect("refused the proof asked for");
        let ZKMProof::Shrink(shrink) = proof else { panic!("{proof:?}") };
        assert_eq!(shrink.strategy(), "keccak256-v1");
    }

    #[test]
    fn expect_shrink_refuses_a_shrink_under_another_strategy() {
        let refused = expect_shrink(shrink_of::<zkm_prover::Sha256Suite>(), "keccak256-v1")
            .expect_err("took a SHA-256 shrink for a Keccak-256 one");
        let message = refused.to_string();
        assert!(message.contains("sha256-v1") && message.contains("keccak256-v1"), "{message}");
    }

    /// Such as the compressed proof of a server built before
    /// `shrink_strategy`.
    #[test]
    fn expect_shrink_refuses_a_proof_of_another_kind() {
        for proof in [ZKMProof::Core(vec![]), ZKMProof::CompressToGroth16] {
            let kind = ZKMProofKind::from(&proof);
            let refused = expect_shrink(proof, "keccak256-v1")
                .expect_err("took a proof of another kind for a shrink");
            assert!(refused.to_string().contains(&format!("{kind:?}")), "{refused}");
        }
    }

    #[test]
    fn an_empty_or_invalid_api_key_is_refused() {
        let endpoint = Some("http://127.0.0.1:1".to_string());
        assert!(NetworkProver::with_overrides(Some("\n".to_string()), endpoint.clone()).is_err());
        assert!(NetworkProver::with_overrides(Some("bad\nkey".to_string()), endpoint).is_err());
    }
}
