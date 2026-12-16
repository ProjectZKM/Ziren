//! A core request names a proving key the GPU server already holds instead of
//! carrying it, and carries it again when the server no longer holds it.

use std::sync::{Arc, Mutex};

use twirp::{axum::Router, TwirpErrorResponse};
use zkm_core_machine::io::ZKMStdin;
use zkm_cuda::api::{self, ProverService};
use zkm_cuda::{
    proving_key_id, KeyedProveCoreRequestPayload, StatelessProveCoreRequestPayload, ZKMCudaProver,
    ZKMGpuServer,
};
use zkm_primitives::io::ZKMPublicValues;
use zkm_prover::{
    components::DefaultProverComponents, ZKMCoreProof, ZKMCoreProofData, ZKMProver, ZKMProvingKey,
};

const CYCLES: u64 = 7;

/// Answers core requests with an empty proof of [`CYCLES`] cycles and keeps the
/// key of each request, empty for one that carried the proving key. With
/// `keyed_replies` off it answers as a server that predates keyed requests.
#[derive(Clone)]
struct KeyServer {
    keyed_replies: bool,
    held: Arc<Mutex<Option<Vec<u8>>>>,
    keys: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl KeyServer {
    fn start(keyed_replies: bool) -> (Self, String) {
        let server = Self {
            keyed_replies,
            held: Arc::new(Mutex::new(None)),
            keys: Arc::new(Mutex::new(Vec::new())),
        };
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}/twirp/", listener.local_addr().unwrap());
        listener.set_nonblocking(true).unwrap();
        let api = server.clone();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                let routes = Router::new().nest(api::SERVICE_FQN, api::router(api));
                let app = Router::new().nest("/twirp", routes);
                twirp::axum::serve(listener, app).await.unwrap();
            });
        });
        (server, endpoint)
    }

    fn keys(&self) -> Vec<Vec<u8>> {
        self.keys.lock().unwrap().clone()
    }
}

fn unused<T>() -> Result<T, TwirpErrorResponse> {
    Err(twirp::unimplemented("not used by this test"))
}

#[twirp::async_trait::async_trait]
impl ProverService for KeyServer {
    async fn setup(
        &self,
        _: twirp::Context,
        _: api::SetupRequest,
    ) -> Result<api::SetupResponse, TwirpErrorResponse> {
        unused()
    }

    async fn ready(
        &self,
        _: twirp::Context,
        _: api::ReadyRequest,
    ) -> Result<api::ReadyResponse, TwirpErrorResponse> {
        Ok(api::ReadyResponse { ready: true })
    }

    async fn prove_core(
        &self,
        _: twirp::Context,
        _: api::ProveCoreRequest,
    ) -> Result<api::ProveCoreResponse, TwirpErrorResponse> {
        unused()
    }

    async fn prove_core_stateless(
        &self,
        _: twirp::Context,
        req: api::ProveCoreRequest,
    ) -> Result<api::ProveCoreResponse, TwirpErrorResponse> {
        self.keys.lock().unwrap().push(req.key.clone());
        let stdin = if req.key.is_empty() {
            let payload: StatelessProveCoreRequestPayload = bincode::deserialize(&req.data)
                .map_err(|e| twirp::invalid_argument(e.to_string()))?;
            *self.held.lock().unwrap() = Some(proving_key_id(&payload.pk.vk));
            payload.stdin
        } else {
            if self.held.lock().unwrap().as_ref() != Some(&req.key) {
                return Err(twirp::not_found("no proving key with this id"));
            }
            let payload: KeyedProveCoreRequestPayload = bincode::deserialize(&req.data)
                .map_err(|e| twirp::invalid_argument(e.to_string()))?;
            payload.stdin
        };
        let proof = ZKMCoreProof {
            proof: ZKMCoreProofData(Vec::new(), Vec::new()),
            stdin,
            public_values: ZKMPublicValues::new(),
            cycles: CYCLES,
        };
        Ok(api::ProveCoreResponse {
            result: bincode::serialize(&proof).unwrap(),
            prove_ms: 1,
            keyed: self.keyed_replies,
        })
    }

    async fn compress(
        &self,
        _: twirp::Context,
        _: api::CompressRequest,
    ) -> Result<api::CompressResponse, TwirpErrorResponse> {
        unused()
    }

    async fn shrink(
        &self,
        _: twirp::Context,
        _: api::ShrinkRequest,
    ) -> Result<api::ShrinkResponse, TwirpErrorResponse> {
        unused()
    }

    async fn wrap(
        &self,
        _: twirp::Context,
        _: api::WrapRequest,
    ) -> Result<api::WrapResponse, TwirpErrorResponse> {
        unused()
    }

    async fn compact_shrink(
        &self,
        _: twirp::Context,
        _: api::CompactShrinkRequest,
    ) -> Result<api::CompactShrinkResponse, TwirpErrorResponse> {
        unused()
    }
}

fn fibonacci_key() -> ZKMProvingKey {
    let prover = ZKMProver::<DefaultProverComponents>::new();
    prover.setup(test_artifacts::FIBONACCI_ELF).0
}

fn prove(client: &ZKMCudaProver, pk: &ZKMProvingKey) {
    let mut stdin = ZKMStdin::new();
    stdin.write(&10u32);
    let proof = client.prove_core_stateless_retaining(pk, &stdin, true).unwrap();
    assert_eq!(proof.cycles, CYCLES);
    assert_eq!(proof.stdin.buffer, stdin.buffer);
}

#[test]
fn the_key_is_sent_once_and_again_after_the_server_lost_it() {
    let pk = fibonacci_key();
    let id = proving_key_id(&pk.vk);
    let (server, endpoint) = KeyServer::start(true);
    let client = ZKMCudaProver::new(ZKMGpuServer::External { endpoint }).unwrap();

    prove(&client, &pk);
    prove(&client, &pk);
    prove(&client, &pk);
    assert_eq!(server.keys(), vec![Vec::new(), id.clone(), id.clone()]);

    *server.held.lock().unwrap() = None;
    prove(&client, &pk);
    prove(&client, &pk);
    assert_eq!(server.keys()[3..], [id.clone(), Vec::new(), id]);
}

#[test]
fn a_server_without_keyed_requests_always_gets_the_key() {
    let pk = fibonacci_key();
    let (server, endpoint) = KeyServer::start(false);
    let client = ZKMCudaProver::new(ZKMGpuServer::External { endpoint }).unwrap();

    prove(&client, &pk);
    prove(&client, &pk);
    assert_eq!(server.keys(), vec![Vec::<u8>::new(), Vec::new()]);
}
