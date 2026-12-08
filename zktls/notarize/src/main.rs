use std::{env, future::IntoFuture, path::PathBuf};

use anyhow::{Context, Result, bail};
use futures::io::{AsyncReadExt as _, AsyncWriteExt as _};
use http_body_util::Full;
use hyper::{Request, body::Bytes, header};
use hyper_util::rt::TokioIo;
use k256::ecdsa::SigningKey;
use tlsn::{
    Session,
    attestation::{
        Attestation, AttestationConfig, CryptoProvider,
        request::{Request as AttestationRequest, RequestConfig},
        signing::Secp256k1Signer,
    },
    config::{
        prove::ProveConfig, prover::ProverConfig, tls::TlsClientConfig,
        tls_commit::mpc::MpcTlsConfig, verifier::VerifierConfig,
    },
    connection::{CertBinding, ConnectionInfo, HandshakeData, ServerName, TranscriptLength},
    prover::ProverOutput,
    transcript::{ContentType, TranscriptCommitConfig},
    verifier::{VerifierCommitStart, VerifierOutput},
    webpki::RootCertStore,
};
use tlsn_formats::http::{DefaultHttpCommitter, HttpCommit, HttpTranscript};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

const HOST: &str = "api.moonshot.ai";
const MAX_SENT: usize = 1 << 12;
const MAX_RECV: usize = 1 << 14;

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = env::args().skip(1).collect();
    let [method, path, out, rest @ ..] = args.as_slice() else {
        bail!("usage: notarize METHOD PATH OUT_DIR [BODY_FILE]");
    };
    let body = match rest {
        [] => Vec::new(),
        [file] => std::fs::read(file)?,
        _ => bail!("too many arguments"),
    };
    let auth = env::var("MOONSHOT_API_KEY").ok();
    let key = notary_key()?;
    let out = PathBuf::from(out);
    std::fs::create_dir_all(&out)?;
    std::fs::write(out.join("notary.pub.sec1"), key.verifying_key().to_sec1_bytes())?;

    let (notary_socket, prover_socket) = tokio::io::duplex(1 << 23);
    let notary = tokio::spawn(notary(notary_socket, key));
    let presentation = prover(prover_socket, method, path, body, auth).await?;
    notary.await??;
    std::fs::write(out.join("presentation.bin"), presentation)?;
    println!("wrote {}", out.join("presentation.bin").display());
    Ok(())
}

fn notary_key() -> Result<SigningKey> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let dir = PathBuf::from(env::var("HOME")?).join(".config");
    let path = dir.join("antseed-test-notary.key");
    match std::fs::read(&path) {
        Ok(bytes) => return Ok(SigningKey::from_slice(&bytes)?),
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
        Err(_) => {}
    }
    std::fs::create_dir_all(&dir)?;
    let key = SigningKey::random(&mut k256::elliptic_curve::rand_core::OsRng);
    std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path)?.write_all(&key.to_bytes())?;
    Ok(key)
}

async fn prover<S: AsyncWrite + AsyncRead + Send + Sync + Unpin + 'static>(
    socket: S,
    method: &str,
    path: &str,
    body: Vec<u8>,
    auth: Option<String>,
) -> Result<Vec<u8>> {
    let (driver, mut handle) = Session::new(socket.compat()).split();
    let driver_task = tokio::spawn(driver);
    let prover = handle
        .new_prover(ProverConfig::builder().build()?)?
        .commit(MpcTlsConfig::builder().max_sent_data(MAX_SENT).max_recv_data(MAX_RECV).build()?)
        .await?;
    let tcp = tokio::net::TcpStream::connect((HOST, 443)).await?;
    let (tls, prover) = prover.connect(
        TlsClientConfig::builder()
            .server_name(ServerName::Dns(HOST.try_into()?))
            .root_store(RootCertStore::mozilla())
            .build()?,
        tcp.compat(),
    )?;
    let prover_task = tokio::spawn(prover.into_future());
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls.compat())).await?;
    tokio::spawn(connection);

    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, HOST)
        .header(header::ACCEPT_ENCODING, "identity")
        .header(header::CONNECTION, "close");
    if !body.is_empty() {
        request = request.header(header::CONTENT_TYPE, "application/json");
    }
    if let Some(auth) = &auth {
        request = request.header(header::AUTHORIZATION, format!("Bearer {auth}"));
    }
    let response = sender.send_request(request.body(Full::new(Bytes::from(body)))?).await?;
    println!("status {}", response.status());

    let mut prover = prover_task.await??;
    let transcript = HttpTranscript::parse(prover.transcript())?;
    let mut commit = TranscriptCommitConfig::builder(prover.transcript());
    DefaultHttpCommitter::default().commit_transcript(&mut commit, &transcript)?;
    let mut request_config = RequestConfig::builder();
    request_config.transcript_commit(commit.build()?);
    let request_config = request_config.build()?;
    let mut prove = ProveConfig::builder(prover.transcript());
    if let Some(config) = request_config.transcript_commit() {
        prove.transcript_commit(config.clone());
    }
    let ProverOutput { transcript_commitments, transcript_secrets, .. } = prover.prove(&prove.build()?).await?;
    let prover_transcript = prover.transcript().clone();
    let tls_transcript = prover.tls_transcript().clone();
    prover.close().await?;

    let mut attestation_request = AttestationRequest::builder(&request_config);
    attestation_request
        .server_name(ServerName::Dns(HOST.try_into()?))
        .handshake_data(HandshakeData {
            certs: tls_transcript.server_cert_chain().context("missing cert chain")?.to_vec(),
            sig: tls_transcript.server_signature().context("missing server signature")?.clone(),
            binding: tls_transcript.certificate_binding().clone(),
        })
        .transcript(prover_transcript)
        .transcript_commitments(transcript_secrets, transcript_commitments);
    let provider = CryptoProvider::default();
    let (attestation_request, secrets) = attestation_request.build(&provider)?;

    handle.close();
    let mut socket = driver_task.await??;
    socket.write_all(&bincode::serialize(&attestation_request)?).await?;
    socket.close().await?;
    let mut attestation = Vec::new();
    socket.read_to_end(&mut attestation).await?;
    let attestation: Attestation = bincode::deserialize(&attestation)?;
    attestation_request.validate(&attestation, &provider)?;

    let transcript = HttpTranscript::parse(secrets.transcript())?;
    let mut proof = secrets.transcript_proof_builder();
    let sent = &transcript.requests[0];
    proof.reveal_sent(sent.without_data())?;
    proof.reveal_sent(&sent.request.target)?;
    for h in &sent.headers {
        if h.name.as_str().eq_ignore_ascii_case(header::AUTHORIZATION.as_str()) {
            proof.reveal_sent(h.without_value())?;
        } else {
            proof.reveal_sent(h)?;
        }
    }
    if let Some(body) = &sent.body {
        proof.reveal_sent(body)?;
    }
    proof.reveal_recv(&transcript.responses[0])?;
    let mut presentation = attestation.presentation_builder(&provider);
    presentation.identity_proof(secrets.identity_proof()).transcript_proof(proof.build()?);
    Ok(bincode::serialize(&presentation.build()?)?)
}

async fn notary<S: AsyncWrite + AsyncRead + Send + Sync + Unpin + 'static>(socket: S, key: SigningKey) -> Result<()> {
    let (driver, mut handle) = Session::new(socket.compat()).split();
    let driver_task = tokio::spawn(driver);
    let config = VerifierConfig::builder().root_store(RootCertStore::mozilla()).build()?;
    let verifier = match handle.new_verifier(config)?.commit().await? {
        VerifierCommitStart::Mpc(verifier) => verifier.accept().await?.run().await?,
        VerifierCommitStart::Proxy(verifier) => {
            verifier.reject(Some("expecting MPC-TLS")).await?;
            bail!("proxy mode rejected");
        }
    };
    let (VerifierOutput { transcript_commitments, .. }, verifier) = verifier.verify().await?.accept().await?;
    let tls = verifier.tls_transcript().clone();
    verifier.close().await?;
    let app_len = |records: &[tlsn::transcript::Record]| -> u32 {
        records.iter().filter(|r| r.typ == ContentType::ApplicationData).map(|r| r.ciphertext.len() as u32).sum()
    };
    let (sent, received) = (app_len(tls.sent()), app_len(tls.recv()));

    handle.close();
    let mut socket = driver_task.await??;
    let mut request = Vec::new();
    socket.read_to_end(&mut request).await?;
    let request: AttestationRequest = bincode::deserialize(&request)?;
    let mut provider = CryptoProvider::default();
    provider.signer.set_signer(Box::new(Secp256k1Signer::new(&key.to_bytes())?));
    let mut config = AttestationConfig::builder();
    config.supported_signature_algs(Vec::from_iter(provider.signer.supported_algs()));
    let CertBinding::V1_2(binding) = tls.certificate_binding() else { bail!("unsupported cert binding") };
    let config = config.build()?;
    let mut attestation = Attestation::builder(&config).accept_request(request)?;
    attestation
        .connection_info(ConnectionInfo {
            time: tls.time(),
            version: tls.version(),
            transcript_length: TranscriptLength { sent, received },
        })
        .server_ephemeral_key(binding.server_ephemeral_key.clone())
        .transcript_commitments(transcript_commitments);
    socket.write_all(&bincode::serialize(&attestation.build(&provider)?)?).await?;
    socket.close().await?;
    Ok(())
}
