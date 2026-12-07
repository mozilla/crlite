//! # rust-query-crlite
//!
extern crate base64;
extern crate bincode;
extern crate byteorder;
extern crate clap;
extern crate clubcard;
extern crate der_parser;
extern crate hex;
extern crate log;
extern crate num_bigint;
extern crate pem;
extern crate reqwest;
extern crate rust_cascade;
extern crate rustls;
extern crate serde;
extern crate sha2;
extern crate stderrlog;
extern crate x509_parser;

use clap::Parser;
use clubcard_crlite::{CRLiteClubcard, CRLiteStatus, IssuerSpkiHash, LogId, Timestamp};
use der_parser::oid;
use log::*;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fmt::Display;
use std::io::prelude::Write;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use x509_parser::prelude::*;

use base64::engine::general_purpose::URL_SAFE;
use base64::prelude::*;

const ENROLLED_JSON_URL_TEMPLATE: &str =
    "https://storage.googleapis.com/crlite-filters-prod/{}/enrolled.json";

const STAGE_ATTACH_URL: &str = "https://firefox-settings-attachments.cdn.allizom.org/";
const STAGE_URL: &str =
    "https://firefox.settings.services.allizom.org/v1/buckets/security-state-staging/collections/";

const PROD_ATTACH_URL: &str = "https://firefox-settings-attachments.cdn.mozilla.net/";
const PROD_URL: &str =
    "https://firefox.settings.services.mozilla.com/v1/buckets/security-state-staging/collections/";

#[rustfmt::skip]
const OID_SCT_EXTENSION: &der_parser::Oid = &oid!(1.3.6.1.4.1.11129.2.4.2);

type IssuerDN = Vec<u8>;
type DERCert = Vec<u8>;

#[derive(Debug)]
enum Status {
    Expired,
    Good,
    NotCovered,
    NotEnrolled,
    Revoked,
}

#[derive(Debug)]
struct CRLiteDBError {
    message: String,
}

impl<T: Display> From<T> for CRLiteDBError {
    fn from(err: T) -> CRLiteDBError {
        CRLiteDBError {
            message: format!("{}", err),
        }
    }
}

#[derive(Deserialize)]
struct CertRevCollection {
    data: Vec<CertRevRecord>,
}

#[allow(non_snake_case)]
#[derive(Deserialize)]
struct CertRevRecord {
    attachment: CertRevRecordAttachment,
    incremental: bool,
    channel: Option<CRLiteFilterChannel>,
}

#[derive(Deserialize)]
struct CertRevRecordAttachment {
    hash: String,
    filename: String,
    location: String,
}

#[derive(Deserialize)]
struct EnrolledRecord {
    #[serde(rename = "uniqueID")]
    unique_id: String,
    pem: String,
}

fn extract_run_id(path: &Path) -> Option<(String, u32)> {
    let filename = path.file_name()?.to_str()?;
    let mut parts = filename.splitn(3, '-');
    let date = parts.next()?;
    let revision: u32 = parts.next()?.parse().ok()?;
    if date.len() == 8 && date.chars().all(|c| c.is_ascii_digit()) {
        Some((date.to_string(), revision))
    } else {
        None
    }
}

fn update_intermediates(db_dir: &Path) -> Result<(), CRLiteDBError> {
    let intermediates_path = db_dir.join("crlite.intermediates");

    // Find the lexicographically largest "yyyymmdd-r" prefix among downloaded filter files.
    let mut latest_run_id: Option<(String, u32)> = None;
    for dir_entry in std::fs::read_dir(db_dir)? {
        let Ok(dir_entry) = dir_entry else { continue };
        if let Some(run_id) = extract_run_id(&dir_entry.path()) {
            latest_run_id = Some(match latest_run_id {
                None => run_id,
                Some(current) => current.max(run_id),
            });
        }
    }

    let (date, revision) = latest_run_id.ok_or_else(|| {
        CRLiteDBError::from("no filter files found; cannot determine enrolled.json URL")
    })?;

    let enrolled_url = ENROLLED_JSON_URL_TEMPLATE.replace("{}", &format!("{}-{}", date, revision));
    debug!("Fetching {}", enrolled_url);
    let records: Vec<EnrolledRecord> = reqwest::blocking::get(&enrolled_url)
        .map_err(|_| CRLiteDBError::from("could not fetch enrolled.json"))?
        .json()
        .map_err(|_| CRLiteDBError::from("could not parse enrolled.json"))?;

    let intermediates = Intermediates::from_enrolled_json(&records);
    let encoded_intermediates = intermediates.encode()?;
    std::fs::write(intermediates_path, &encoded_intermediates)?;

    Ok(())
}

fn update_db(
    db_dir: &Path,
    attachment_url: &str,
    base_url: &str,
    channel: &CRLiteFilterChannel,
) -> Result<(), CRLiteDBError> {
    debug!(
        "Fetching cert-revocations records from remote settings {}",
        base_url
    );
    let cert_rev_records: CertRevCollection =
        reqwest::blocking::get(base_url.to_owned() + "cert-revocations/records")
            .map_err(|_| CRLiteDBError::from("could not fetch remote settings collection"))?
            .json()
            .map_err(|_| CRLiteDBError::from("could not read remote settings data"))?;

    let filters: Vec<&CertRevRecord> = cert_rev_records
        .data
        .iter()
        .filter(|x| x.channel.unwrap_or_default() == *channel)
        .collect();

    if filters.iter().filter(|x| !x.incremental).count() != 1 {
        return Err(CRLiteDBError::from(
            "number of full filters found in remote settings is not 1",
        ));
    }

    let expected_filenames: HashSet<OsString> = filters
        .iter()
        .map(|x| x.attachment.filename.clone().into())
        .collect();

    // Remove any filter or delta files that are not listed in the collection
    for dir_entry in std::fs::read_dir(db_dir)? {
        let Ok(dir_entry) = dir_entry else { continue };
        let dir_entry_path = dir_entry.path();
        let extension = dir_entry_path
            .extension()
            .and_then(|os_str| os_str.to_str());
        if (extension == Some("delta") || extension == Some("filter"))
            && !expected_filenames.contains(&dir_entry.file_name())
        {
            debug!("Removing {:?}", dir_entry.file_name());
            let _ = std::fs::remove_file(dir_entry_path);
        }
    }

    for filter in filters {
        let expected_digest = hex::decode(&filter.attachment.hash)
            .map_err(|_| CRLiteDBError::from("filter digest corrupted"))?;
        let path = db_dir.join(filter.attachment.filename.clone());
        if path.exists() {
            let digest = Sha256::digest(std::fs::read(&path)?);
            if expected_digest == digest.as_slice() {
                debug!("Found existing copy of {}", filter.attachment.filename);
                continue;
            }
        }

        let filter_url = format!("{}{}", attachment_url, filter.attachment.location);
        debug!(
            "Fetching {} from {}",
            filter.attachment.filename, filter_url
        );
        let filter_bytes = &reqwest::blocking::get(filter_url)
            .map_err(|_| CRLiteDBError::from("could not fetch filter"))?
            .bytes()
            .map_err(|_| CRLiteDBError::from("could not read filter"))?;

        let digest = Sha256::digest(filter_bytes);
        if expected_digest != digest.as_slice() {
            return Err(CRLiteDBError::from("filter digest mismatch"));
        }

        std::fs::write(&path, filter_bytes)?;
    }

    Ok(())
}

fn get_sct_ids_and_timestamps(cert: &X509Certificate) -> Vec<([u8; 32], u64)> {
    let sct_extension = match cert.tbs_certificate.get_extension_unique(OID_SCT_EXTENSION) {
        Ok(Some(sct_extension)) => sct_extension,
        _ => return vec![],
    };
    let scts = match sct_extension.parsed_extension() {
        ParsedExtension::SCT(scts) => scts,
        _ => return vec![],
    };
    scts.iter()
        .map(|sct| (*sct.id.key_id, sct.timestamp))
        .collect()
}

enum Filter {
    Clubcard((/* filename */ String, CRLiteClubcard)),
}

impl Filter {
    fn from_file(file: &PathBuf) -> Result<Self, CRLiteDBError> {
        let name = file
            .file_name()
            .and_then(std::ffi::OsStr::to_str)
            .unwrap_or_default();
        if let Ok(clubcard) = CRLiteClubcard::from_bytes(&std::fs::read(file)?) {
            return Ok(Filter::Clubcard((name.into(), clubcard)));
        }
        Err(CRLiteDBError::from("could not load filter"))
    }

    fn name(&self) -> &str {
        match self {
            Filter::Clubcard((name, _)) => name,
        }
    }

    fn has(
        &self,
        issuer_spki_hash: &[u8; 32],
        serial: &[u8],
        timestamps: &[([u8; 32], u64)],
    ) -> Status {
        match self {
            Filter::Clubcard((_, clubcard)) => {
                let issuer_spki_hash = IssuerSpkiHash(issuer_spki_hash.clone());
                let crlite_key = clubcard_crlite::CRLiteKey::new(&issuer_spki_hash, serial);
                match clubcard.contains(
                    &crlite_key,
                    timestamps.iter().map(|(x, y)| (LogId(*x), Timestamp(*y))),
                ) {
                    CRLiteStatus::Good => Status::Good,
                    CRLiteStatus::NotCovered => Status::NotCovered,
                    CRLiteStatus::NotEnrolled => Status::NotEnrolled,
                    CRLiteStatus::Revoked => Status::Revoked,
                }
            }
        }
    }
}

struct CRLiteDB {
    filters: Vec<Filter>,
    intermediates: Intermediates,
}

impl CRLiteDB {
    fn load(db_dir: &Path) -> Result<Self, CRLiteDBError> {
        let intermediates_path = db_dir.join("crlite.intermediates");

        let mut filters = vec![];
        let mut most_recent_time = None;
        for dir_entry in std::fs::read_dir(db_dir)? {
            let Ok(dir_entry) = dir_entry else { continue };
            let dir_entry_path = dir_entry.path();
            let extension = dir_entry_path
                .extension()
                .and_then(|os_str| os_str.to_str());
            if extension == Some("delta") || extension == Some("filter") {
                filters.push(Filter::from_file(&dir_entry_path)?);
                if let Ok(metadata) = std::fs::metadata(&dir_entry_path) {
                    if let Ok(modified) = metadata.modified() {
                        most_recent_time = Some(
                            most_recent_time
                                .map_or(modified, |t: std::time::SystemTime| t.max(modified)),
                        );
                    }
                }
            }
        }

        // Sort the filters by name so that (when trace level output is enabled)
        // individual results are sorted chronologically.
        filters.sort_by_key(|x| x.name().to_string());

        if filters.is_empty() {
            error!(
                "No CRLite filters found. All results will indicate NotCovered. Use --update to download filters."
            );
        } else if let Some(time) = most_recent_time {
            if let Ok(duration) = std::time::SystemTime::now().duration_since(time) {
                info!(
                    "Loaded {} CRLite filter(s), most recent was downloaded: {} hours ago",
                    filters.len(),
                    duration.as_secs() / 3600
                );
            }
        }

        // If db_dir is the security_state directory of a firefox profile,
        // then it will have all of the files except for crlite.intermediates.
        // It might be useful to inspect a firefox profile without updating
        // the other files. So let's fetch the intermediates file if it's the
        // only one missing.
        if !intermediates_path.exists() {
            update_intermediates(db_dir)?;
        }

        let intermediates_bytes = std::fs::read(intermediates_path)?;
        let intermediates = Intermediates::from_bincode(&intermediates_bytes)?;

        Ok(CRLiteDB {
            filters,
            intermediates,
        })
    }

    pub fn query(&self, cert: &X509Certificate) -> Status {
        let serial = cert.tbs_certificate.raw_serial();

        debug!("Issuer DN: {}", cert.tbs_certificate.issuer);
        debug!("Subject DN: {}", cert.tbs_certificate.subject);
        debug!("Serial number: {}", hex::encode(serial));

        let issuer_spki = match self.intermediates.lookup_issuer_spki(cert) {
            Some(issuer_spki) => issuer_spki.raw,
            _ => return Status::NotEnrolled,
        };

        let issuer_spki_hash: [u8; 32] = Sha256::digest(issuer_spki).into();

        debug!("Issuer SPKI hash: {}", URL_SAFE.encode(issuer_spki_hash));

        // An expired certificate, even if enrolled and covered, might
        // not be included in the filter.
        if !cert.tbs_certificate.validity.is_valid() {
            return Status::Expired;
        }

        let mut maybe_good = false;
        let mut covered = false;

        let issuer_spki_hash = Sha256::digest(issuer_spki);
        for filter in &self.filters {
            let one_filter_result = filter.has(
                issuer_spki_hash.as_ref(),
                serial,
                &get_sct_ids_and_timestamps(cert),
            );
            trace!("{}: {:?}", filter.name(), one_filter_result);
            match one_filter_result {
                Status::Revoked => return Status::Revoked,
                Status::Good => maybe_good = true,
                Status::NotEnrolled => covered = true,
                _ => (),
            }
        }
        if maybe_good {
            return Status::Good;
        }
        if covered {
            return Status::NotEnrolled;
        }
        Status::NotCovered
    }
}

struct Intermediates(HashMap<IssuerDN, Vec<DERCert>>);
impl Intermediates {
    fn new() -> Self {
        Intermediates(HashMap::new())
    }

    fn from_enrolled_json(records: &[EnrolledRecord]) -> Self {
        let mut intermediates = Intermediates::new();
        for record in records {
            let der = match pem::parse(&record.pem) {
                Ok(der) => der,
                Err(_) => {
                    trace!(
                        "Could not parse PEM in enrolled.json entry with uniqueID {}",
                        record.unique_id
                    );
                    continue;
                }
            };
            if let Ok((_, cert)) = X509Certificate::from_der(&der.contents) {
                let name = cert.tbs_certificate.subject.as_raw();
                intermediates
                    .0
                    .entry(name.to_vec())
                    .or_default()
                    .push(der.contents);
            } else {
                trace!(
                    "Could not parse certificate in enrolled.json entry with uniqueID {}",
                    record.unique_id
                );
            }
        }
        intermediates
    }

    fn from_bincode(bytes: &[u8]) -> Result<Intermediates, CRLiteDBError> {
        let inner = bincode::deserialize(bytes)
            .map_err(|_| CRLiteDBError::from("could not deserialize bincoded intermediates"))?;
        Ok(Intermediates(inner))
    }

    fn encode(&self) -> Result<Vec<u8>, CRLiteDBError> {
        bincode::serialize(&self.0)
            .map_err(|_| CRLiteDBError::from("could not serialize intermediates"))
    }

    fn lookup_issuer_spki(&self, cert: &X509Certificate) -> Option<SubjectPublicKeyInfo<'_>> {
        let issuer_dn = cert.tbs_certificate.issuer.as_raw();
        if let Some(der_issuer_certs) = self.0.get(issuer_dn) {
            let parsed_issuer_certs = der_issuer_certs
                .iter()
                .filter_map(|x| X509Certificate::from_der(x).ok());
            for (_, issuer) in parsed_issuer_certs {
                let issuer_spki = issuer.tbs_certificate.subject_pki;
                if cert.verify_signature(Some(&issuer_spki)).is_ok() {
                    return Some(issuer_spki);
                }
            }
        }
        None
    }
}

struct AcceptAllCertsVerifier;
impl rustls::client::ServerCertVerifier for AcceptAllCertsVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::Certificate,
        _intermediates: &[rustls::Certificate],
        _server_name: &rustls::ServerName,
        _scts: &mut dyn Iterator<Item = &[u8]>,
        _ocsp_response: &[u8],
        _now: std::time::SystemTime,
    ) -> Result<rustls::client::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::ServerCertVerified::assertion())
    }
}

fn signoff(db: &CRLiteDB, host_file_url: &str) -> Result<CmdResult, CRLiteDBError> {
    let host_file = reqwest::blocking::get(host_file_url)
        .map_err(|_| CRLiteDBError::from("could not fetch hosts file"))?
        .text()
        .map_err(|_| CRLiteDBError::from("could not read hosts file"))?;

    let hosts: Vec<&str> = host_file
        .lines()
        .map(|line| line.trim())
        .filter(|line| !(line.starts_with('#') || line.is_empty()))
        .collect();

    query_https_hosts(db, &hosts)
}

fn query_https_hosts(db: &CRLiteDB, hosts: &[&str]) -> Result<CmdResult, CRLiteDBError> {
    let mut found_revoked_certs = false;

    let config = Arc::new(
        rustls::ClientConfig::builder()
            .with_safe_defaults()
            .with_custom_certificate_verifier(Arc::new(AcceptAllCertsVerifier))
            .with_no_client_auth(),
    );

    for host in hosts.iter() {
        if CmdResult::SomeRevoked == query_https_host(db, host, Arc::clone(&config))? {
            found_revoked_certs = true;
        }
    }

    match found_revoked_certs {
        true => Ok(CmdResult::SomeRevoked),
        false => Ok(CmdResult::NoneRevoked),
    }
}

fn query_https_host(
    db: &CRLiteDB,
    host: &str,
    tls_config: Arc<rustls::ClientConfig>,
) -> Result<CmdResult, CRLiteDBError> {
    let (host, port) = host.rsplit_once(':').unwrap_or((host, "443"));
    let port: u16 = port
        .parse()
        .map_err(|_| CRLiteDBError::from(format!("{}: malformed host port", host)))?;
    let addrs = (String::from(host), port)
        .to_socket_addrs()
        .map_err(|e| CRLiteDBError::from(format!("could not lookup {}: {}", host, e)))?;
    for addr in addrs.as_ref() {
        match query_https_addr(db, host, addr, Arc::clone(&tls_config)) {
            Ok(result) => return Ok(result),
            Err(e) => warn!("{}", e.message),
        }
        // Some servers consistently reset our first TLS connection. Try again!
        if let Ok(result) = query_https_addr(db, host, addr, Arc::clone(&tls_config)) {
            return Ok(result);
        }
    }
    // None of the addresses for this host worked
    Err(CRLiteDBError::from(format!(
        "could not obtain cert for {}",
        host
    )))
}

fn query_https_addr(
    db: &CRLiteDB,
    host: &str,
    addr: &SocketAddr,
    tls_config: Arc<rustls::ClientConfig>,
) -> Result<CmdResult, CRLiteDBError> {
    let server_name = rustls::ServerName::try_from(host)
        .map_err(|_| CRLiteDBError::from(format!("invalid DNS name: {}", host)))?;

    let mut conn = rustls::ClientConnection::new(Arc::clone(&tls_config), server_name)
        .map_err(|e| CRLiteDBError::from(format!("{}: tls error: {}", host, e)))?;

    let mut sock = TcpStream::connect(addr)
        .map_err(|e| CRLiteDBError::from(format!("{}: tcp error: {}", host, e)))?;

    let mut tls = rustls::Stream::new(&mut conn, &mut sock);
    tls.flush() // finish the handshake
        .map_err(|e| CRLiteDBError::from(format!("{}: tls error: {}", host, e)))?;

    let certs = conn
        .peer_certificates()
        .ok_or_else(|| CRLiteDBError::from("no peer certificates"))?;
    let (_, cert) = X509Certificate::from_der(certs[0].as_ref())
        .map_err(|_| CRLiteDBError::from("could not parse certificate"))?;

    debug!("Loaded certificate from {}", host);
    let status = db.query(&cert);
    match status {
        Status::Expired => info!("{} {:?}", host, status),
        Status::Good => info!("{} {:?}", host, status),
        Status::NotCovered => info!("{} {:?}", host, status),
        Status::NotEnrolled => info!("{} {:?}", host, status),
        Status::Revoked => info!("{} {:?}", host, status),
    }
    match status {
        Status::Revoked => Ok(CmdResult::SomeRevoked),
        _ => Ok(CmdResult::NoneRevoked),
    }
}

fn query_cert_pem_or_der_bytes(db: &CRLiteDB, input: &[u8]) -> Result<Status, CRLiteDBError> {
    let der_cert = match pem::parse(input) {
        Ok(pem_cert) => pem_cert.contents,
        _ => input.to_vec(),
    };
    X509Certificate::from_der(&der_cert)
        .map(|(_, cert)| db.query(&cert))
        .map_err(|_| CRLiteDBError::from("could not parse certificate"))
}

fn query_certs(db: &CRLiteDB, files: &[PathBuf]) -> Result<CmdResult, CRLiteDBError> {
    let mut found_revoked_certs = false;
    for file in files {
        if !file.exists() {
            warn!("File does not exist: {}", file.display());
            continue;
        }
        let input = match std::fs::read(file) {
            Ok(input) => {
                debug!("Loaded certificate from {}", file.display());
                input
            }
            Err(_) => {
                warn!("Could not read file: {}", file.display());
                continue;
            }
        };
        match query_cert_pem_or_der_bytes(db, &input) {
            Ok(Status::Revoked) => {
                found_revoked_certs = true;
                info!("{} {:?}", file.display(), Status::Revoked);
            }
            Ok(status) => info!("{} {:?}", file.display(), status),
            Err(e) => {
                warn!("Query error: {:?}", e);
                continue;
            }
        }
    }
    match found_revoked_certs {
        true => Ok(CmdResult::SomeRevoked),
        false => Ok(CmdResult::NoneRevoked),
    }
}

fn query_crtsh_id(db: &CRLiteDB, id: &str) -> Result<CmdResult, CRLiteDBError> {
    let cert_bytes = &reqwest::blocking::get(format!("https://crt.sh/?d={id}"))
        .map_err(|_| CRLiteDBError::from("could not fetch crt.sh item"))?
        .bytes()
        .map_err(|_| CRLiteDBError::from("could not read crt.sh item"))?;

    match query_cert_pem_or_der_bytes(db, cert_bytes) {
        Ok(Status::Revoked) => {
            info!("{} {:?}", id, Status::Revoked);
            Ok(CmdResult::SomeRevoked)
        }
        Ok(status) => {
            info!("{} {:?}", id, status);
            Ok(CmdResult::NoneRevoked)
        }
        Err(e) => {
            warn!("Query error: {:?}", e);
            Err(e)
        }
    }
}

/// A standalone tool for querying a Firefox CRLite database.
///
/// Subcommands exit with code 0 if none of the queried certificates are known to be revoked and
/// with code 1 otherwise. An exit code of 0 might mean that the certificate's issuer is not
/// enrolled or that the certificate is not covered by the filter.  Additional information is
/// logged to stderr.
#[derive(Parser)]
struct Cli {
    /// Download a new CRLite filter and associated metadata from Firefox Remote Settings.
    #[clap(long, value_enum)]
    update: Option<RemoteSettingsInstance>,

    /// CRLite filter channel
    #[clap(long, value_enum, default_value = "default")]
    channel: CRLiteFilterChannel,

    /// CRLite directory e.g. <firefox profile>/security_state/.
    #[clap(short, long, default_value = "./crlite_db/")]
    db: PathBuf,

    /// Silence all output.
    #[clap(short = 'q')]
    quiet: bool,

    /// Include debug output in logs.
    #[clap(short = 'v', action = clap::ArgAction::Count)]
    verbose: u8,

    #[clap(subcommand)]
    command: Subcommand,
}

#[derive(clap::ValueEnum, Copy, Clone, Default, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum CRLiteFilterChannel {
    #[default]
    Default,
    Compat,
}

#[derive(clap::ValueEnum, Clone)]
enum RemoteSettingsInstance {
    Prod,
    Stage,
    Dev,
}

#[derive(Parser, Debug)]
enum Subcommand {
    /// Query certificates from TLS handshakes to one or more hosts.
    Https { hosts: Vec<String> },
    /// Fetch a list of https hosts from `host_file_url`, obtain a certificate from each host, and
    /// query each certificate.
    Signoff { host_file_url: String },
    /// Query DER or PEM encoded certificates from one or more files.
    X509 { files: Vec<PathBuf> },
    /// Query a certificate by its crt.sh id
    Crtsh { id: String },
}

#[derive(PartialEq)]
enum CmdResult {
    SomeRevoked,
    NoneRevoked,
}

fn main() {
    let args = Cli::parse();

    stderrlog::new()
        .module(module_path!())
        .quiet(args.quiet)
        .verbosity(std::cmp::min(4, (args.verbose + 2).into()))
        .init()
        .unwrap();

    if std::fs::create_dir_all(&args.db).is_err() {
        error!("Could not create directory: {}", args.db.display());
        std::process::exit(1);
    }

    if args.update.is_some() {
        let (attachment_url, base_url) = match args.update.unwrap() {
            RemoteSettingsInstance::Dev => (STAGE_ATTACH_URL, STAGE_URL),
            RemoteSettingsInstance::Stage => (STAGE_ATTACH_URL, STAGE_URL),
            RemoteSettingsInstance::Prod => (PROD_ATTACH_URL, PROD_URL),
        };

        if let Err(e) = update_db(&args.db, attachment_url, base_url, &args.channel) {
            error!("{}", e.message);
            std::process::exit(1);
        }

        if let Err(e) = update_intermediates(&args.db) {
            error!("{}", e.message);
            std::process::exit(1);
        }
    }

    let db = match CRLiteDB::load(&args.db) {
        Ok(db) => db,
        Err(e) => {
            error!("Error loading CRLite DB: {}", e.message);
            error!("Use --update [prod | stage] to populate DB.");
            std::process::exit(1);
        }
    };

    let result = match args.command {
        Subcommand::Signoff { ref host_file_url } => signoff(&db, host_file_url),
        Subcommand::Https { ref hosts } => {
            let hosts: Vec<&str> = hosts.iter().map(|x| x.as_str()).collect();
            query_https_hosts(&db, &hosts)
        }
        Subcommand::X509 { ref files } => query_certs(&db, files),
        Subcommand::Crtsh { ref id } => query_crtsh_id(&db, id),
    };

    match result {
        Ok(CmdResult::NoneRevoked) => std::process::exit(0),
        Ok(CmdResult::SomeRevoked) => std::process::exit(1),
        Err(e) => {
            error!("{}", e.message);
            std::process::exit(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Remote Settings names an attachment `<run id>-<channel>.filter`, where
    /// the run id is an eight digit date and a revision, so the channel slug
    /// that follows the second dash is what keeps the revision parseable.
    #[test]
    fn extract_run_id_reads_remote_settings_filenames() {
        for (name, expected) in [
            ("20240101-0-default.filter", Some(("20240101", 0))),
            ("20240101-12-default.filter", Some(("20240101", 12))),
            ("20240101-3-default.filter.delta", Some(("20240101", 3))),
            // No channel slug: the revision picks up the extension and fails.
            ("20240101-0.filter", None),
        ] {
            let path = Path::new("/db").join(name);
            let expected = expected.map(|(date, revision)| (date.to_string(), revision));
            assert_eq!(extract_run_id(&path), expected, "for {name}");
        }
    }

    #[test]
    fn extract_run_id_rejects_anything_that_is_not_a_run_id() {
        for name in [
            "enrolled.json",
            "crlite.intermediates",
            // Seven digit date.
            "2024011-0-default.filter",
            // A letter in the date.
            "2024O101-0-default.filter",
            // Non-numeric revision.
            "20240101-x-default.filter",
        ] {
            let path = Path::new("/db").join(name);
            assert_eq!(extract_run_id(&path), None, "for {name}");
        }

        // A path with no final component.
        assert_eq!(extract_run_id(Path::new("/")), None);
    }

    #[test]
    fn enrolled_entries_with_unparseable_pem_are_skipped() {
        let records = vec![
            EnrolledRecord {
                unique_id: "broken".to_string(),
                pem: "this is not a PEM document".to_string(),
            },
            EnrolledRecord {
                unique_id: "empty".to_string(),
                pem: String::new(),
            },
        ];

        // One unusable entry must not stop the rest of the file being read, and
        // here there is no usable entry at all.
        let intermediates = Intermediates::from_enrolled_json(&records);
        assert!(intermediates.0.is_empty());
    }

    #[test]
    fn intermediates_survive_a_bincode_round_trip() {
        let mut original = Intermediates::new();
        original
            .0
            .insert(b"issuer dn".to_vec(), vec![b"der cert".to_vec()]);

        let encoded = original.encode().expect("encode");
        let decoded = Intermediates::from_bincode(&encoded).expect("decode");
        assert_eq!(decoded.0, original.0);
    }

    #[test]
    fn intermediates_reject_bytes_that_are_not_bincode() {
        assert!(Intermediates::from_bincode(b"not bincode at all").is_err());
    }

    #[test]
    fn crlite_db_error_keeps_the_source_message() {
        let err = CRLiteDBError::from("could not fetch filter");
        assert_eq!(err.message, "could not fetch filter");
    }
}
