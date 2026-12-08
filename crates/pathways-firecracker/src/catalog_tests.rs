use super::catalog::{Catalog, CatalogConfig, Image, ImageKind, ImagePair, Manifest};
use super::layers::{process_identity, Layers};
use pw_ca::{CertAuthority, Encryptor, Issuer, TlsCertReq};
use pw_pathways::EffectFence;
use pw_pathways::{EgressPolicy, ImageSource, InjectedIdentity, NetworkMode, PathwaySpec};
use pw_test_support::{required, TestResult};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

fn save(path: &Path, bytes: impl AsRef<[u8]>, mode: u32) -> TestResult {
    fs::write(path, bytes)?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}
struct TestFence;

impl EffectFence for TestFence {
    fn check(&self) -> pw_errs::Result<()> {
        Ok(())
    }
}


struct Fixture {
    directory: tempfile::TempDir,
    config: CatalogConfig,
    manifest: Manifest,
    signer: rcgen::KeyPair,
    authority: CertAuthority,
}

impl Fixture {
    async fn new() -> TestResult<Self> {
        let directory = tempfile::tempdir_in(std::env::current_dir()?)?;
        let root = directory.path().join("catalog");
        fs::create_dir(&root)?;
        fs::create_dir(directory.path().join("layers"))?;
        let kernel = vec![b'k'; 65536];
        let mut rootfs = vec![0; 7 * 65536];
        rootfs[0] = b'r';
        rootfs[7 * 65536 - 1] = b's';
        save(&root.join("kernel"), &kernel, 0o444)?;
        save(&root.join("rootfs"), &rootfs, 0o444)?;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o555))?;
        let pair = ImagePair {
            kernel: format!("sha256:{:x}", Sha256::digest(&kernel)),
            rootfs: format!("sha256:{:x}", Sha256::digest(&rootfs)),
        };
        let manifest = Manifest {
            version: 1,
            catalog_root: root.clone(),
            policy_revision: "owner-policy-1".into(),
            images: BTreeMap::from([
                (
                    pair.kernel.clone(),
                    Image {
                        kind: ImageKind::Kernel,
                        path: "kernel".into(),
                        size_bytes: kernel.len() as u64,
                    },
                ),
                (
                    pair.rootfs.clone(),
                    Image {
                        kind: ImageKind::Rootfs,
                        path: "rootfs".into(),
                        size_bytes: rootfs.len() as u64,
                    },
                ),
            ]),
            owners: BTreeMap::from([
                ("alice".into(), BTreeSet::from([pair.clone()])),
                ("bob".into(), BTreeSet::from([pair])),
            ]),
        };
        let config = CatalogConfig {
            root,
            manifest: directory.path().join("manifest.json"),
            signature: directory.path().join("manifest.sig"),
            trusted_key: directory.path().join("operator.pem"),
        };
        let signer = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        save(&config.trusted_key, signer.public_key_pem(), 0o600)?;
        let backend = pw_backend::MemoryBackend::new();
        let audit = Arc::new(pw_audit::BackendLog::new(backend.clone()));
        let authority = CertAuthority::load_or_init(
            "catalog-test",
            Encryptor::from_master(b"catalog-test")?,
            backend,
            audit,
        )
        .await?;
        let fixture = Self {
            directory,
            config,
            manifest,
            signer,
            authority,
        };
        fixture.sign()?;
        Ok(fixture)
    }

    fn sign(&self) -> TestResult {
        let bytes = serde_json::to_vec(&self.manifest)?;
        save(&self.config.manifest, &bytes, 0o600)?;
        save(
            &self.config.signature,
            pw_upgrade::sign_artifact(&self.signer.serialize_pem(), &bytes)?,
            0o600,
        )
    }

    fn layers(&self) -> TestResult<Layers> {
        Ok(Layers::open(&self.directory.path().join("layers"))?)
    }


    async fn spec(&self, owner: &str) -> TestResult<PathwaySpec> {
        let operation = uuid::Uuid::new_v4().to_string();
        let pair = self
            .authority
            .issue_tls(TlsCertReq {
                operation_id: operation.clone(),
                actor: owner.into(),
                username: owner.into(),
                roles: vec!["viewer".into()],
                traits: Default::default(),
                cluster: "catalog-test".into(),
                ttl: Duration::from_secs(3600),
                expires: None,
                renewable: false,
                bot_name: None,
                pinned_ip: None,
                route_to_app: None,
                route_to_database: None,
                route_to_cluster: None,
                bot_instance: None,
                generation: None,
                host_binding: None,
                mfa_verified: false,
                checks: Vec::new(),
            })
            .await?;
        let trust = pw_authclient::TrustEnrollment::issue_for_certificate(
            &self.authority,
            &pair.cert_pem,
            &format!("enroll-{operation}"),
        )
        .await?;
        let image = required(
            self.manifest
                .owners
                .get("alice")
                .and_then(|pairs| pairs.first()),
            "catalog pair",
        )?;
        Ok(PathwaySpec {
            backend: "firecracker".into(),
            image: ImageSource::KernelRootfs {
                kernel: image.kernel.clone(),
                rootfs: image.rootfs.clone(),
            },
            vcpus: 1,
            mem_mib: 256,
            disk_mib: 1,
            network: NetworkMode::Tap,
            egress: EgressPolicy::unrestricted(),
            labels: BTreeMap::new(),
            ttl_secs: 60,
            identity: Some(InjectedIdentity {
                cert_pem: pair.cert_pem,
                key_pem: pair.key_pem,
                trust,
                proxy_addr: "127.0.0.1:443".into(),
                proxy_sni: "catalog-test".into(),
                pathway_id: uuid::Uuid::new_v4().to_string(),
                operation_id: operation,
                generation: uuid::Uuid::new_v4().to_string(),
            }),
        })
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Err(error) =
            fs::set_permissions(&self.config.root, fs::Permissions::from_mode(0o755))
        {
            eprintln!("restore catalog fixture for removal: {error}");
        }
    }
}

#[tokio::test]
async fn unsigned_paths_wrong_owner_and_storage_overrun_fail_before_allocation() -> TestResult {
    let fixture = Fixture::new().await?;
    let catalog = Catalog::load(&fixture.config)?;
    let mut spec = fixture.spec("alice").await?;
    spec.image = ImageSource::KernelRootfs {
        kernel: fixture
            .config
            .root
            .join("kernel")
            .to_string_lossy()
            .into_owned(),
        rootfs: "rootfs".into(),
    };
    assert!(catalog.verify(&spec).is_err());
    let mut foreign = fixture.spec("mallory").await?;
    foreign.labels.insert("owner".into(), "alice".into());
    assert!(catalog.verify(&foreign).is_err());
    let mut too_small = fixture.spec("alice").await?;
    too_small.disk_mib = 0;
    assert!(catalog.verify(&too_small).is_err());
    assert_eq!(
        fs::read_dir(fixture.directory.path().join("layers"))?.count(),
        0
    );
    save(&fixture.config.manifest, b"{}", 0o600)?;
    assert!(Catalog::load(&fixture.config).is_err());
    Ok(())
}

#[tokio::test]
async fn catalog_rejects_signed_traversal_symlinks_and_special_files() -> TestResult {
    let mut fixture = Fixture::new().await?;
    let spec = fixture.spec("alice").await?;
    let pair = required(
        fixture
            .manifest
            .owners
            .get("alice")
            .and_then(|pairs| pairs.first()),
        "catalog pair",
    )?
    .clone();
    required(
        fixture.manifest.images.get_mut(&pair.rootfs),
        "rootfs entry",
    )?
    .path = "../outside".into();
    fixture.sign()?;
    assert!(Catalog::load(&fixture.config).is_err());
    required(
        fixture.manifest.images.get_mut(&pair.rootfs),
        "rootfs entry",
    )?
    .path = "rootfs".into();
    fixture.sign()?;
    fs::set_permissions(&fixture.config.root, fs::Permissions::from_mode(0o755))?;
    fs::rename(
        fixture.config.root.join("rootfs"),
        fixture.directory.path().join("outside"),
    )?;
    symlink(
        fixture.directory.path().join("outside"),
        fixture.config.root.join("rootfs"),
    )?;
    fs::set_permissions(&fixture.config.root, fs::Permissions::from_mode(0o555))?;
    assert!(Catalog::load(&fixture.config)?.verify(&spec).is_err());
    assert!(pw_pathways::protected::open_file(Path::new("/dev/null")).is_err());
    Ok(())
}

#[tokio::test]
async fn pinned_source_survives_path_substitution_and_private_writes_are_isolated() -> TestResult {
    let fixture = Fixture::new().await?;
    let catalog = Catalog::load(&fixture.config)?;
    let alice = fixture.spec("alice").await?;
    let bob = fixture.spec("bob").await?;
    let verified_alice = catalog.verify(&alice)?;
    let verified_bob = catalog.verify(&bob)?;
    let original = fs::read(fixture.config.root.join("rootfs"))?;
    fs::set_permissions(&fixture.config.root, fs::Permissions::from_mode(0o755))?;
    fs::rename(
        fixture.config.root.join("rootfs"),
        fixture.config.root.join("original"),
    )?;
    save(
        &fixture.config.root.join("rootfs"),
        vec![b'x'; 7 * 65536],
        0o444,
    )?;
    fs::set_permissions(&fixture.config.root, fs::Permissions::from_mode(0o555))?;
    let layers = fixture.layers()?;
    let alice = layers.prepare(verified_alice, &TestFence)?;
    let bob = layers.prepare(verified_bob, &TestFence)?;
    assert_eq!(fs::read(&alice.rootfs)?, original);
    let mut private = OpenOptions::new().write(true).open(&alice.rootfs)?;
    private.seek(SeekFrom::Start(65536))?;
    private.write_all(b"alice-private-write")?;
    private.sync_all()?;
    assert_ne!(fs::read(&alice.rootfs)?, original);
    assert_eq!(fs::read(&bob.rootfs)?, original);
    assert_eq!(fs::read(fixture.config.root.join("original"))?, original);
    assert_ne!(
        fs::metadata(&alice.rootfs)?.ino(),
        fs::metadata(&bob.rootfs)?.ino()
    );
    assert!(catalog.verify(&fixture.spec("alice").await?).is_err());
    Ok(())
}

#[tokio::test]
async fn changed_descriptor_and_shared_private_inode_never_reach_boot() -> TestResult {
    let fixture = Fixture::new().await?;
    let catalog = Catalog::load(&fixture.config)?;
    let spec = fixture.spec("alice").await?;
    let verified = catalog.verify(&spec)?;
    let original = fs::read(fixture.config.root.join("rootfs"))?;
    fs::set_permissions(
        fixture.config.root.join("rootfs"),
        fs::Permissions::from_mode(0o644),
    )?;
    let mut base = OpenOptions::new()
        .write(true)
        .open(fixture.config.root.join("rootfs"))?;
    base.write_all(b"changed")?;
    let layers = fixture.layers()?;
    assert!(layers.prepare(verified, &TestFence).is_err());
    save(&fixture.config.root.join("rootfs"), &original, 0o444)?;
    assert!(
        fixture
            .layers()?
            .prepare(catalog.verify(&spec)?, &TestFence)
            .is_err(),
        "failed copy ownership must survive reopen and reject operation reuse"
    );

    let clean = Fixture::new().await?;
    let catalog = Catalog::load(&clean.config)?;
    let layers = clean.layers()?;
    let alice = layers.prepare(catalog.verify(&clean.spec("alice").await?)?, &TestFence)?;
    let bob = layers.prepare(catalog.verify(&clean.spec("bob").await?)?, &TestFence)?;

    fs::remove_file(&bob.rootfs)?;
    fs::hard_link(&alice.rootfs, &bob.rootfs)?;
    assert!(layers.boot_intent(&alice.handle, &clean.directory.path().join(&alice.handle.id)).is_err());
    assert!(layers.boot_intent(&bob.handle, &clean.directory.path().join(&bob.handle.id)).is_err());
    Ok(())
}

#[tokio::test]
async fn live_host_blocks_reopened_cleanup_and_absent_allocation_is_never_reused() -> TestResult {
    let fixture = Fixture::new().await?;
    let catalog = Catalog::load(&fixture.config)?;
    let spec = fixture.spec("alice").await?;
    let layers = fixture.layers()?;
    let prepared = layers.prepare(catalog.verify(&spec)?, &TestFence)?;
    let identity = required(spec.identity.as_ref(), "injected identity")?;
    let request = pw_pathways::RecoveryRequest {
        identity: pw_pathways::RecoveryIdentity {
            runtime: pw_pathways::RuntimeIdentity { owner: "alice".into(),
                pathway_id: identity.pathway_id.clone(), generation: identity.generation.clone() },
            provision_operation_id: identity.operation_id.clone(),
        },
        resource_id: prepared.handle.allocation.clone(), previous_host: None,
    };
    let reopened = fixture.layers()?;
    assert!(reopened.recovery_cleanup(&request, &TestFence).await.is_err());
    assert!(Path::new(&prepared.rootfs).exists());
    assert!(reopened.prepare(catalog.verify(&spec)?, &TestFence).is_err());
    // No child/namespace was launched. The original joined owner can release its
    // prepared storage; merely reopening it in a still-live host cannot.
    layers.release_joined(&prepared.handle).await?;
    assert!(!Path::new(&prepared.rootfs).exists());
    reopened.absence_proof(&request)?;
    assert!(reopened.prepare(catalog.verify(&spec)?, &TestFence).is_err());
    Ok(())
}

#[tokio::test]
async fn reopened_recovery_targets_one_receipt_and_quarantines_legacy_ownership() -> TestResult {
    let fixture = Fixture::new().await?;
    let catalog = Catalog::load(&fixture.config)?;
    let layers = fixture.layers()?;
    let alice_spec = fixture.spec("alice").await?;
    let alice = layers.prepare(catalog.verify(&alice_spec)?, &TestFence)?;
    let bob = layers.prepare(catalog.verify(&fixture.spec("bob").await?)?, &TestFence)?;
    let mut owner = tokio::process::Command::new("sleep").arg("30").kill_on_drop(true).spawn()?;
    let pid = required(owner.id(), "retained host pid")?;
    let incarnation = required(process_identity(pid)?, "retained host incarnation")?;
    // Durable crash fixtures: both allocations completed copying before their
    // original host exited, with no network or VMM effect yet permitted.
    for handle in [&alice.handle, &bob.handle] {
        let path = fixture.directory.path().join("layers").join(format!("{}.ownership.json", handle.allocation));
        let mut receipt: serde_json::Value = serde_json::from_slice(&fs::read(&path)?)?;
        receipt["host_owner"] = serde_json::json!({ "pid": pid, "incarnation": incarnation });
        save(&path, serde_json::to_vec(&receipt)?, 0o600)?;
    }
    owner.kill().await?;
    owner.wait().await?;
    let identity = required(alice_spec.identity.as_ref(), "injected identity")?;
    let request = pw_pathways::RecoveryRequest {
        identity: pw_pathways::RecoveryIdentity {
            runtime: pw_pathways::RuntimeIdentity { owner: "alice".into(),
                pathway_id: identity.pathway_id.clone(), generation: identity.generation.clone() },
            provision_operation_id: identity.operation_id.clone(),
        },
        resource_id: alice.handle.allocation.clone(), previous_host: None,
    };
    let reopened = fixture.layers()?;
    let mut wrong = request.clone();
    wrong.resource_id = bob.handle.allocation.clone();
    assert!(reopened.recovery_cleanup(&wrong, &TestFence).await.is_err());
    assert!(Path::new(&alice.rootfs).exists() && Path::new(&bob.rootfs).exists());
    let proof = reopened.recovery_cleanup(&request, &TestFence).await?;
    assert!(!Path::new(&alice.rootfs).exists());
    assert!(Path::new(&bob.rootfs).exists(), "cleanup crossed the exact resource/owner boundary");
    let receipt_path = fixture.directory.path().join("layers").join(format!("{}.ownership.json", alice.handle.allocation));
    assert_eq!(proof.receipt_sha256, format!("{:x}", Sha256::digest(fs::read(receipt_path)?)));
    reopened.recovery_cleanup(&request, &TestFence).await?;

    let path = fixture.directory.path().join("layers").join(format!("{}.ownership.json", bob.handle.allocation));
    let mut receipt: serde_json::Value = serde_json::from_slice(&fs::read(&path)?)?;
    receipt["version"] = serde_json::json!(2);
    save(&path, serde_json::to_vec(&receipt)?, 0o600)?;
    let page = reopened.inventory(None, |_| false)?;
    assert!(page.recovery_required);
    let legacy = required(page.entries.iter().find(|entry| entry.resource_id == bob.handle.allocation), "legacy inventory")?;
    assert!(matches!(legacy.state, pw_pathways::InventoryState::Quarantined { .. }));
    assert!(Path::new(&bob.rootfs).exists());
    Ok(())
}

#[tokio::test]
async fn inventory_header_covers_unpaged_orphans_and_retains_live_resources() -> TestResult {
    let fixture = Fixture::new().await?;
    let catalog = Catalog::load(&fixture.config)?;
    let layers = fixture.layers()?;

    let live_spec = fixture.spec("alice").await?;
    let _live = layers.prepare(catalog.verify(&live_spec)?, &TestFence)?;
    let mut live_identities = Vec::new();
    let injected = required(live_spec.identity.as_ref(), "live injected identity")?;
    live_identities.push(pw_pathways::RecoveryIdentity {
        runtime: pw_pathways::RuntimeIdentity {
            owner: "alice".into(),
            pathway_id: injected.pathway_id.clone(),
            generation: injected.generation.clone(),
        },
        provision_operation_id: injected.operation_id.clone(),
    });

    // Fill more than one inventory page with authenticated allocations. All
    // are retained by this host, so none may become a recovery target.
    for _ in 0..16 {
        let mut spec = live_spec.clone();
        let identity = required(spec.identity.as_mut(), "allocation identity")?;
        identity.pathway_id = uuid::Uuid::new_v4().to_string();
        identity.operation_id = uuid::Uuid::new_v4().to_string();
        identity.generation = uuid::Uuid::new_v4().to_string();
        layers.prepare(catalog.verify(&spec)?, &TestFence)?;
        let injected = required(spec.identity.as_ref(), "live injected identity")?;
        live_identities.push(pw_pathways::RecoveryIdentity {
            runtime: pw_pathways::RuntimeIdentity {
                owner: "alice".into(),
                pathway_id: injected.pathway_id.clone(),
                generation: injected.generation.clone(),
            },
            provision_operation_id: injected.operation_id.clone(),
        });
    }
    let orphan_name = "orphan-outside-page";
    fs::create_dir(fixture.directory.path().join("layers").join(orphan_name))?;
    let orphan_id = format!("quarantine:{:x}", Sha256::digest(orphan_name.as_bytes()));

    let mut cursor = None;
    let mut pages = Vec::new();
    loop {
        let page = layers.inventory(cursor.as_deref(), |identity| live_identities.contains(identity))?;
        let next = page.next.clone();
        pages.push(page);
        let Some(next) = next else { break };
        cursor = Some(next);
    }

    assert!(pages.iter().all(|page| page.recovery_required));
    let live_entries: Vec<_> = pages
        .iter()
        .flat_map(|page| page.entries.iter())
        .filter(|entry| matches!(entry.state, pw_pathways::InventoryState::Live))
        .collect();
    assert_eq!(live_entries.len(), live_identities.len());
    assert!(live_entries.iter().all(|entry| {
        entry.identity.as_ref().is_some_and(|identity| live_identities.contains(identity))
    }));
    assert!(pages.iter().any(|page| {
        page.entries.iter().all(|entry| {
            matches!(entry.state, pw_pathways::InventoryState::Live | pw_pathways::InventoryState::Absent)
        }) && page.recovery_required
    }));

    // The quarantine is deliberately outside at least one returned page. The
    // page header still gates host promotion for the complete ownership domain.
    assert!(pages.iter().any(|page| {
        !page.entries.iter().any(|entry| entry.resource_id == orphan_id)
            && page.entries.iter().all(|entry| {
                !matches!(entry.state, pw_pathways::InventoryState::Quarantined { .. })
            })
            && page.recovery_required
    }));
    Ok(())
}

