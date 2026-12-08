use pw_test_support::TestResult;
use std::{net::SocketAddr, os::unix::fs::MetadataExt};
use tempfile::TempDir;
use tokio::{io::copy_bidirectional, net::UnixListener, process::Command};

const SDK_SCRIPT: &str = r#"
import os
from httpx2 import Client, HTTPTransport
from scim2_client.engines.httpx2 import SyncSCIMClient
from scim2_models import Group, ResourceType, Schema, ServiceProviderConfig, User

base = os.environ.get('PATHWARD_SCIM_BASE', 'http://fixture/scim/v2/okta/offline/workforce/')
token = os.environ['SCIM_TOKEN']
headers = {'Authorization': 'Bearer ' + token}
with Client(transport=HTTPTransport(uds='/run/scim/fixture.sock'), base_url=base,
            trust_env=False, headers=headers) as transport:
    # Validate discovery documents with the independent client's SCIM models.
    for kind, model in (('ResourceTypes', ResourceType), ('Schemas', Schema)):
        collection = transport.get(kind)
        assert collection.headers['content-type'] == 'application/scim+json'
        docs = collection.json()['Resources']
        assert {doc['name'] for doc in docs} == {'User', 'Group'}
        for doc in docs:
            item = transport.get(kind + '/' + doc['id'])
            assert item.status_code == 200, (kind, item.text)
            model.model_validate(item.json())
    config = transport.get('ServiceProviderConfig').json()
    ServiceProviderConfig.model_validate(config)
    assert config['patch']['supported'] is True
    assert config['bulk']['supported'] is False
    assert transport.get('http://fixture/scim/v2/ServiceProviderConfig').status_code in (404, 405)

    client = SyncSCIMClient(transport, resource_models=[Group, User])
    created = client.create(User(userName='sdk@example.test', externalId='00u-sdk', active=True))
    assert created.id and created.external_id == '00u-sdk'
    found = client.query(User, query_parameters={'filter':'externalId eq "00u-sdk"'})
    assert found.total_results == 1 and found.resources[0].id == created.id
    duplicate = transport.post('Users', json={'externalId':'different-id','userName':'SDK@example.test'})
    assert duplicate.status_code == 409 and duplicate.json()['scimType'] == 'uniqueness', duplicate.text
    invalid = transport.get('Users', params={'filter':'userName sw "sdk"'})
    assert invalid.status_code == 400 and invalid.json()['scimType'] == 'invalidFilter', invalid.text
    renamed = client.replace(User(id=created.id, userName='sdk-renamed@example.test', externalId='00u-sdk', active=True))
    assert renamed.id == created.id and renamed.user_name == 'sdk-renamed@example.test'

    group = client.create(Group(displayName='SDK Engineering',
                                 members=[{'value': created.id}]))
    assert group.id and group.display_name == 'SDK Engineering'
    assert len(group.members) == 1 and group.members[0].value == created.id
    groups = client.query(Group, query_parameters={'filter':'displayName eq "SDK Engineering"'})
    assert groups.total_results == 1 and groups.resources[0].members[0].value == created.id
    failed = transport.patch('Groups/' + group.id, json={'Operations':[
        {'op':'replace','path':'displayName','value':'must-not-commit'},
        {'op':'add','path':'members','value':[{'value':'missing-user'}]}]})
    assert failed.status_code >= 400, failed.text
    assert transport.get('Groups/' + group.id).json()['displayName'] == 'SDK Engineering'
    removed = transport.patch(
        'Groups/' + group.id,
        json={'schemas':['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
              'Operations':[{'op':'remove', 'path':'members[value eq "' + created.id + '"]'}]})
    assert removed.status_code == 200, removed.text
    assert transport.get('Groups/' + group.id).json()['members'] == []
    added = transport.patch('Groups/' + group.id, json={'Operations':[
        {'op':'add','path':'members','value':[{'value':created.id}]}]})
    assert added.status_code == 200 and added.json()['members'][0]['value'] == created.id, added.text
    replaced = client.replace(Group(id=group.id,displayName='Renamed group',members=[]))
    assert replaced.id == group.id and not replaced.members
    client.delete(Group, group.id)
    assert transport.get('Groups/' + group.id).status_code == 404

    client.replace(User(id=created.id, userName=renamed.user_name, externalId='00u-sdk', active=False))
    inactive = client.query(User, created.id)
    assert inactive.id == created.id and inactive.active is False

"#;
async fn proxy(listener: UnixListener, addr: SocketAddr) {
    loop {
        let Ok((mut unix, _)) = listener.accept().await else {
            break;
        };
        tokio::spawn(async move {
            if let Ok(mut tcp) = tokio::net::TcpStream::connect(addr).await {
                let _ = copy_bidirectional(&mut unix, &mut tcp).await;
            }
        });
    }
}

pub(crate) async fn check(addr: SocketAddr, token: &str) -> TestResult {
    check_with_base(addr, token, None).await
}

pub(crate) async fn check_with_base(
    addr: SocketAddr,
    token: &str,
    base: Option<&str>,
) -> TestResult {
    if std::env::var("PATHWARD_TEST_SCIM_SDK").as_deref() != Ok("1") {
        return Ok(());
    }
    let dir = TempDir::new()?;
    let socket = dir.path().join("fixture.sock");
    let owner = dir.path().metadata()?;
    let listener = UnixListener::bind(&socket)?;
    let proxy_task = tokio::spawn(proxy(listener, addr));
    let mut child = Command::new("docker")
        .args([
            "run",
            "--rm",
            "--pull=never",
            "--network",
            "none",
            "--cap-drop",
            "ALL",
            "--read-only",
        ])
        .arg("--user")
        .arg(format!("{}:{}", owner.uid(), owner.gid()))
        .arg("-e")
        .arg("SCIM_TOKEN")
        .arg("-e")
        .arg("PATHWARD_SCIM_BASE")
        .arg("-v")
        .arg(format!("{}:/run/scim:ro", dir.path().display()))
        .args([
            "--security-opt",
            "no-new-privileges",
            "--entrypoint",
            "python",
        ])
        .arg("pathwarden-okta-scim:fixture")
        .args(["-IB", "-c", SDK_SCRIPT])
        .env("SCIM_TOKEN", token)
        .env(
            "PATHWARD_SCIM_BASE",
            base.unwrap_or("http://fixture/scim/v2/okta/offline/workforce/"),
        )
        .spawn()?;
    let status = child.wait().await?;
    proxy_task.abort();
    if !status.success() {
        return Err(format!("SCIM SDK fixture exited with {status}").into());
    }
    Ok(())
}
