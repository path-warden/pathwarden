//! SSH transport authentication boundary.
//!
//! [`run_ssh`] deliberately accepts a configured, real russh transport. The wrapped handler's
//! certificate callback is the trust contract: russh has already verified the client signature,
//! and the delegate must validate the certificate's CA and principals before this module creates
//! an [`AuthContext`]. No context can be manufactured from certificate bytes alone.

use crate::transport_io::RevocableIo;
use crate::{AuthContext, Identity};
use russh::server::{
    self, Auth, ChannelOpenHandle, Handler, Msg, PublicKeyOffer, Response, Session,
    VerifiedPublicKey,
};
use russh::{Channel, ChannelId, Pty, Sig};
use ssh_key::Certificate;
use std::future::Future;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio_util::sync::CancellationToken;

/// CA-signed authority predicates carried by user certificates across direct SSH admission.
pub const AUTHORITY_EXTENSION: &str = "authority@pathwarden";

/// A russh handler which receives immutable identity facts only after certificate authentication.
pub trait AuthenticatedSshHandler: Handler + Send + 'static {
    fn authenticated(
        &mut self,
        context: AuthContext,
        login: &str,
    ) -> impl Future<Output = Result<Auth, Self::Error>> + Send;
}

/// Run one SSH connection and return both its handle and owned join future.
///
/// `H::auth_openssh_certificate` is the trust delegate. It MUST validate the CA and requested
/// principal; this adapter only constructs context after that callback returns [`Auth::Accept`].
pub async fn run_ssh<R, H>(
    config: Arc<server::Config>,
    stream: R,
    handler: H,
    parent: Option<AuthContext>,
    cancel: CancellationToken,
) -> Result<
    (
        server::Handle,
        impl Future<Output = Result<(), H::Error>> + Send,
    ),
    H::Error,
>
where
    R: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    H: AuthenticatedSshHandler,
{
    let owner = cancel.clone().drop_guard();
    let running = server::run_stream(
        config,
        RevocableIo::new(stream, cancel),
        Adapter {
            inner: handler,
            parent,
        },
    )
    .await?;
    let handle = running.handle();
    Ok((handle, async move {
        let _owner = owner;
        running.await
    }))
}
struct Adapter<H> {
    inner: H,
    parent: Option<AuthContext>,
}

fn reject() -> Auth {
    Auth::reject()
}

fn cert_context(cert: &Certificate, parent: Option<&AuthContext>) -> Option<AuthContext> {
    let subject = cert.key_id();
    if subject.is_empty()
        || cert.valid_before() == u64::MAX
        || cert.valid_after() > cert.valid_before()
    {
        return None;
    }
    let not_before = cert.valid_after_time()?;
    let not_after = cert.valid_before_time()?;
    let now = SystemTime::now();
    if not_before > now || now >= not_after || not_after.duration_since(UNIX_EPOCH).is_err() {
        return None;
    }
    let bytes = cert.to_bytes().ok()?;
    let digest = ring::digest::digest(&ring::digest::SHA256, &bytes);
    let binding = format!("ssh-cert:sha256:{}", hex::encode(digest.as_ref()));
    match parent {
        None => Some(AuthContext {
            inner: Arc::new(super::AuthContextInner {
                identity: Identity {
                    username: subject.to_owned(),
                    roles: Vec::new(),
                    traits: Default::default(),
                    mfa_verified: false,
                },
                certificate: None,
                certificate_fingerprint: None,
                certificate_der: None,
                connector_id: "ssh".to_owned(),
                connector_revision: None,
                authentication_methods: vec!["ssh-client-cert".to_owned()],
                oidc_subject_binding: None,
                saml_subject_binding: None,
                saml_logout: None,
                source_binding: binding,
                source_ip: None,
                expires_at: not_after,
                flow_id: "ssh".to_owned(),
                grant_id: None,
                source_identity: None,
                source_expires_at: not_after,
            }),
        }),
        Some(parent) if parent.identity().username == subject => {
            let expires_at = parent.expires_at().min(not_after);
            Some(AuthContext {
                inner: Arc::new(super::AuthContextInner {
                    identity: parent.inner.identity.clone(),
                    certificate: parent.inner.certificate.clone(),
                    certificate_fingerprint: parent.inner.certificate_fingerprint.clone(),
                    certificate_der: parent.inner.certificate_der.clone(),
                    connector_id: parent.inner.connector_id.clone(),
                    authentication_methods: {
                        let mut methods = parent.inner.authentication_methods.clone();
                        methods.push("ssh-client-cert".to_owned());
                        methods
                    },
                    connector_revision: parent.inner.connector_revision,
                    oidc_subject_binding: parent.inner.oidc_subject_binding.clone(),
                    saml_subject_binding: parent.inner.saml_subject_binding.clone(),
                    saml_logout: parent.inner.saml_logout.clone(),
                    source_binding: parent.inner.source_binding.clone(),
                    source_ip: parent.inner.source_ip,
                    expires_at,
                    flow_id: parent.inner.flow_id.clone(),
                    grant_id: parent.inner.grant_id.clone(),
                    source_identity: parent.inner.source_identity.clone(),
                    source_expires_at: parent.inner.source_expires_at.min(expires_at),
                }),
            })
        }
        _ => None,
    }
}

impl<H: AuthenticatedSshHandler> Handler for Adapter<H> {
    type Error = H::Error;

    async fn auth_none(&mut self, _user: &str) -> Result<Auth, Self::Error> {
        Ok(reject())
    }
    async fn auth_password(&mut self, _user: &str, _password: &str) -> Result<Auth, Self::Error> {
        Ok(reject())
    }
    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        key: PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        self.inner.auth_publickey_offered(user, key).await
    }
    async fn auth_publickey(
        &mut self,
        _user: &str,
        _key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        Ok(reject())
    }
    async fn auth_openssh_certificate(
        &mut self,
        user: &str,
        cert: &Certificate,
    ) -> Result<Auth, Self::Error> {
        let result = self.inner.auth_openssh_certificate(user, cert).await?;
        if !matches!(result, Auth::Accept) {
            return Ok(result);
        }
        let Some(context) = cert_context(cert, self.parent.as_ref()) else {
            return Ok(reject());
        };
        self.inner.authenticated(context, user).await
    }
    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        _user: &str,
        _sub: &str,
        _response: Option<Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        Ok(reject())
    }
    async fn auth_succeeded(&mut self, s: &mut Session) -> Result<(), Self::Error> {
        self.inner.auth_succeeded(s).await
    }
    async fn authentication_banner(&mut self) -> Result<Option<String>, Self::Error> {
        self.inner.authentication_banner().await
    }

    async fn channel_close(&mut self, c: ChannelId, s: &mut Session) -> Result<(), Self::Error> {
        self.inner.channel_close(c, s).await
    }
    async fn channel_eof(&mut self, c: ChannelId, s: &mut Session) -> Result<(), Self::Error> {
        self.inner.channel_eof(c, s).await
    }
    async fn channel_open_session(
        &mut self,
        c: Channel<Msg>,
        r: ChannelOpenHandle,
        s: &mut Session,
    ) -> Result<(), Self::Error> {
        self.inner.channel_open_session(c, r, s).await
    }
    async fn channel_open_x11(
        &mut self,
        c: Channel<Msg>,
        a: &str,
        p: u32,
        r: ChannelOpenHandle,
        s: &mut Session,
    ) -> Result<(), Self::Error> {
        self.inner.channel_open_x11(c, a, p, r, s).await
    }
    async fn channel_open_direct_tcpip(
        &mut self,
        c: Channel<Msg>,
        h: &str,
        p: u32,
        a: &str,
        o: u32,
        r: ChannelOpenHandle,
        s: &mut Session,
    ) -> Result<(), Self::Error> {
        self.inner
            .channel_open_direct_tcpip(c, h, p, a, o, r, s)
            .await
    }
    async fn channel_open_forwarded_tcpip(
        &mut self,
        c: Channel<Msg>,
        h: &str,
        p: u32,
        a: &str,
        o: u32,
        r: ChannelOpenHandle,
        s: &mut Session,
    ) -> Result<(), Self::Error> {
        self.inner
            .channel_open_forwarded_tcpip(c, h, p, a, o, r, s)
            .await
    }
    async fn channel_open_direct_streamlocal(
        &mut self,
        c: Channel<Msg>,
        p: &str,
        r: ChannelOpenHandle,
        s: &mut Session,
    ) -> Result<(), Self::Error> {
        self.inner.channel_open_direct_streamlocal(c, p, r, s).await
    }
    async fn channel_open_confirmation(
        &mut self,
        i: ChannelId,
        m: u32,
        w: u32,
        s: &mut Session,
    ) -> Result<(), Self::Error> {
        self.inner.channel_open_confirmation(i, m, w, s).await
    }
    async fn data(&mut self, c: ChannelId, d: &[u8], s: &mut Session) -> Result<(), Self::Error> {
        self.inner.data(c, d, s).await
    }
    async fn extended_data(
        &mut self,
        c: ChannelId,
        k: u32,
        d: &[u8],
        s: &mut Session,
    ) -> Result<(), Self::Error> {
        self.inner.extended_data(c, k, d, s).await
    }
    async fn window_adjusted(
        &mut self,
        c: ChannelId,
        n: u32,
        s: &mut Session,
    ) -> Result<(), Self::Error> {
        self.inner.window_adjusted(c, n, s).await
    }
    fn adjust_window(&mut self, c: ChannelId, n: u32) -> u32 {
        self.inner.adjust_window(c, n)
    }
    async fn pty_request(
        &mut self,
        c: ChannelId,
        t: &str,
        cw: u32,
        rh: u32,
        pw: u32,
        ph: u32,
        m: &[(Pty, u32)],
        s: &mut Session,
    ) -> Result<(), Self::Error> {
        self.inner.pty_request(c, t, cw, rh, pw, ph, m, s).await
    }
    async fn x11_request(
        &mut self,
        c: ChannelId,
        b: bool,
        p: &str,
        cookie: &str,
        n: u32,
        s: &mut Session,
    ) -> Result<(), Self::Error> {
        self.inner.x11_request(c, b, p, cookie, n, s).await
    }
    async fn env_request(
        &mut self,
        c: ChannelId,
        n: &str,
        v: &str,
        s: &mut Session,
    ) -> Result<(), Self::Error> {
        self.inner.env_request(c, n, v, s).await
    }
    async fn shell_request(&mut self, c: ChannelId, s: &mut Session) -> Result<(), Self::Error> {
        self.inner.shell_request(c, s).await
    }
    async fn exec_request(
        &mut self,
        c: ChannelId,
        d: &[u8],
        s: &mut Session,
    ) -> Result<(), Self::Error> {
        self.inner.exec_request(c, d, s).await
    }
    async fn subsystem_request(
        &mut self,
        c: ChannelId,
        n: &str,
        s: &mut Session,
    ) -> Result<(), Self::Error> {
        self.inner.subsystem_request(c, n, s).await
    }
    async fn window_change_request(
        &mut self,
        c: ChannelId,
        cw: u32,
        rh: u32,
        pw: u32,
        ph: u32,
        s: &mut Session,
    ) -> Result<(), Self::Error> {
        self.inner.window_change_request(c, cw, rh, pw, ph, s).await
    }
    async fn agent_request(&mut self, c: ChannelId, s: &mut Session) -> Result<bool, Self::Error> {
        self.inner.agent_request(c, s).await
    }
    async fn signal(&mut self, c: ChannelId, sig: Sig, s: &mut Session) -> Result<(), Self::Error> {
        self.inner.signal(c, sig, s).await
    }
    async fn tcpip_forward(
        &mut self,
        a: &str,
        p: &mut u32,
        s: &mut Session,
    ) -> Result<bool, Self::Error> {
        self.inner.tcpip_forward(a, p, s).await
    }
    async fn cancel_tcpip_forward(
        &mut self,
        a: &str,
        p: u32,
        s: &mut Session,
    ) -> Result<bool, Self::Error> {
        self.inner.cancel_tcpip_forward(a, p, s).await
    }
    async fn streamlocal_forward(&mut self, p: &str, s: &mut Session) -> Result<bool, Self::Error> {
        self.inner.streamlocal_forward(p, s).await
    }
    async fn cancel_streamlocal_forward(
        &mut self,
        p: &str,
        s: &mut Session,
    ) -> Result<bool, Self::Error> {
        self.inner.cancel_streamlocal_forward(p, s).await
    }
    async fn lookup_dh_gex_group(
        &mut self,
        p: &russh::client::GexParams,
    ) -> Result<Option<russh::kex::dh::groups::DhGroup>, Self::Error> {
        self.inner.lookup_dh_gex_group(p).await
    }
}
